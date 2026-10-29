//! The signature wrapping attacks XSW1 to XSW8 ("On Breaking SAML: Be Whoever You Want to
//! Be", Somorovsky et al., 2012) on responses the provider signed: each moves the signed
//! element out of the way and puts an assertion for the attacker where it was read.

use std::ops::Range;

use chrono::TimeDelta;
use kc_model::{ProviderSignatures, SignedParts};
use kc_saml::Status;

use crate::sign_on::{answered, expected, idp, issued_at};

const ASSERTION_OPEN: &str = "<saml:Assertion ";
const ASSERTION_CLOSE: &str = "</saml:Assertion>";
const SIGNATURE_OPEN: &str = "<ds:Signature ";
const SIGNATURE_CLOSE: &str = "</ds:Signature>";
const ISSUER_CLOSE: &str = "</saml:Issuer>";
const STATUS_OPEN: &str = "<samlp:Status>";
const RESPONSE_CLOSE: &str = "</samlp:Response>";
const OBJECT_OPEN: &str = "<ds:Object>";
const OBJECT_CLOSE: &str = "</ds:Object>";
const EXTENSIONS_OPEN: &str = "<samlp:Extensions>";
const EXTENSIONS_CLOSE: &str = "</samlp:Extensions>";
const RESPONSE_ID: &str = "ID=\"ID_response\"";
const EVIL_RESPONSE_ID: &str = "ID=\"ID_evil_response\"";
const ASSERTION_ID: &str = "ID=\"ID_assertion\"";
const EVIL_ASSERTION_ID: &str = "ID=\"ID_evil_assertion\"";
const SUBJECT: &str = ">pairwise-1<";
const ATTACKER: &str = ">attacker<";

/// An attack by its name, turning the provider's response into the attacker's.
type Attack = (&'static str, fn(&str) -> String);

/// Where the first element from `open` to `close` is in `xml`.
fn span(xml: &str, open: &str, close: &str) -> Range<usize> {
    let start = xml.find(open).unwrap_or_else(|| panic!("{open} in {xml}"));
    let end = xml[start..]
        .find(close)
        .unwrap_or_else(|| panic!("{close} in {xml}"))
        + start
        + close.len();
    start..end
}

/// `xml` with `range` replaced by `with`.
fn replaced(xml: &str, range: Range<usize>, with: &str) -> String {
    [&xml[..range.start], with, &xml[range.end..]].concat()
}

/// `xml` with `inserted` before the first `before`.
fn inserted(xml: &str, before: &str, inserted: &str) -> String {
    let at = xml
        .find(before)
        .unwrap_or_else(|| panic!("{before} in {xml}"));
    [&xml[..at], inserted, &xml[at..]].concat()
}

fn assertion(xml: &str) -> &str {
    &xml[span(xml, ASSERTION_OPEN, ASSERTION_CLOSE)]
}

fn signature(xml: &str) -> &str {
    &xml[span(xml, SIGNATURE_OPEN, SIGNATURE_CLOSE)]
}

/// `xml` without its first signature, if it has one.
fn unsigned(xml: &str) -> String {
    if xml.contains(SIGNATURE_OPEN) {
        replaced(xml, span(xml, SIGNATURE_OPEN, SIGNATURE_CLOSE), "")
    } else {
        xml.to_owned()
    }
}

/// The attacker's copy of the assertion `of`, unsigned.
fn evil(of: &str) -> String {
    unsigned(of)
        .replace(ASSERTION_ID, EVIL_ASSERTION_ID)
        .replace(SUBJECT, ATTACKER)
}

/// The attacker's assertion carrying the signature of the assertion `of`.
fn evil_signed(of: &str) -> String {
    evil(of).replacen(ISSUER_CLOSE, &[ISSUER_CLOSE, signature(of)].concat(), 1)
}

/// The response `xml` with its assertion replaced by `with`.
fn with_assertion(xml: &str, with: &str) -> String {
    replaced(xml, span(xml, ASSERTION_OPEN, ASSERTION_CLOSE), with)
}

/// The attacker's response: `xml` under another ID, asserting the attacker.
fn evil_response(xml: &str) -> String {
    with_assertion(xml, &evil(assertion(xml))).replacen(RESPONSE_ID, EVIL_RESPONSE_ID, 1)
}

/// The attacks on a response whose response element is signed.
fn on_signed_responses() -> [Attack; 2] {
    [
        ("XSW1", |xml| {
            inserted(
                &evil_response(xml),
                SIGNATURE_CLOSE,
                &[OBJECT_OPEN, xml, OBJECT_CLOSE].concat(),
            )
        }),
        ("XSW2", |xml| {
            inserted(&evil_response(xml), SIGNATURE_OPEN, xml)
        }),
    ]
}

/// The attacks on a response whose assertion is signed.
fn on_signed_assertions() -> [Attack; 6] {
    [
        ("XSW3", |xml| {
            inserted(xml, ASSERTION_OPEN, &evil(assertion(xml)))
        }),
        ("XSW4", |xml| {
            let original = assertion(xml);
            let wrapper = evil(original);
            let wrapping = replaced(
                &wrapper,
                wrapper.len() - ASSERTION_CLOSE.len()..wrapper.len(),
                &[original, ASSERTION_CLOSE].concat(),
            );
            with_assertion(xml, &wrapping)
        }),
        ("XSW5", |xml| {
            let original = assertion(xml);
            inserted(
                &with_assertion(xml, &evil_signed(original)),
                RESPONSE_CLOSE,
                &unsigned(original),
            )
        }),
        ("XSW6", |xml| {
            let original = assertion(xml);
            let carrier = evil_signed(original);
            let carrying = inserted(
                &carrier,
                SIGNATURE_CLOSE,
                &[OBJECT_OPEN, original, OBJECT_CLOSE].concat(),
            );
            with_assertion(xml, &carrying)
        }),
        ("XSW7", |xml| {
            let original = assertion(xml);
            inserted(
                &with_assertion(xml, &evil(original)),
                STATUS_OPEN,
                &[EXTENSIONS_OPEN, original, EXTENSIONS_CLOSE].concat(),
            )
        }),
        ("XSW8", |xml| {
            let original = assertion(xml);
            let carrier = evil_signed(original);
            let carrying = inserted(
                &carrier,
                SIGNATURE_CLOSE,
                &[OBJECT_OPEN, &unsigned(original), OBJECT_CLOSE].concat(),
            );
            with_assertion(xml, &carrying)
        }),
    ]
}

#[test]
fn wrapped_responses_assert_nobody() {
    let idp = idp();
    let now = issued_at() + TimeDelta::minutes(1);
    let attacks = on_signed_responses()
        .into_iter()
        .map(|(name, attack)| (name, SignedParts::Response, attack))
        .chain(
            on_signed_assertions()
                .into_iter()
                .map(|(name, attack)| (name, SignedParts::Assertions, attack)),
        );
    for (name, signed, attack) in attacks {
        let received = answered(&idp, signed, &Status::Success, attack);
        for signatures in [
            ProviderSignatures::ResponseOrAssertion,
            ProviderSignatures::Assertion,
            ProviderSignatures::ResponseAndAssertion,
        ] {
            let asserted = expected(&idp, signatures, now).asserted(&received);
            assert!(
                asserted.is_err(),
                "{name} with {signatures:?} asserted {asserted:?}"
            );
        }
    }
}

#[test]
fn unwrapped_responses_assert_their_subject() {
    let idp = idp();
    let now = issued_at() + TimeDelta::minutes(1);
    for signed in [SignedParts::Response, SignedParts::Assertions] {
        let received = answered(&idp, signed, &Status::Success, str::to_owned);
        let user = expected(&idp, ProviderSignatures::ResponseOrAssertion, now)
            .asserted(&received)
            .unwrap();
        assert_eq!(user.name_id.unwrap().value, "pairwise-1");
    }
}
