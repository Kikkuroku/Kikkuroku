use std::collections::BTreeSet;

use kc_xmlsec::{Element, Limits, canonicalize, parse};

const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";

fn canonical(xml: &str, path: &[usize], inclusive: &[&str]) -> String {
    let document = parse(xml.as_bytes(), &Limits::default()).unwrap();
    let element = path
        .iter()
        .fold(document.root(), |element: &Element, index| {
            element.child_elements().nth(*index).unwrap()
        });
    let inclusive: BTreeSet<String> = inclusive
        .iter()
        .map(|prefix| (*prefix).to_owned())
        .collect();
    canonicalize(element, &inclusive)
}

/// The example of Exclusive XML Canonicalization 1.0 section 2.2.
#[test]
fn only_visibly_used_namespaces_are_rendered() {
    let xml = "<n0:local xmlns:n0=\"foo:bar\" xmlns:n3=\"ftp://example.org\">\n  \
               <n1:elem2 xmlns:n1=\"http://example.net\" xml:lang=\"en\">\n     \
               <n3:stuff xmlns:n3=\"ftp://example.org\"/>\n  \
               </n1:elem2>\n\
               </n0:local>";
    assert_eq!(
        canonical(xml, &[0], &[]),
        "<n1:elem2 xmlns:n1=\"http://example.net\" xml:lang=\"en\">\n     \
         <n3:stuff xmlns:n3=\"ftp://example.org\"></n3:stuff>\n  \
         </n1:elem2>"
    );
    assert_eq!(
        canonical(xml, &[0], &["n0"]),
        "<n1:elem2 xmlns:n0=\"foo:bar\" xmlns:n1=\"http://example.net\" xml:lang=\"en\">\n     \
         <n3:stuff xmlns:n3=\"ftp://example.org\"></n3:stuff>\n  \
         </n1:elem2>"
    );
}

#[test]
fn signed_assertions_carry_the_namespaces_of_their_message() {
    let xml = format!(
        "<samlp:Response xmlns:samlp=\"{PROTOCOL}\" xmlns:saml=\"{SAML}\" ID=\"r\">\
         <saml:Issuer>idp</saml:Issuer>\
         <saml:Assertion ID=\"a\" Version=\"2.0\"><saml:Subject/></saml:Assertion>\
         </samlp:Response>"
    );
    assert_eq!(
        canonical(&xml, &[1], &[]),
        format!(
            "<saml:Assertion xmlns:saml=\"{SAML}\" ID=\"a\" Version=\"2.0\">\
             <saml:Subject></saml:Subject></saml:Assertion>"
        )
    );
}

#[test]
fn default_namespaces_are_undeclared_where_an_ancestor_declared_one() {
    let xml = "<a xmlns=\"urn:a\"><b xmlns=\"\"><c/></b></a>";
    assert_eq!(
        canonical(xml, &[], &[]),
        "<a xmlns=\"urn:a\"><b xmlns=\"\"><c></c></b></a>"
    );
    assert_eq!(canonical(xml, &[0], &[]), "<b><c></c></b>");
}

#[test]
fn attributes_are_sorted_and_values_and_text_escaped() {
    let xml = "<e xmlns:z=\"urn:a\" xmlns:a=\"urn:z\" z:b=\"1\" a:a=\"2\" c=\"&lt;&amp;&quot;&#9;&#10;&#13;\" b=\"'\">\
               &lt;&amp;&gt;&#13;\"'</e>";
    assert_eq!(
        canonical(xml, &[], &[]),
        "<e xmlns:a=\"urn:z\" xmlns:z=\"urn:a\" b=\"'\" c=\"&lt;&amp;&quot;&#x9;&#xA;&#xD;\" \
         z:b=\"1\" a:a=\"2\">&lt;&amp;&gt;&#xD;\"'</e>"
    );
}

#[test]
fn canonical_forms_parse_to_themselves() {
    let xml = format!(
        "<samlp:Response xmlns:samlp=\"{PROTOCOL}\" xmlns=\"urn:d\" xmlns:saml=\"{SAML}\" B=\"2\" A=\"1\">\
         <saml:Issuer>i &amp; j</saml:Issuer><plain xmlns=\"\"> t </plain></samlp:Response>"
    );
    for inclusive in [&[][..], &[""][..]] {
        let once = canonical(&xml, &[], inclusive);
        assert_eq!(canonical(&once, &[], inclusive), once);
    }
}
