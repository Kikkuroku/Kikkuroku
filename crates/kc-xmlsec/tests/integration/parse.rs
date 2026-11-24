use kc_xmlsec::vocabulary::XML_NAMESPACE;
use kc_xmlsec::{Limits, Node, XmlErrorKind, parse};

const SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const OTHER: &str = "urn:example:other";

fn refused(xml: &str) -> XmlErrorKind {
    parse(xml.as_bytes(), &Limits::default())
        .unwrap_err()
        .kind()
}

#[test]
fn namespaces_attributes_and_text_are_resolved() {
    let document = parse(
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!-- dropped -->\n\
             <saml:Assertion xmlns:saml=\"{SAML}\" ID=\"_1\" xml:lang=\"en\">\
             <saml:Issuer>a &amp; b&#x21;<![CDATA[ <c> ]]>\r\nd</saml:Issuer>\
             <Plain xmlns=\"{OTHER}\" o:x=\"1\" xmlns:o=\"{OTHER}\"/>\
             </saml:Assertion>"
        )
        .as_bytes(),
        &Limits::default(),
    )
    .unwrap();
    let root = document.root();
    assert!(root.name().is(Some(SAML), "Assertion"));
    assert_eq!(root.name().prefix(), Some("saml"));
    assert_eq!(root.attribute(None, "ID"), Some("_1"));
    assert_eq!(root.attribute(Some(XML_NAMESPACE), "lang"), Some("en"));
    let children: Vec<_> = root.child_elements().collect();
    assert_eq!(children[0].text(), "a & b! <c> \nd");
    assert!(children[1].name().is(Some(OTHER), "Plain"));
    assert_eq!(children[1].attribute(Some(OTHER), "x"), Some("1"));
    assert_eq!(children[1].namespace_of("saml"), Some(SAML));
    assert_eq!(root.children().len(), 2);
    assert!(matches!(&root.children()[0], Node::Element(_)));
}

#[test]
fn attribute_values_are_normalized() {
    let document = parse(b"<a v=\"x\r\ny\tz&#10;\"/>", &Limits::default()).unwrap();
    assert_eq!(document.root().attribute(None, "v"), Some("x y z\n"));
}

#[test]
fn document_types_entities_and_instructions_are_forbidden() {
    let billion_laughs = "<?xml version=\"1.0\"?>\
        <!DOCTYPE lolz [<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;\">]>\
        <lolz>&lol2;</lolz>";
    assert_eq!(refused(billion_laughs), XmlErrorKind::Forbidden);
    assert_eq!(refused("<a>&custom;</a>"), XmlErrorKind::Forbidden);
    assert_eq!(refused("<a><?php echo 1; ?></a>"), XmlErrorKind::Forbidden);
    assert_eq!(
        refused("<?xml version=\"1.1\"?><a/>"),
        XmlErrorKind::Forbidden
    );
    assert_eq!(
        refused("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>"),
        XmlErrorKind::Forbidden
    );
}

#[test]
fn namespaces_must_be_declared_and_bound_correctly() {
    for xml in [
        "<p:a/>",
        "<a p:x=\"1\"/>",
        "<a xmlns:xmlns=\"urn:x\"/>",
        "<a xmlns:xml=\"urn:x\"/>",
        "<a xmlns:p=\"http://www.w3.org/XML/1998/namespace\"/>",
        "<a xmlns:p=\"urn:x\"><b xmlns:p=\"\"/></a>",
        "<xmlns:a/>",
        "<a xmlns:p=\"urn:x\" xmlns:q=\"urn:x\" p:v=\"1\" q:v=\"2\"/>",
    ] {
        assert_eq!(refused(xml), XmlErrorKind::Namespace, "{xml}");
    }
    assert!(
        parse(
            b"<a xmlns:xml=\"http://www.w3.org/XML/1998/namespace\"/>",
            &Limits::default()
        )
        .is_ok()
    );
}

#[test]
fn malformed_documents_are_refused() {
    for xml in [
        "",
        "<a>",
        "<a></b>",
        "<a/><b/>",
        "text<a/>",
        "<a/>text",
        "<a x=\"1\" x=\"2\"/>",
        "<a>&#1;</a>",
        "<a>\u{1}</a>",
        "<1a/>",
        "<a:b:c xmlns:a=\"urn:x\"/>",
    ] {
        assert_eq!(refused(xml), XmlErrorKind::Malformed, "{xml:?}");
    }
    assert_eq!(
        parse(&[0x3c, 0x61, 0xff, 0x2f, 0x3e], &Limits::default())
            .unwrap_err()
            .kind(),
        XmlErrorKind::Malformed
    );
    assert!(parse("\u{feff}<a/>".as_bytes(), &Limits::default()).is_ok());
}

#[test]
fn limits_bound_documents() {
    let tight = Limits {
        max_bytes: 64,
        max_depth: 3,
        max_elements: 4,
        max_attributes: 2,
        max_namespaces: 2,
    };
    let refused = |xml: &str| parse(xml.as_bytes(), &tight).unwrap_err().kind();
    assert_eq!(refused(&"<a/>".repeat(20)), XmlErrorKind::TooLarge);
    assert_eq!(refused("<a><b><c><d/></c></b></a>"), XmlErrorKind::TooLarge);
    assert_eq!(refused("<a><b/><b/><b/><b/></a>"), XmlErrorKind::TooLarge);
    assert_eq!(
        refused("<a x=\"1\" y=\"2\" z=\"3\"/>"),
        XmlErrorKind::TooLarge
    );
    assert_eq!(
        refused("<a xmlns:p=\"u\" xmlns:q=\"u\"><b xmlns:r=\"u\"/></a>"),
        XmlErrorKind::TooLarge
    );
    assert!(
        parse(
            b"<a xmlns:p=\"u\"><b xmlns:q=\"u\"/><b xmlns:r=\"u\"/></a>",
            &tight
        )
        .is_ok()
    );
    assert!(parse(b"<a><b><c/></b><b/></a>", &tight).is_ok());
}

/// Each element declaring a namespace holds its whole scope, so a wide scope repeated by many
/// small elements would cost their product in memory.
#[test]
fn scopes_of_the_default_limits_stay_small() {
    let declarations = |count: usize| {
        (0..count).fold(String::new(), |declared, index| {
            declared + &format!(" xmlns:p{index}=\"u\"")
        })
    };
    let limits = Limits::default();
    let within = format!("<a{}><b xmlns:q=\"u\"/></a>", declarations(31));
    assert!(parse(within.as_bytes(), &limits).is_ok());
    let beyond = format!("<a{}><b xmlns:q=\"u\"/></a>", declarations(32));
    assert_eq!(
        parse(beyond.as_bytes(), &limits).unwrap_err().kind(),
        XmlErrorKind::TooLarge
    );
}
