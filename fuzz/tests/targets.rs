//! Runs every harness on its seeds and on random input, without libFuzzer.

use std::path::Path;

use proptest::collection::vec;
use proptest::prelude::*;

type Harness = fn(&[u8]);

const HARNESSES: [(&str, Harness); 15] = [
    ("jws", kc_fuzz::jws),
    ("form", kc_fuzz::form),
    ("claim_path", kc_fuzz::claim_path),
    ("token", kc_fuzz::token),
    ("webauthn", kc_fuzz::webauthn),
    ("realm_document", kc_fuzz::realm_document),
    ("realm_document_yaml", kc_fuzz::realm_document_yaml),
    ("authorization_request", kc_fuzz::authorization_request),
    ("cookies", kc_fuzz::cookies),
    ("xml", kc_fuzz::xml),
    ("saml_binding", kc_fuzz::saml_binding),
    ("saml_metadata", kc_fuzz::saml_metadata),
    ("component_schema", kc_fuzz::component_schema),
    ("component_calls", kc_fuzz::component_calls),
    ("component_load", kc_fuzz::component_load),
];

fn seeds(target: &str) -> Vec<Vec<u8>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("seeds")
        .join(target);
    std::fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("{}: {err}", dir.display()))
        .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
        .collect()
}

/// Seeds with one byte replaced: close to valid input, where the parsers branch most.
fn mutated_seed(target: &'static str) -> impl Strategy<Value = Vec<u8>> {
    let seeds = seeds(target);
    (
        prop::sample::select(seeds),
        any::<prop::sample::Index>(),
        any::<u8>(),
    )
        .prop_map(|(seed, index, byte)| {
            if seed.is_empty() {
                vec![byte]
            } else {
                let at = index.index(seed.len());
                seed.iter()
                    .enumerate()
                    .map(|(i, original)| if i == at { byte } else { *original })
                    .collect()
            }
        })
}

fn input(target: &'static str) -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        vec(any::<u8>(), 0..256),
        "[ -~\n]{0,128}".prop_map(String::into_bytes),
        mutated_seed(target),
    ]
}

#[test]
fn seeds_pass() {
    for (target, harness) in HARNESSES {
        let seeds = seeds(target);
        assert!(!seeds.is_empty(), "no seeds for {target}");
        for seed in &seeds {
            harness(seed);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn jws(data in input("jws")) {
        kc_fuzz::jws(&data);
    }

    #[test]
    fn form(data in input("form")) {
        kc_fuzz::form(&data);
    }

    #[test]
    fn claim_path(data in input("claim_path")) {
        kc_fuzz::claim_path(&data);
    }

    #[test]
    fn token(data in input("token")) {
        kc_fuzz::token(&data);
    }

    #[test]
    fn webauthn(data in input("webauthn")) {
        kc_fuzz::webauthn(&data);
    }

    #[test]
    fn realm_document(data in input("realm_document")) {
        kc_fuzz::realm_document(&data);
    }

    #[test]
    fn realm_document_yaml(data in input("realm_document_yaml")) {
        kc_fuzz::realm_document_yaml(&data);
    }

    #[test]
    fn authorization_request(data in input("authorization_request")) {
        kc_fuzz::authorization_request(&data);
    }

    #[test]
    fn cookies(data in input("cookies")) {
        kc_fuzz::cookies(&data);
    }

    #[test]
    fn xml(data in input("xml")) {
        kc_fuzz::xml(&data);
    }

    #[test]
    fn saml_binding(data in input("saml_binding")) {
        kc_fuzz::saml_binding(&data);
    }

    #[test]
    fn saml_metadata(data in input("saml_metadata")) {
        kc_fuzz::saml_metadata(&data);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn component_schema(data in input("component_schema")) {
        kc_fuzz::component_schema(&data);
    }

    #[test]
    fn component_calls(data in input("component_calls")) {
        kc_fuzz::component_calls(&data);
    }
}

proptest! {
    // Every mutated module compiles anew.
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn component_load(data in input("component_load")) {
        kc_fuzz::component_load(&data);
    }
}
