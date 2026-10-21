use kc_model::{ProtocolMapper, ProviderId};

#[derive(Clone, Copy)]
pub(super) struct Tokens {
    id: bool,
    access: bool,
    userinfo: bool,
}

pub(super) const ALL_TOKENS: Tokens = Tokens {
    id: true,
    access: true,
    userinfo: true,
};
pub(super) const ACCESS_TOKEN: Tokens = Tokens {
    id: false,
    access: true,
    userinfo: false,
};
pub(super) const ID_AND_ACCESS_TOKEN: Tokens = Tokens {
    id: true,
    access: true,
    userinfo: false,
};

fn mapper(provider: &str, tokens: Tokens) -> ProtocolMapper {
    ProtocolMapper::new(ProviderId::parse(provider).expect("built-in provider ids are valid"))
        .with("id.token.claim", tokens.id.to_string())
        .with("access.token.claim", tokens.access.to_string())
        .with("userinfo.token.claim", tokens.userinfo.to_string())
        .with("introspection.token.claim", "true")
}

fn claim(provider: &str, claim: &str, json_type: &str, tokens: Tokens) -> ProtocolMapper {
    mapper(provider, tokens)
        .with("claim.name", claim)
        .with("jsonType.label", json_type)
}

pub(super) fn user_attribute(attribute: &str, claim_name: &str, json_type: &str) -> ProtocolMapper {
    claim(
        "oidc-usermodel-attribute-mapper",
        claim_name,
        json_type,
        ALL_TOKENS,
    )
    .with("user.attribute", attribute)
}

pub(super) fn user_property(property: &str, claim_name: &str, json_type: &str) -> ProtocolMapper {
    claim(
        "oidc-usermodel-property-mapper",
        claim_name,
        json_type,
        ALL_TOKENS,
    )
    .with("user.attribute", property)
}

pub(super) fn session_note(
    note: &str,
    claim_name: &str,
    json_type: &str,
    tokens: Tokens,
) -> ProtocolMapper {
    claim(
        "oidc-usersessionmodel-note-mapper",
        claim_name,
        json_type,
        tokens,
    )
    .with("user.session.note", note)
}

pub(super) fn role_mappings(provider: &str, claim_name: &str) -> ProtocolMapper {
    claim(provider, claim_name, "String", ACCESS_TOKEN).with("multivalued", "true")
}

pub(super) fn plain(provider: &str, tokens: Tokens) -> ProtocolMapper {
    mapper(provider, tokens)
}
