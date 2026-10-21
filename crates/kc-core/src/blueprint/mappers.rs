use kc_model::vocabulary::claim;
use kc_model::{
    Claim, ClaimPath, ClaimType, ClientRolesClaim, Mapping, OrganizationFormat, OrganizationsClaim,
    ProtocolMapper, RealmRolesClaim, TokenTarget, UserClaim, UserField,
};

use TokenTarget::{AccessToken, IdToken, Introspection, UserInfo};

pub(super) const ALL_TOKENS: &[TokenTarget] = &[IdToken, AccessToken, UserInfo, Introspection];
pub(super) const ACCESS_TOKEN: &[TokenTarget] = &[AccessToken, Introspection];
pub(super) const ID_AND_ACCESS_TOKEN: &[TokenTarget] = &[IdToken, AccessToken, Introspection];

fn path(claim: &str) -> ClaimPath {
    ClaimPath::parse(claim).expect("built-in claim paths are valid")
}

pub(super) fn plain(mapping: Mapping, targets: &[TokenTarget]) -> ProtocolMapper {
    ProtocolMapper::new(mapping, targets.iter().copied())
}

pub(super) fn user(field: UserField, claim: &str, claim_type: ClaimType) -> ProtocolMapper {
    plain(
        Mapping::User(UserClaim {
            field,
            claim: Claim::new(path(claim), claim_type),
        }),
        ALL_TOKENS,
    )
}

pub(super) fn user_attribute(
    attribute: &str,
    claim: &str,
    claim_type: ClaimType,
) -> ProtocolMapper {
    user(
        UserField::Attribute(
            attribute
                .parse()
                .expect("built-in attribute names are valid"),
        ),
        claim,
        claim_type,
    )
}

pub(super) fn realm_roles() -> ProtocolMapper {
    plain(
        Mapping::RealmRoles(RealmRolesClaim {
            claim: path(claim::REALM_ROLES),
            prefix: None,
        }),
        ACCESS_TOKEN,
    )
}

pub(super) fn client_roles() -> ProtocolMapper {
    plain(
        Mapping::ClientRoles(ClientRolesClaim {
            claim: path(claim::CLIENT_ROLES),
            client: None,
            prefix: None,
        }),
        ACCESS_TOKEN,
    )
}

pub(super) fn organizations() -> ProtocolMapper {
    plain(
        Mapping::Organizations(OrganizationsClaim {
            claim: path(claim::ORGANIZATION),
            format: OrganizationFormat::Aliases,
        }),
        ID_AND_ACCESS_TOKEN,
    )
}
