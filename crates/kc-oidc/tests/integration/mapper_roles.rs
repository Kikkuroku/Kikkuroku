//! Roles protocol mappers add to tokens keep to the client's role scope.

use kc_model::{
    Client, GrantType, HardcodedRole, MapperContainer, Mapping, ProtocolMapper, Role,
    RoleContainer, RoleId, ScopeContainer, Timestamp, TokenTarget,
};
use kc_oidc::vocabulary::param;
use kc_oidc::{AccessToken, verify};
use serde_json::json;

use super::grants::{Fixture, backend};

const AUDITOR: &str = "auditor";

/// Whether the tokens `client` gets for itself name the role no user holds.
async fn names_auditor(f: &Fixture, client: &Client) -> bool {
    let grant = [(param::GRANT_TYPE, GrantType::ClientCredentials.as_str())];
    let response = f.token(client, &grant, Timestamp::now()).await.unwrap();
    let token: AccessToken = verify(&response.access_token, f.keys().await.as_ref()).unwrap();
    token
        .claims
        .get("realm_access")
        .and_then(|access| access["roles"].as_array())
        .is_some_and(|roles| roles.contains(&json!(AUDITOR)))
}

#[tokio::test]
async fn hardcoded_roles_reach_tokens_only_within_the_role_scope() {
    let f = Fixture::new().await;
    let (client, _) = backend(&f, Timestamp::now()).await;
    let role = Role::new(
        RoleId::generate(),
        f.realm.context(),
        RoleContainer::Realm,
        AUDITOR.parse().unwrap(),
    );
    let role = f
        .create(async |tx| tx.roles().create(role).await.unwrap().id)
        .await;
    let client = client.with_mapper(
        AUDITOR.parse().unwrap(),
        ProtocolMapper::new(
            Mapping::HardcodedRole(HardcodedRole { role }),
            TokenTarget::ALL,
        ),
    );
    assert!(names_auditor(&f, &client).await, "full scope");

    let scoped = Client {
        full_scope_allowed: false,
        ..client
    };
    assert!(!names_auditor(&f, &scoped).await);
    let mapped = scoped.with_scope_mapping(role);
    assert!(names_auditor(&f, &mapped).await, "mapped to the client");
}
