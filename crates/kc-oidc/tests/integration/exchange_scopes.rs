//! Token exchange stays within the scopes the subject token's grant held, also for scopes
//! that are never written to the `scope` claim.

use kc_model::{
    Claim, ClaimType, Client, ClientScope, ClientScopeId, HardcodedClaim, MapperContainer, Mapping,
    ProtocolMapper, ScopeBinding, Timestamp, TokenTarget,
};
use kc_oidc::vocabulary::exchanged_token_type;
use kc_oidc::{AccessToken, Reason, verify};

use super::grants::{Fixture, login, reason};
use super::organizations::{exchange, exchanging};

const VETTING: &str = "vetting";
const VETTED: &str = "vetted";
const YES: &str = "yes";
const ASKED: &str = "openid vetting";
const PLAIN: &str = "openid";

/// The realm scope `vetting`, never shown in `scope`, saying that everybody is vetted.
async fn vetting(f: &Fixture) -> ClientScope {
    let scope = ClientScope {
        include_in_token_scope: false,
        ..ClientScope::new(
            ClientScopeId::generate(),
            f.realm.context(),
            VETTING.parse().unwrap(),
        )
    }
    .with_mapper(
        VETTED.parse().unwrap(),
        ProtocolMapper::new(
            Mapping::Hardcoded(HardcodedClaim {
                value: YES.to_owned(),
                claim: Claim::new(VETTED.parse().unwrap(), ClaimType::String),
            }),
            [TokenTarget::AccessToken],
        ),
    );
    f.create(async |tx| tx.client_scopes().create(scope).await.unwrap())
        .await
}

async fn bound(f: &Fixture, client: Client, scope: &ClientScope, binding: ScopeBinding) -> Client {
    f.create(async |tx| {
        tx.clients()
            .update(client.with_scope(scope.id, binding))
            .await
            .unwrap()
    })
    .await
}

async fn vetted(f: &Fixture, access_token: &str) -> bool {
    let token: AccessToken = verify(access_token, f.keys().await.as_ref()).unwrap();
    token.claims.get(VETTED).is_some_and(|value| value == YES)
}

#[tokio::test]
async fn optional_scopes_outside_the_scope_claim_need_the_subject_tokens_grant() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let scope = vetting(&f).await;
    let login = login(&f, now, &[]).await;
    let (backend, _, subject) = exchanging(&f, login, now).await;
    let backend = bound(&f, backend, &scope, ScopeBinding::Optional).await;

    let asked = exchange(&subject, ASKED, exchanged_token_type::ACCESS_TOKEN);
    assert_eq!(
        reason(f.token(&backend, &asked, now).await),
        Reason::ScopesOutsideGrant(vec![VETTING.to_owned()])
    );
    let plain = exchange(&subject, PLAIN, exchanged_token_type::ACCESS_TOKEN);
    let exchanged = f.token(&backend, &plain, now).await.unwrap();
    assert!(!vetted(&f, &exchanged.access_token).await);

    let backend = bound(&f, backend, &scope, ScopeBinding::Default).await;
    let exchanged = f.token(&backend, &plain, now).await.unwrap();
    assert!(
        vetted(&f, &exchanged.access_token).await,
        "the client's default scopes come with every exchange"
    );
}

#[tokio::test]
async fn optional_scopes_outside_the_scope_claim_are_exchanged_when_the_login_held_them() {
    let f = Fixture::new().await;
    let now = Timestamp::now();
    let scope = vetting(&f).await;
    let login = login(&f, now, &[VETTING]).await;
    let (backend, _, subject) = exchanging(&f, login, now).await;
    let backend = bound(&f, backend, &scope, ScopeBinding::Optional).await;

    let asked = exchange(&subject, ASKED, exchanged_token_type::ACCESS_TOKEN);
    let exchanged = f.token(&backend, &asked, now).await.unwrap();
    assert!(vetted(&f, &exchanged.access_token).await);
}
