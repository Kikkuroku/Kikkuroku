use axum::http::{Method, StatusCode};
use kc_model::{Group, GroupId};

use super::{KEYCLOAK, Server};

/// One more group than a listing answers when it names no `max`.
const GROUPS: usize = 101;
const DEFAULT_PAGE: usize = 100;

async fn listed(server: &Server, query: &str) -> usize {
    let answer = server
        .call(Method::GET, &format!("{KEYCLOAK}/groups{query}"), None)
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{query}: {}", answer.body);
    answer.body.as_array().unwrap().len()
}

#[tokio::test]
async fn compatible_listings_answer_a_bounded_page() {
    let server = Server::new().await;
    let tx = server.store.begin(server.tenant.context()).await.unwrap();
    for index in 0..GROUPS {
        let name = format!("group-{index:03}").parse().unwrap();
        tx.groups()
            .create(Group::new(
                GroupId::generate(),
                server.realm.context(),
                name,
            ))
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();

    assert_eq!(listed(&server, "").await, DEFAULT_PAGE, "no max");
    assert_eq!(
        listed(&server, "?max=abc").await,
        DEFAULT_PAGE,
        "an unreadable max"
    );
    assert_eq!(listed(&server, "?max=2").await, 2);
    assert_eq!(listed(&server, "?first=100&max=5").await, 1);
    for all in ["?max=-1", "?max=4294967295", "?max=99999999999999999999"] {
        assert_eq!(listed(&server, all).await, GROUPS, "{all}: up to the cap");
    }
}
