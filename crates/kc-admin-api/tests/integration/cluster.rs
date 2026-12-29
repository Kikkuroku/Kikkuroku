use crate::common::{ADMIN_REALM, Harness, SYSTEM, TENANT};
use axum::http::StatusCode;
use kc_model::vocabulary::management::role;
use kc_model::{
    CheckStatus, InstanceCheck, InstanceId, InstanceReport, JobLease, JobName, TimeDelta, Timestamp,
};
use serde_json::json;

const CLUSTER: &str = "/t/system/admin/v1/cluster";

fn report(instance: InstanceId, version: &str, minutes_ago: i64) -> InstanceReport {
    let now = Timestamp::now();
    InstanceReport {
        instance,
        version: version.to_owned(),
        started_at: now - TimeDelta::hours(1),
        reported_at: now - TimeDelta::minutes(minutes_ago),
        checks: vec![InstanceCheck {
            name: "cache".to_owned(),
            status: CheckStatus::Degraded,
            detail: Some("reads bypass the cache".to_owned()),
        }],
    }
}

#[tokio::test]
async fn operators_see_every_instance_that_reported_recently() {
    let harness = Harness::new().await;
    let (old, new, gone) = (
        InstanceId::generate(),
        InstanceId::generate(),
        InstanceId::generate(),
    );
    let sys = harness.store.begin_system().await.unwrap();
    for stored in [
        report(old, "0.1.0", 0),
        report(new, "0.1.1", 1),
        report(gone, "0.1.0", 30),
    ] {
        sys.instance_reports().put(stored).await.unwrap();
    }
    let now = Timestamp::now();
    sys.job_leases()
        .acquire(
            JobLease::new(
                JobName::parse("purge").unwrap(),
                new,
                now + TimeDelta::minutes(1),
            ),
            now,
        )
        .await
        .unwrap();
    sys.commit().await.unwrap();

    let operator = harness
        .token(SYSTEM, ADMIN_REALM, &[role::VIEW_TENANTS])
        .await;
    let cluster = harness.get(CLUSTER, &operator).await;
    assert_eq!(cluster.status, StatusCode::OK, "{}", cluster.body);
    let instances = cluster.body["instances"].as_array().unwrap();
    assert_eq!(instances.len(), 2, "the silent instance is not listed");
    let of = |id: InstanceId| {
        instances
            .iter()
            .find(|instance| instance["id"] == json!(id))
            .unwrap()
    };
    assert_eq!(of(old)["version"], "0.1.0");
    assert_eq!(of(new)["version"], "0.1.1");
    assert_eq!(of(new)["jobs"], json!(["purge"]));
    assert_eq!(of(old)["jobs"], json!([]));
    assert_eq!(
        of(old)["checks"],
        json!([{"name": "cache", "status": "degraded", "detail": "reads bypass the cache"}])
    );

    harness.add_realm(TENANT, ADMIN_REALM).await;
    let tenant_admin = harness
        .token(TENANT, ADMIN_REALM, &[role::REALM_ADMIN])
        .await;
    assert!(
        harness
            .get(CLUSTER, &tenant_admin)
            .await
            .status
            .is_client_error()
    );
}
