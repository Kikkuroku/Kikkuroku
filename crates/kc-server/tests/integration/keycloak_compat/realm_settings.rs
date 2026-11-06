//! The realm settings of Keycloak realm exports: lifespans, sessions, login switches, brute-force
//! detection, the OTP and the password policy.

use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::{Method, Request, StatusCode};
use kc_crypto::UnverifiedJws;
use kc_media::MediaType;
use serde_json::{Value, json};

use super::{Server, keycloak_export};

const REALMS: &str = "/t/system/admin/realms";
const SECRET: &str = "backend-secret-from-keycloak-with-40-chars";

/// Keycloak's export of `realm` with its settings as Keycloak writes them, `changed` on top.
fn configured(realm: &str, changed: &Value) -> Value {
    let mut export = keycloak_export(realm, SECRET);
    let lifespans = json!({
        "accessTokenLifespan": 120, "accessCodeLifespan": 60, "accessCodeLifespanLogin": 1800,
        "accessCodeLifespanUserAction": 300, "revokeRefreshToken": false, "notBefore": 0,
        "defaultSignatureAlgorithm": "RS256",
        "ssoSessionIdleTimeout": 900, "ssoSessionMaxLifespan": 7200, "rememberMe": true,
        "ssoSessionIdleTimeoutRememberMe": 0, "ssoSessionMaxLifespanRememberMe": 604_800,
        "offlineSessionIdleTimeout": 2_592_000, "offlineSessionMaxLifespanEnabled": false,
        "offlineSessionMaxLifespan": 5_184_000, "clientSessionIdleTimeout": 0,
    });
    let logins = json!({
        "registrationAllowed": true, "registrationEmailAsUsername": false,
        "loginWithEmailAllowed": false, "duplicateEmailsAllowed": false, "verifyEmail": false,
        "resetPasswordAllowed": true, "editUsernameAllowed": false,
        "bruteForceProtected": true, "permanentLockout": true, "maxTemporaryLockouts": 2,
        "bruteForceStrategy": "LINEAR", "failureFactor": 5, "waitIncrementSeconds": 60,
        "maxFailureWaitSeconds": 900, "quickLoginCheckMilliSeconds": 1000,
        "minimumQuickLoginWaitSeconds": 60, "maxDeltaTimeSeconds": 43_200,
        "maxSecondaryAuthFailures": 0,
    });
    let credentials = json!({
        "otpPolicyType": "totp", "otpPolicyAlgorithm": "HmacSHA256", "otpPolicyInitialCounter": 0,
        "otpPolicyDigits": 8, "otpPolicyLookAheadWindow": 1, "otpPolicyPeriod": 30,
        "otpPolicyCodeReusable": false,
        "passwordPolicy": "length(12) and notEmail and hashIterations(210000) and maxAuthAge(600)",
    });
    let others = json!({
        "eventsEnabled": true, "eventsExpiration": 86_400,
        "eventsListeners": ["jboss-logging", "email"], "adminEventsEnabled": true,
        "adminEventsDetailsEnabled": false, "internationalizationEnabled": true,
        "supportedLocales": ["en", "pl"], "defaultLocale": "pl",
        "browserSecurityHeaders": {"xFrameOptions": "DENY", "xRobotsTag": ""},
        "oauth2DeviceCodeLifespan": 900, "oauth2DevicePollingInterval": 5,
        "attributes": {"cibaBackchannelTokenDeliveryMode": "poll", "cibaExpiresIn": "300",
                       "cibaInterval": "5", "parRequestUriLifespan": "90",
                       "acr.loa.map": "{\"silver\":\"1\",\"gold\":2}",
                       "adminEventsExpiration": "604800"},
    });
    let keys = json!({
        "webAuthnPolicyRpEntityName": "keycloak",
        "webAuthnPolicySignatureAlgorithms": ["ES256", "RS256"],
        "webAuthnPolicyRpId": "", "webAuthnPolicyAttestationConveyancePreference": "not specified",
        "webAuthnPolicyAuthenticatorAttachment": "cross-platform",
        "webAuthnPolicyRequireResidentKey": "not specified",
        "webAuthnPolicyUserVerificationRequirement": "not specified",
        "webAuthnPolicyCreateTimeout": 0, "webAuthnPolicyAvoidSameAuthenticatorRegister": false,
        "webAuthnPolicyAcceptableAaguids": [], "webAuthnPolicyExtraOrigins": [],
        "webAuthnPolicyPasswordlessRpEntityName": "keycloak",
        "webAuthnPolicyPasswordlessSignatureAlgorithms": ["ES256", "RS256"],
        "webAuthnPolicyPasswordlessResidentKey": "Required",
        "webAuthnPolicyPasswordlessUserVerificationRequirement": "required",
        "webAuthnPolicyPasswordlessPasskeysEnabled": true,
    });
    let fields = export.as_object_mut().unwrap();
    let parts = [
        lifespans,
        logins,
        credentials,
        others,
        keys,
        changed.clone(),
    ];
    fields.extend(
        parts
            .iter()
            .flat_map(|part| part.as_object().unwrap().clone()),
    );
    export
}

async fn group(server: &Server, realm: &str, group: &str) -> Value {
    let path = format!("/t/system/admin/v1/realms/{realm}/settings/{group}");
    let answer = server.call(Method::GET, &path, None).await;
    assert_eq!(answer.status, StatusCode::OK, "{group}: {}", answer.body);
    answer.body
}

#[tokio::test]
async fn realm_settings_move_in_with_the_realm() {
    let server = Server::new().await;
    let created = server
        .call(Method::POST, REALMS, Some(configured("set", &json!({}))))
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let sessions = group(&server, "set", "sessions").await;
    assert_eq!(
        (&sessions["sso"], &sessions["rememberMe"]),
        (
            &json!({"idleSeconds": 900, "maxLifespanSeconds": 7200}),
            &json!({"idleSeconds": 900, "maxLifespanSeconds": 604_800})
        )
    );
    let login = group(&server, "set", "login").await;
    assert_eq!(login["userRegistration"], true);
    assert_eq!(
        login["email"],
        json!({"usage": "unique", "loginWithEmail": false})
    );
    let brute_force = group(&server, "set", "brute-force").await;
    assert_eq!(
        (
            &brute_force["protection"],
            &brute_force["failureFactor"],
            &brute_force["backoff"]
        ),
        (&json!("enabled"), &json!(5), &json!("linear"))
    );
    assert_eq!(
        brute_force["lockout"],
        json!({"mode": "permanent_after", "temporaryLockouts": 2})
    );
    let otp = group(&server, "set", "otp-policy").await;
    assert_eq!(
        (&otp["algorithm"], &otp["digits"]),
        (&json!("sha256"), &json!(8))
    );
    let password = group(&server, "set", "password-policy").await;
    assert_eq!(
        (&password["minLength"], &password["notEmail"]),
        (&json!(12), &json!(true))
    );
    let account = group(&server, "set", "account").await;
    assert_eq!(account["reauthenticationSeconds"], 600);
    let token = Server::send_on(
        &server.app,
        Request::post("/t/system/realms/set/protocol/openid-connect/token")
            .header(CONTENT_TYPE, MediaType::FormUrlEncoded.as_str())
            .body(Body::from(format!(
                "grant_type=client_credentials&client_id=backend&client_secret={SECRET}"
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(token.status, StatusCode::OK, "{}", token.body);
    assert_eq!(token.body["expires_in"], 120);
    let jws = UnverifiedJws::parse(token.body["access_token"].as_str().unwrap()).unwrap();
    let claims: Value = serde_json::from_slice(jws.untrusted_payload()).unwrap();
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        120
    );
}

#[tokio::test]
async fn further_settings_move_in_with_the_realm() {
    let server = Server::new().await;
    let created = server
        .call(
            Method::POST,
            REALMS,
            Some(configured("further", &json!({}))),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let events = group(&server, "further", "events").await;
    assert_eq!(
        events,
        json!({"listeners": ["email"], "loginEvents": {"expirationSeconds": 86_400},
               "adminEvents": {"includeRepresentation": false, "expirationSeconds": 604_800}})
    );
    let locales = group(&server, "further", "locales").await;
    assert_eq!(
        locales,
        json!({"defaultLocale": "pl", "supportedLocales": ["en", "pl"]})
    );
    let headers = group(&server, "further", "security-headers").await;
    assert_eq!(
        (&headers["xFrameOptions"], &headers["xRobotsTag"]),
        (&json!("DENY"), &Value::Null)
    );
    let oauth = group(&server, "further", "oauth").await;
    assert_eq!(
        (
            &oauth["ciba"]["expiresInSeconds"],
            &oauth["par"]["requestUriLifespanSeconds"],
            &oauth["device"]["codeLifespanSeconds"]
        ),
        (&json!(300), &json!(90), &json!(900))
    );
    let acr = group(&server, "further", "acr-levels").await;
    assert_eq!(acr["acrLevels"], json!({"gold": 2, "silver": 1}));
    let webauthn = group(&server, "further", "webauthn").await;
    assert_eq!(
        (
            &webauthn["passkeysEnabled"],
            &webauthn["secondFactor"]["relyingPartyName"],
            &webauthn["secondFactor"]["authenticatorAttachment"],
            &webauthn["passwordless"]["residentKey"]
        ),
        (
            &json!(true),
            &json!("keycloak"),
            &json!("cross-platform"),
            &json!("required")
        )
    );
}

#[tokio::test]
async fn settings_without_counterpart_fail_the_import() {
    let server = Server::new().await;
    for (realm, changed, named) in [
        (
            "denylisted",
            json!({"passwordPolicy": "length(8) and passwordBlacklist(top.txt)"}),
            "passwordBlacklist",
        ),
        (
            "hashed",
            json!({"otpPolicyAlgorithm": "HmacMD5"}),
            "HmacMD5",
        ),
        (
            "pinged",
            json!({"attributes": {"cibaBackchannelTokenDeliveryMode": "push"}}),
            "cibaBackchannelTokenDeliveryMode",
        ),
        ("seven", json!({"otpPolicyDigits": 7}), "unsupported"),
        (
            "named",
            json!({"passwordPolicy": "notUsername"}),
            "invalidPasswordNotUsernameMessage",
        ),
    ] {
        let refused = server
            .call(Method::POST, REALMS, Some(configured(realm, &changed)))
            .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{realm}");
        assert!(
            refused.body.to_string().contains(named),
            "{realm}: {}",
            refused.body
        );
        let gone = server
            .call(Method::GET, &format!("{REALMS}/{realm}"), None)
            .await;
        assert_eq!(gone.status, StatusCode::NOT_FOUND, "{realm}");
    }
}

#[tokio::test]
async fn user_profiles_move_in_before_their_users() {
    let server = Server::new().await;
    let profile = json!({
        "attributes": [
            {"name": "username", "validations": {"length": {"min": "3", "max": "255"}}},
            {"name": "email", "validations": {"email": {}}},
            {"name": "department", "displayName": "Department",
             "validations": {"length": {"max": "64"}},
             "permissions": {"view": ["admin", "user"], "edit": ["admin"]}},
        ],
    });
    let mut export = keycloak_export("profiled", SECRET);
    export["components"] = json!({"org.keycloak.userprofile.UserProfileProvider": [{
        "providerId": "declarative-user-profile",
        "config": {"kc.user.profile.config": [profile.to_string()]},
    }]});
    export["users"][0]["attributes"] = json!({"department": ["sales"]});
    let created = server.call(Method::POST, REALMS, Some(export)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let native = group(&server, "profiled", "user-profile").await;
    assert_eq!(native["attributes"][2]["name"], "department");
    assert_eq!(
        native["attributes"][2]["validations"],
        json!([{"type": "length", "min": null, "max": 64}])
    );
    let keycloak = server
        .call(
            Method::GET,
            &format!("{REALMS}/profiled/users/profile"),
            None,
        )
        .await;
    assert_eq!(keycloak.status, StatusCode::OK, "{}", keycloak.body);
    assert_eq!(keycloak.body["attributes"][2]["displayName"], "Department");
    let users = server
        .call(
            Method::GET,
            &format!("{REALMS}/profiled/users?username=alice&exact=true"),
            None,
        )
        .await;
    assert_eq!(
        users.body[0]["attributes"]["department"],
        json!(["sales"]),
        "{}",
        users.body
    );
}

#[tokio::test]
async fn unreadable_user_profiles_fail_the_import() {
    let server = Server::new().await;
    let mut export = keycloak_export("broken-profile", SECRET);
    export["components"] = json!({"org.keycloak.userprofile.UserProfileProvider": [{
        "config": {"kc.user.profile.config": ["{\"attributes\": [{\"displayName\": \"x\"}]}"]},
    }]});
    let refused = server.call(Method::POST, REALMS, Some(export)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert!(
        refused.body.to_string().contains("kc.user.profile.config"),
        "{}",
        refused.body
    );
    let gone = server
        .call(Method::GET, &format!("{REALMS}/broken-profile"), None)
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
}
