use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

use figment::Jail;
use kc_model::{Limit, RequestRate, Secret, TenantLimits};
use url::Url;

use super::*;
use crate::tenancy::TenantResolution;

const CONFIG_FILE: &str = "kc.toml";
const AUDIT: &str = "audit";
const AUDIT_SECTION: &str = "[extensions.audit]\nurl = \"https://audit.example\"\n";
const AUDIT_URL: &str = "https://audit.example";
const AUDIT_MODE_VARIABLE: &str = "KC_EXTENSIONS__AUDIT__MODE";
const AUDIT_MODE: &str = "nightly";
const URL_KEY: &str = "url";
const MODE_KEY: &str = "mode";

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn extension_sections_come_from_the_file_and_the_environment() {
    Jail::expect_with(|jail| {
        jail.create_file(CONFIG_FILE, AUDIT_SECTION)?;
        jail.set_env(AUDIT_MODE_VARIABLE, AUDIT_MODE);
        let config: ServerConfig = ServerConfig::figment(Some(Path::new(CONFIG_FILE))).extract()?;
        let section = &config.extensions[AUDIT];
        assert_eq!(section[URL_KEY], serde_json::json!(AUDIT_URL));
        assert_eq!(section[MODE_KEY], serde_json::json!(AUDIT_MODE));
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn a_json_file_is_read_as_json() {
    Jail::expect_with(|jail| {
        jail.create_file(
            "kc.json",
            r#"{"shutdown": {"delay_secs": 10}, "storage": {"kind": "postgres", "url": "postgres://db", "migrations": "verify"}}"#,
        )?;
        jail.set_env("KC_SHUTDOWN__TIMEOUT_SECS", "25");
        let config: ServerConfig = ServerConfig::figment(Some(Path::new("kc.json"))).extract()?;
        assert_eq!(
            config.shutdown,
            ShutdownConfig {
                delay_secs: 10,
                timeout_secs: 25
            }
        );
        assert!(matches!(
            config.storage,
            StorageConfig::Postgres {
                migrations: Migrations::Verify,
                ..
            }
        ));
        assert_eq!(FileFormat::of(Path::new("kc.JSON")), FileFormat::Json);
        assert_eq!(FileFormat::of(Path::new("kc.toml")), FileFormat::Toml);
        assert_eq!(FileFormat::of(Path::new("kc")), FileFormat::Toml);
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn environment_overrides_file_and_defaults() {
    Jail::expect_with(|jail| {
        jail.create_file("kc.toml", "[http]\nbind = \"127.0.0.1:9000\"\n[storage]\nkind = \"postgres\"\nurl = \"postgres://db\"\n")?;
        jail.set_env("KC_HTTP__PUBLIC_URL", "https://auth.example.com");
        jail.set_env("KC_TENANCY__RESOLUTION__MODE", "host");
        jail.set_env("KC_TENANCY__RESOLUTION__DOMAIN", "auth.example.com");
        jail.set_env("KC_BACKCHANNEL_LOGOUT__ATTEMPTS", "5");
        let config: ServerConfig = ServerConfig::figment(Some(Path::new("kc.toml"))).extract()?;
        assert_eq!(config.http.bind, SocketAddr::from(([127, 0, 0, 1], 9000)));
        assert_eq!(config.http.public_url.as_str(), "https://auth.example.com/");
        assert!(matches!(config.storage, StorageConfig::Postgres { .. }));
        assert!(matches!(
            config.tenancy.resolution,
            TenantResolution::Host { .. }
        ));
        assert_eq!(config.jobs, JobsConfig::default());
        assert_eq!(config.management, ManagementConfig::default());
        assert_eq!(
            config
                .backchannel_logout
                .map(|backchannel| (backchannel.attempts.get(), backchannel.timeout_secs)),
            Some((5, defaults::BACKCHANNEL_TIMEOUT_SECS))
        );
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn health_settings_come_from_the_file_and_the_environment() {
    Jail::expect_with(|jail| {
        jail.create_file(CONFIG_FILE, "[health]\ninterval_secs = 10\n")?;
        jail.set_env("KC_HEALTH__MAX_CLOCK_SKEW_MILLIS", "500");
        let config: ServerConfig = ServerConfig::figment(Some(Path::new(CONFIG_FILE))).extract()?;
        assert_eq!(
            config.health,
            HealthConfig {
                interval_secs: NonZeroU64::new(10).unwrap(),
                max_clock_skew_millis: NonZeroU64::new(500).unwrap(),
                ..HealthConfig::default()
            }
        );
        assert_eq!(HealthConfig::default().interval_secs.get(), 5);
        assert_eq!(HealthConfig::default().max_clock_skew_millis.get(), 2_000);
        assert_eq!(HealthConfig::default().pool_saturation_percent.get(), 90);
        assert_eq!(HealthConfig::default().outbox_lag_secs.get(), 300);
        assert_eq!(HealthConfig::default().component_failure_percent.get(), 50);
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn storage_encryption_keys_come_from_the_file_and_the_environment() {
    Jail::expect_with(|jail| {
        jail.create_file(
            CONFIG_FILE,
            "[storage]\nkind = \"postgres\"\nurl = \"postgres://db\"\n[storage.encryption.key]\nid = \"2026-10\"\nfile = \"/run/keys/2026-10\"\n",
        )?;
        jail.set_env("KC_STORAGE__POOL__MAX_CONNECTIONS", "25");
        jail.set_env("KC_STORAGE__MIGRATIONS", "verify");
        jail.set_env("KC_STORAGE__POOL__STATEMENT_TIMEOUT_SECS", "15");
        jail.set_env(
            "KC_STORAGE__ENCRYPTION__PREVIOUS",
            "[{id=\"2026-01\",file=\"/run/keys/2026-01\"}]",
        );
        let config: ServerConfig = ServerConfig::figment(Some(Path::new(CONFIG_FILE))).extract()?;
        let key = |id: &str, file: &str| KeyConfig {
            id: KeyId::try_from(id.to_owned()).unwrap(),
            source: KeySource::File {
                file: PathBuf::from(file),
            },
        };
        assert_eq!(
            config.storage,
            StorageConfig::Postgres {
                url: Secret::new("postgres://db"),
                encryption: Some(EncryptionConfig {
                    key: key("2026-10", "/run/keys/2026-10"),
                    previous: vec![key("2026-01", "/run/keys/2026-01")],
                    accept_unsealed: false,
                }),
                pool: PoolConfig {
                    max_connections: NonZeroU32::new(25).unwrap(),
                    statement_timeout_secs: NonZeroU64::new(15).unwrap(),
                    ..PoolConfig::default()
                },
                migrations: Migrations::Verify,
                privileged_role: PrivilegedRole::Refuse,
            }
        );
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn azure_key_vault_keys_take_their_secret_from_a_reference() {
    Jail::expect_with(|jail| {
        jail.create_file("client-secret", "s3cret\n")?;
        jail.create_file(
            CONFIG_FILE,
            "[storage]\nkind = \"postgres\"\nurl = \"postgres://db\"\n[storage.encryption.key]\nid = \"azure-1\"\n[storage.encryption.key.azure_key_vault]\nvault = \"https://acme-iam.vault.azure.net\"\nkey = \"kikkuroku\"\ncredentials = { method = \"client_secret\", tenant_id = \"acme.onmicrosoft.com\", client_id = \"0b1c2d3e\", client_secret = \"file:client-secret\" }\n",
        )?;
        let config: ServerConfig = ServerConfig::figment(Some(Path::new(CONFIG_FILE))).extract()?;
        let StorageConfig::Postgres {
            encryption: Some(encryption),
            ..
        } = config.storage
        else {
            return Err("no encryption".into());
        };
        let KeySource::AzureKeyVault { azure_key_vault } = encryption.key.source else {
            return Err("an Azure key".into());
        };
        let name = |name: &str| AzureName::try_from(name.to_owned()).unwrap();
        assert_eq!(
            azure_key_vault.credentials,
            AzureCredentialsConfig::ClientSecret {
                tenant_id: name("acme.onmicrosoft.com"),
                client_id: name("0b1c2d3e"),
                client_secret: Secret::new("s3cret"),
            }
        );
        assert_eq!(azure_key_vault.key, name("kikkuroku"));
        assert_eq!(azure_key_vault.resource, None);
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn gcp_kms_keys_come_from_the_environment() {
    Jail::expect_with(|jail| {
        jail.create_file(
            CONFIG_FILE,
            "[storage]\nkind = \"postgres\"\nurl = \"postgres://db\"\n[storage.encryption.key]\nid = \"gcp-1\"\n",
        )?;
        jail.set_env(
            "KC_STORAGE__ENCRYPTION__KEY__GCP_KMS",
            "{key=\"projects/acme-iam/locations/europe-west3/keyRings/kikkuroku/cryptoKeys/kek\",credentials={method=\"service_account\",key_file=\"/run/secrets/kek-sa.json\"}}",
        );
        let config: ServerConfig = ServerConfig::figment(Some(Path::new(CONFIG_FILE))).extract()?;
        let StorageConfig::Postgres {
            encryption: Some(encryption),
            ..
        } = config.storage
        else {
            return Err("no encryption".into());
        };
        assert_eq!(
            encryption.key.source,
            KeySource::GcpKms {
                gcp_kms: Box::new(GcpKmsConfig {
                    key: GcpKeyName::try_from(
                        "projects/acme-iam/locations/europe-west3/keyRings/kikkuroku/cryptoKeys/kek"
                            .to_owned()
                    )
                    .unwrap(),
                    endpoint: None,
                    credentials: GcpCredentialsConfig::ServiceAccount {
                        key_file: PathBuf::from("/run/secrets/kek-sa.json"),
                    },
                    ca_file: None,
                    timeout_secs: NonZeroU64::new(5).unwrap(),
                }),
            }
        );
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn aws_kms_keys_take_their_keys_from_references() {
    Jail::expect_with(|jail| {
        jail.create_file(
            CONFIG_FILE,
            "[storage]\nkind = \"postgres\"\nurl = \"postgres://db\"\n[storage.encryption.key]\nid = \"aws-1\"\n[storage.encryption.key.aws_kms]\nkey = \"alias/kikkuroku\"\nregion = \"eu-central-1\"\ncredentials = { method = \"keys\", access_key_id = \"env:AWS_ACCESS_KEY_ID\", secret_access_key = \"env:AWS_SECRET_ACCESS_KEY\" }\n",
        )?;
        jail.set_env("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE");
        jail.set_env("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI");
        jail.set_env(
            "KC_STORAGE__ENCRYPTION__PREVIOUS",
            "[{id=\"aws-0\",aws_kms={key=\"alias/old\",region=\"eu-west-1\",endpoint=\"https://vpce.kms.example\",credentials={method=\"web_identity\",role_arn=\"arn:aws:iam::111122223333:role/kikkuroku\",token_file=\"/var/run/secrets/eks.amazonaws.com/serviceaccount/token\"}}}]",
        );
        let config: ServerConfig = ServerConfig::figment(Some(Path::new(CONFIG_FILE))).extract()?;
        let StorageConfig::Postgres {
            encryption: Some(encryption),
            ..
        } = config.storage
        else {
            return Err("no encryption".into());
        };
        let name = |name: &str| AwsName::try_from(name.to_owned()).unwrap();
        assert_eq!(
            encryption.key.source,
            KeySource::AwsKms {
                aws_kms: Box::new(AwsKmsConfig {
                    key: name("alias/kikkuroku"),
                    region: AwsRegion::try_from("eu-central-1".to_owned()).unwrap(),
                    endpoint: None,
                    credentials: AwsCredentialsConfig::Keys {
                        access_key_id: Secret::new("AKIDEXAMPLE"),
                        secret_access_key: Secret::new("wJalrXUtnFEMI"),
                        session_token: None,
                    },
                    ca_file: None,
                    timeout_secs: NonZeroU64::new(5).unwrap(),
                }),
            }
        );
        let [previous] = encryption.previous.as_slice() else {
            return Err("one previous key".into());
        };
        let KeySource::AwsKms { aws_kms } = &previous.source else {
            return Err("an AWS KMS key".into());
        };
        assert_eq!(
            aws_kms.credentials,
            AwsCredentialsConfig::WebIdentity {
                role_arn: name("arn:aws:iam::111122223333:role/kikkuroku"),
                token_file: PathBuf::from(
                    "/var/run/secrets/eks.amazonaws.com/serviceaccount/token"
                ),
                session_name: name("kikkuroku"),
                sts_endpoint: None,
            }
        );
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn transit_keys_come_from_the_file_and_the_environment() {
    Jail::expect_with(|jail| {
        jail.create_file(
            CONFIG_FILE,
            "[storage]\nkind = \"postgres\"\nurl = \"postgres://db\"\n[storage.encryption.key]\nid = \"openbao-1\"\n[storage.encryption.key.transit]\naddress = \"https://openbao.example:8200\"\nkey = \"kikkuroku\"\nauth = { method = \"jwt\", mount = \"kubernetes\", role = \"kikkuroku\", jwt_file = \"/var/run/secrets/openbao/token\" }\n",
        )?;
        jail.set_env("KC_STORAGE__ENCRYPTION__KEY__TRANSIT__NAMESPACE", "team/a");
        jail.set_env(
            "KC_STORAGE__ENCRYPTION__PREVIOUS",
            "[{id=\"2026-01\",transit={address=\"http://127.0.0.1:8200\",mount=\"kms/transit\",key=\"old\",auth={method=\"token\",token_file=\"/run/token\"}}}]",
        );
        let config: ServerConfig = ServerConfig::figment(Some(Path::new(CONFIG_FILE))).extract()?;
        let StorageConfig::Postgres {
            encryption: Some(encryption),
            ..
        } = config.storage
        else {
            return Err("no encryption".into());
        };
        let path = |path: &str| TransitPath::try_from(path.to_owned()).unwrap();
        assert_eq!(
            encryption.key,
            KeyConfig {
                id: KeyId::try_from("openbao-1".to_owned()).unwrap(),
                source: KeySource::Transit {
                    transit: Box::new(TransitConfig {
                        address: Url::parse("https://openbao.example:8200").unwrap(),
                        mount: path("transit"),
                        key: path("kikkuroku"),
                        namespace: Some(path("team/a")),
                        auth: TransitAuth::Jwt {
                            mount: path("kubernetes"),
                            role: path("kikkuroku"),
                            jwt_file: PathBuf::from("/var/run/secrets/openbao/token"),
                        },
                        ca_file: None,
                        timeout_secs: NonZeroU64::new(5).unwrap(),
                    }),
                },
            }
        );
        let [previous] = encryption.previous.as_slice() else {
            return Err("one previous key".into());
        };
        let KeySource::Transit { transit } = &previous.source else {
            return Err("a Transit key".into());
        };
        assert_eq!(
            transit.mount.segments().collect::<Vec<_>>(),
            ["kms", "transit"]
        );
        assert_eq!(
            transit.auth,
            TransitAuth::Token {
                token_file: PathBuf::from("/run/token")
            }
        );
        Ok(())
    });
}

#[test]
fn transit_paths_are_segments_of_safe_characters() {
    let path = |path: &str| TransitPath::try_from(path.to_owned());
    assert!(path("transit").is_ok());
    assert!(path("kms/transit-2.eu_1").is_ok());
    for refused in [
        "", "/transit", "transit/", "a//b", "..", "a/../b", "./a", "a b", "a?b", "a%2Fb",
    ] {
        assert!(path(refused).is_err(), "{refused}");
    }
    assert!(path(&"a".repeat(257)).is_err());
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn management_and_telemetry_are_configurable() {
    Jail::expect_with(|jail| {
        jail.create_file(
            "kc.toml",
            "[management]\nbind = \"127.0.0.1:9100\"\n[telemetry]\notlp_endpoint = \"http://collector:4317\"\n",
        )?;
        jail.set_env("KC_MANAGEMENT__HEALTH_ON_PUBLIC_PORT", "true");
        let config: ServerConfig = ServerConfig::figment(Some(Path::new("kc.toml"))).extract()?;
        assert_eq!(
            config.management,
            ManagementConfig {
                bind: SocketAddr::from(([127, 0, 0, 1], 9100)),
                health_on_public_port: true,
                metrics_token: None,
            }
        );
        assert_eq!(
            config.telemetry.otlp_endpoint.map(String::from).as_deref(),
            Some("http://collector:4317/")
        );
        assert_eq!(ServerConfig::default().management.bind.port(), 9000);
        assert_eq!(config.telemetry.sample_ratio, SampleRatio::ALL);

        assert_eq!(config.password_hashing.concurrency, None);
        assert_eq!(config.limits, TenantLimits::default());

        jail.set_env("KC_TELEMETRY__SAMPLE_RATIO", "0.25");
        jail.set_env("KC_SHUTDOWN__DELAY_SECS", "5");
        jail.set_env("KC_PASSWORD_HASHING__CONCURRENCY", "4");
        jail.set_env("KC_LIMITS__REALM_REQUESTS__PER_SECOND", "100");
        jail.set_env("KC_LIMITS__REALM_REQUESTS__BURST", "200");
        jail.set_env("KC_LIMITS__ADMIN_REQUESTS", "unlimited");
        jail.set_env("KC_LIMITS__USERS", "1000");
        jail.set_env("KC_LIMITS__EXTENSION_CONCURRENCY", "2");
        let sampled: ServerConfig = ServerConfig::figment(Some(Path::new("kc.toml"))).extract()?;
        assert_eq!(sampled.telemetry.sample_ratio.get(), 0.25);
        assert_eq!(sampled.shutdown.delay_secs, 5);
        assert_eq!(
            sampled.password_hashing.concurrency.map(NonZeroUsize::get),
            Some(4)
        );
        assert_eq!(
            sampled.limits,
            TenantLimits {
                realm_requests: Some(Limit::At(RequestRate {
                    per_second: NonZeroU32::new(100).unwrap(),
                    burst: NonZeroU32::new(200).unwrap(),
                })),
                admin_requests: Some(Limit::Unlimited),
                users: Some(Limit::At(1_000)),
                extension_concurrency: NonZeroU64::new(2).map(Limit::At),
                ..TenantLimits::default()
            }
        );
        jail.set_env("KC_TELEMETRY__SAMPLE_RATIO", "1.5");
        assert!(
            ServerConfig::figment(Some(Path::new("kc.toml")))
                .extract::<ServerConfig>()
                .is_err()
        );
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn job_intervals_and_request_timeouts_are_longer_than_zero() {
    Jail::expect_with(|jail| {
        for variable in [
            "KC_JOBS__PURGE_INTERVAL_SECS",
            "KC_JOBS__OUTBOX__INTERVAL_SECS",
            "KC_BROKERING__TIMEOUT_SECS",
        ] {
            jail.set_env(variable, "0");
            assert!(
                ServerConfig::figment(None)
                    .extract::<ServerConfig>()
                    .is_err(),
                "{variable}"
            );
            jail.set_env(variable, "7");
            ServerConfig::figment(None).extract::<ServerConfig>()?;
        }
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn cache_invalidation_is_configurable() {
    Jail::expect_with(|jail| {
        jail.create_file(
            "kc.toml",
            "[cache]
max_entries = 10
",
        )?;
        jail.set_env("KC_CACHE__INVALIDATION", "postgres");
        let config: ServerConfig = ServerConfig::figment(Some(Path::new("kc.toml"))).extract()?;
        assert_eq!(
            config.cache,
            Some(CacheConfig {
                max_entries: 10,
                invalidation: Some(CacheInvalidation::Postgres),
                ..CacheConfig::default()
            })
        );
        assert_eq!(
            ServerConfig::default()
                .cache
                .map(|cache| cache.invalidation),
            Some(None),
            "the storage's own"
        );
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn the_authentication_channel_needs_only_a_url() {
    const URL_VARIABLE: &str = "KC_AUTHENTICATION_CHANNEL__URL";
    const URL: &str = "https://devices.example/ciba";
    Jail::expect_with(|jail| {
        assert_eq!(ServerConfig::default().authentication_channel, None);
        jail.set_env(URL_VARIABLE, URL);
        let config: ServerConfig = ServerConfig::figment(None).extract()?;
        assert_eq!(
            config.authentication_channel,
            Some(AuthenticationChannelConfig {
                url: Url::parse(URL).unwrap(),
                allow_http: false,
                timeout_secs: defaults::AUTHENTICATION_CHANNEL_TIMEOUT_SECS,
            })
        );
        Ok(())
    });
}

const DATABASE_URL: &str = "postgres://kc:s3cret@db/kc";
const ADMIN_PASSWORD: &str = "correct horse battery staple";
const CLIENT_SECRET: &str = "a-client-secret-of-at-least-32-characters";
const HOOK_SECRET: &str = "hook-secret";

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn secret_settings_may_name_a_file_or_a_variable() {
    Jail::expect_with(|jail| {
        jail.create_file("db-url", &format!("{DATABASE_URL}\r\n"))?;
        jail.create_file("client-secret", CLIENT_SECRET)?;
        jail.create_file(
            CONFIG_FILE,
            "[storage]\nkind = \"postgres\"\nurl = \"file:db-url\"\n\
             [bootstrap.admin_client]\nclient_id = \"automation\"\nsecret = \"file:client-secret\"\n\
             [event_webhook]\nurl = \"https://hooks.example\"\nsecret = \"env:HOOK_SECRET\"\n",
        )?;
        jail.set_env("HOOK_SECRET", HOOK_SECRET);
        jail.set_env("ADMIN_PASSWORD", ADMIN_PASSWORD);
        jail.set_env("KC_BOOTSTRAP__ADMIN_PASSWORD", "env:ADMIN_PASSWORD");
        let config: ServerConfig = ServerConfig::figment(Some(Path::new(CONFIG_FILE))).extract()?;
        assert!(matches!(
            config.storage,
            StorageConfig::Postgres { url, .. } if url == Secret::new(DATABASE_URL)
        ));
        assert_eq!(
            config.bootstrap.admin_password,
            Some(Secret::new(ADMIN_PASSWORD))
        );
        assert_eq!(
            config
                .bootstrap
                .admin_client
                .map(|client| client.secret.expose().to_owned()),
            Some(CLIENT_SECRET.to_owned())
        );
        assert_eq!(
            config
                .event_webhook
                .map(|webhook| webhook.secret.key().to_vec()),
            Some(HOOK_SECRET.as_bytes().to_vec())
        );
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn missing_referenced_secrets_fail_the_configuration() {
    Jail::expect_with(|jail| {
        for (reference, named) in [
            ("file:no-such-file", "no-such-file"),
            ("env:NO_SUCH_VARIABLE", "NO_SUCH_VARIABLE"),
        ] {
            jail.set_env("KC_BOOTSTRAP__ADMIN_PASSWORD", reference);
            let refused = ServerConfig::figment(None)
                .extract::<ServerConfig>()
                .expect_err("a missing secret");
            assert!(refused.to_string().contains(named), "{refused}");
        }
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn components_of_realms_are_off_until_enabled() {
    Jail::expect_with(|jail| {
        assert!(!ServerConfig::default().components.realms.enabled);
        jail.create_file(
            CONFIG_FILE,
            "[components.realms]
module_max_bytes = 1048576
",
        )?;
        jail.set_env("KC_COMPONENTS__REALMS__ENABLED", "true");
        jail.set_env("KC_COMPONENTS__REALMS__CPU_MILLIS", "20");
        let config: ServerConfig = ServerConfig::figment(Some(Path::new(CONFIG_FILE))).extract()?;
        assert_eq!(
            config.components.realms,
            RealmComponentsConfig {
                enabled: true,
                module_max_bytes: 1 << 20,
                cpu_millis: NonZeroU64::new(20).unwrap(),
                ..RealmComponentsConfig::default()
            }
        );
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn the_impersonation_endpoint_is_off_until_enabled() {
    Jail::expect_with(|jail| {
        assert!(!ServerConfig::default().impersonation.endpoint);
        jail.set_env("KC_IMPERSONATION__ENDPOINT", "true");
        let config: ServerConfig = ServerConfig::figment(None).extract()?;
        assert!(config.impersonation.endpoint);
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn the_theme_directory_is_unset_until_configured() {
    Jail::expect_with(|jail| {
        assert_eq!(ServerConfig::default().theme.directory, None);
        jail.set_env("KC_THEME__DIRECTORY", "/etc/kc/theme");
        jail.set_env("KC_THEME__RELOAD_INTERVAL_SECS", "10");
        let config: ServerConfig = ServerConfig::figment(None).extract()?;
        assert_eq!(config.theme.directory, Some(PathBuf::from("/etc/kc/theme")));
        assert_eq!(config.theme.reload_interval_secs.get(), 10);
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn hsts_is_on_until_turned_off_with_null() {
    Jail::expect_with(|jail| {
        assert_eq!(
            ServerConfig::default().http.strict_transport_security,
            Some(StrictTransportConfig::default())
        );
        jail.set_env("KC_HTTP__STRICT_TRANSPORT_SECURITY__MAX_AGE_SECS", "600");
        let config: ServerConfig = ServerConfig::figment(None).extract()?;
        assert_eq!(
            config.http.strict_transport_security,
            Some(StrictTransportConfig {
                max_age_secs: 600,
                include_subdomains: true,
            })
        );
        jail.clear_env();
        jail.create_file(
            "kc.json",
            r#"{"http": {"strict_transport_security": null}}"#,
        )?;
        let config: ServerConfig = ServerConfig::figment(Some(Path::new("kc.json"))).extract()?;
        assert_eq!(config.http.strict_transport_security, None);
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn malware_scanning_is_off_until_clamd_is_named() {
    Jail::expect_with(|jail| {
        assert_eq!(ServerConfig::default().malware_scanning, None);
        jail.set_env("KC_MALWARE_SCANNING__CLAMD", "clamav:3310");
        let config: ServerConfig = ServerConfig::figment(None).extract()?;
        assert_eq!(
            config.malware_scanning,
            Some(MalwareScanningConfig {
                clamd: "clamav:3310".to_owned(),
                timeout_secs: NonZeroU64::new(30).unwrap(),
            })
        );
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn key_ids_that_look_like_numbers_are_refused_with_how_to_give_them() {
    Jail::expect_with(|jail| {
        jail.set_env("KC_STORAGE__KIND", "postgres");
        jail.set_env("KC_STORAGE__URL", "postgres://db");
        jail.set_env("KC_STORAGE__ENCRYPTION__KEY__FILE", "/run/keys/1");
        jail.set_env("KC_STORAGE__ENCRYPTION__KEY__ID", "1");
        let refused = ServerConfig::figment(None)
            .extract::<ServerConfig>()
            .map(|_| ())
            .unwrap_err()
            .to_string();
        assert!(refused.contains("looks like a number"), "{refused}");
        jail.set_env("KC_STORAGE__ENCRYPTION__KEY__ID", "\"1\"");
        let quoted: ServerConfig = ServerConfig::figment(None).extract()?;
        let StorageConfig::Postgres {
            encryption: Some(encryption),
            ..
        } = quoted.storage
        else {
            return Err("no encryption".into());
        };
        assert_eq!(encryption.key.id.as_str(), "1");
        Ok(())
    });
}

const PASSWORD_VARIABLE: &str = "KC_BOOTSTRAP__ADMIN_PASSWORD";

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn secrets_in_the_environment_are_taken_as_written() {
    for written in [
        "12345678",
        "0123",
        "true",
        "1.50",
        "\"quoted\"",
        "[1,2]",
        "{a=1}",
        " spaced ",
    ] {
        Jail::expect_with(|jail| {
            jail.set_env(PASSWORD_VARIABLE, written);
            jail.set_env("KC_MANAGEMENT__METRICS_TOKEN", written);
            jail.set_env(
                "KC_COMPONENTS__REGISTRIES__INTERNAL__HOST",
                "registry.example",
            );
            jail.set_env("KC_COMPONENTS__REGISTRIES__INTERNAL__PASSWORD", written);
            let config: ServerConfig = ServerConfig::figment(None).extract()?;
            assert_eq!(
                config.bootstrap.admin_password,
                Some(Secret::new(written)),
                "{written}"
            );
            assert_eq!(config.management.metrics_token, Some(Secret::new(written)));
            assert_eq!(
                config.components.registries["internal"].password,
                Some(Secret::new(written))
            );
            Ok(())
        });
    }
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn other_settings_in_the_environment_stay_typed() {
    Jail::expect_with(|jail| {
        jail.set_env(PASSWORD_VARIABLE, "12345678");
        jail.set_env("KC_SHUTDOWN__TIMEOUT_SECS", "25");
        let config: ServerConfig = ServerConfig::figment(None).extract()?;
        assert_eq!(config.shutdown.timeout_secs, 25);
        Ok(())
    });
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "figment::Jail returns figment errors"
)]
fn a_secret_that_is_no_text_is_refused_without_being_shown() {
    const UNQUOTED: &str = "8675309";
    Jail::expect_with(|jail| {
        jail.create_file(
            CONFIG_FILE,
            &format!(
                "[bootstrap]\nadmin_password = {UNQUOTED}\n[management]\nmetrics_token = true\n"
            ),
        )?;
        let refused = ServerConfig::figment(Some(Path::new(CONFIG_FILE)))
            .extract::<ServerConfig>()
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default();
        assert!(refused.contains("admin_password"), "{refused}");
        assert!(!refused.contains(UNQUOTED), "{refused}");
        Ok(())
    });
}
