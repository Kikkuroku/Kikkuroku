---
title: "Connections"
---

Every connection the server accepts or opens, who decides where it goes, and how it is protected (OWASP ASVS 13.1.1). The milestone documents in `docs/migration/` hold the details.

Outbound connections whose address a realm administrator or a client sets go only to public addresses and to the networks the operator lists in `outbound.allowed_networks` ([m4](migration/m4-server.md#outbound-destinations-m22)). Those the operator configures are not confined. Names resolve through the system's resolver. With `outbound.plaintext = "refused"`, realms' SMTP and LDAP servers are reached only with TLS.

## Inbound

| Listener | Serves | Protection |
|---|---|---|
| Public (`http.bind`, 8080) | Browsers, clients and the admin and account APIs | Plain HTTP behind a TLS-terminating proxy; forwarded headers believed from `http.proxies.trusted` only; realms refuse plain HTTP from external clients ([m21](migration/m21-ha.md)) |
| Management (`management.bind`, loopback port 9000 unless set; the image and the chart listen on every interface of the container) | Health and Prometheus metrics | Plain; health unauthenticated, metrics behind a bearer token when `management.metrics_token` is set (a warning at startup when it is not and the listener is reachable from other hosts); the Helm chart's network policy limits it to `networkPolicy.managementFrom` |

The chart's `networkPolicy.egress`, when set, is the only way out of the server's pods: it lists DNS, the database and the servers below that a deployment uses, and every other connection is refused.

## Outbound, set by the operator

| Destination | Setting | Protocol | Docs |
|---|---|---|---|
| PostgreSQL | `storage.url` | PostgreSQL wire protocol, TLS as `sslmode` says; password or client certificate | [m2-postgres](migration/m2-postgres.md) |
| OTLP collector | `telemetry.otlp_endpoint` (`otel` feature) | gRPC, TLS for `https` endpoints | [m10](migration/m10-observability.md) |
| Key encryption service: OpenBao or Vault Transit, AWS KMS, Google Cloud KMS, Azure Key Vault, with their token services | `storage.encryption.key` | HTTPS | [m3](migration/m3-crypto.md#secrets-at-rest-m22) |
| Event webhook | `event_webhook.url` | HTTPS, plain HTTP only with `delivery.allow_http` | [m10](migration/m10-observability.md#webhook-sink) |
| Authentication channel (CIBA) | `authentication_channel.url` | HTTPS, plain HTTP only with `allow_http` | [m18](migration/m18-grants.md) |
| Component registries | `components.registries`, `components.install` | OCI distribution over HTTPS | [m24](migration/m24-wasm-extensions.md) |
| Pwned Passwords range API | `breached_passwords` | HTTPS; only for realms whose password policy has `notBreached` | [m1](migration/m1-domain-model.md) |
| ClamAV `clamd` | `malware_scanning.clamd` | Plain TCP (`INSTREAM`; `clamd` has no TLS), so on the same host or a private network; the content of every upload | [m24](migration/m24-wasm-extensions.md#admin-api) |
| The operator's components | the hosts each declares | HTTP(S); private networks only with `components.private_networks` | [m24](migration/m24-wasm-extensions.md) |

## Outbound, set by realm administrators

These are confined to public addresses and `outbound.allowed_networks`.

| Destination | Calls | Docs |
|---|---|---|
| OpenID Connect identity providers | Discovery, token, user info and JWK Set endpoints; the browser goes to their authorization and end-session endpoints | [m14](migration/m14-brokering.md) |
| Providers of JWT bearer assertions and exchanged tokens | JWK Set endpoints | [m18](migration/m18-grants.md) |
| SAML identity providers | None from the server: messages travel through the browser, and metadata is imported once | [m19](migration/m19-saml.md) |
| LDAP servers | LDAP, LDAPS or StartTLS as the realm configures it; certificates verified for the configured host | [m16](migration/m16-user-profile-ldap.md) |
| SMTP servers, and their `XOAUTH2` token endpoints | SMTP with implicit TLS, StartTLS or neither, as the realm configures it; HTTPS | [m11](migration/m11-email.md) |
| Clients: `jwks_uri`, back-channel logout URI, CIBA notification endpoint | JWK Sets of `private_key_jwt` and encryption keys; logout tokens; CIBA pings | [m7-logout](migration/m7-logout.md), [m18](migration/m18-grants.md) |
| Tenants' components | The hosts each declares, `{url}` from its installation settings; never private networks | [m24](migration/m24-wasm-extensions.md) |

## Addresses from outside the administration

Dynamic client registration lets registrants set three addresses the server then calls: `jwks_uri`, `backchannel_logout_uri` and `backchannel_client_notification_endpoint` ([m17](migration/m17-registration-policies.md)). Who registers:
- **Anonymously:** only from the realm's trusted hosts, none by default. Such clients need the users' consent.
- **With an initial access token:** whoever holds one an administrator issued.

Their addresses are confined like those of realm administrators, and `secure_client_uris` can require `https`.

No other address comes from outside the administration: logins and the account API make the server call nothing a user names.
