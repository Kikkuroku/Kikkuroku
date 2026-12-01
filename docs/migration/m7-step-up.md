---
title: "M7 - Step-up and levels of authentication (kc-model, kc-authn, kc-login, kc-oidc)"
sidebar:
  label: "M7 - Step-up and levels of authentication"
  order: 7
---

How Keycloak's level-of-authentication (LoA) model maps to typed values.

| Keycloak | Kikkuroku |
|----------|-------------|
| LoA as `int`, `NO_LOA = -1`, `MINIMUM_LOA = 0` | `AuthenticationLevel(u32)`; "nothing reached yet" is an empty `AuthenticationLevels`, not a sentinel; `SINGLE_SIGN_ON` (0) and `AUTHENTICATED` (1) |
| Realm attribute `acr.loa.map` (a JSON string) | `Realm::acr_levels: AcrLevels` (`AcrValue` → level) |
| Client attributes `acr.loa.map`, `default.acr.values` | `OidcSettings::acr_levels` (replaces the realm's when not empty, `Client::acr_levels`) and `OidcSettings::default_acr_values` |
| Client notes `acr_values`, `claims` | `AuthorizationRequest::acr: RequestedAcr` (`Unspecified`, `Voluntary`, `Essential`) |
| Client notes `REQUESTED_LEVEL_OF_AUTHENTICATION`, `FORCE_LEVEL_OF_AUTHENTICATION` | `AuthenticationSession::requested_level: Option<RequestedLevel>` (`Voluntary(level)`, `Essential(level)`) |
| Auth notes `LEVEL_OF_AUTHENTICATION`, `LOA_MAP` | `AuthenticationSession::assurance`: levels reached in this login (with times) and methods used |
| User session notes `LOA_MAP`, `AUTH_TIME`, `AUTHENTICATORS_COMPLETED` | `UserSession::authenticated_at` and `UserSession::assurance` (`Assurance { levels, methods }`) |
| `ConditionalLoaAuthenticator` (`loa-condition-level`, `loa-max-age`) | `LevelOfAuthentication` under `conditional-level-of-authentication` (`level`, `max_age`), parsed into a `LevelGuard` |
| `AuthenticationFlowCallback.onParentFlowSuccess` | `Condition::level`: the engine records the guarded level when the conditional sub-flow succeeds |
| `onTopFlowSuccess` with `ACR_NOT_FULFILLED` | `RequestedLevel::unmet_by` → `unmet_authentication_requirements` to the client |
| `CookieAuthenticator`, `requireReauthentication`, `AcrStore.getHighestAuthenticatedLevelFromPreviousAuthentication` | `SsoDecision::of` → `Reuse`, `StepUp { held }`, `Reauthenticate`; `FlowLevels::reached` |
| `LoAUtil.getLoaMaxAgesConfiguredInRealmFlow` | `FlowLevels::of(flow, registry)` |
| `AcrProtocolMapper`, `AcrUtils.mapLoaToAcr` | `AcrLevels::acr_of`, computed once when the login completes |
| `AmrProtocolMapper` with `default.reference.value` per execution | the method of each credential kind a step verified (`CredentialKind::method`, an RFC 8176 `AuthenticationMethod`) and `Mapping::Amr` |
| `OIDCWellKnownProvider.getAcrValuesSupported` | `LoginService::supported_acr_values` |

## Requested level

- An essential `acr` claim of the `claims` parameter with values decides alone; otherwise the
  values of `acr_values` and of a voluntary `acr` claim count; without any, the client's default
  values (voluntary). The requested level is the lowest level any of the values stands for.
- A value stands for its level in the client's mapping when the client maps any, else in the
  realm's; unmapped values that are numbers stand for that level.
- A voluntary value no level maps to stands for single sign-on (Keycloak's `MINIMUM_LOA`). An
  essential one ends the request at once with `unmet_authentication_requirements` to the client;
  Keycloak shows an error page about the `claims` parameter.
- `claims` must be a JSON object, and essential `acr` values valid `AcrValue`s, else
  `invalid_request`; Keycloak logs a warning and ignores the parameter. Malformed voluntary
  values are dropped. Only the `id_token` member's `acr` is read.

## Level conditions

- The condition's sub-flow runs until the login reached a first level; after that only for
  levels up to the requested one that neither this login nor, within the condition's
  `max_age`, the single sign-on session reached. Without a requested level only the first
  level runs. Level sub-flows are expected in ascending order, as in Keycloak.
- `level` is required and at least 1; `max_age` is in seconds and defaults to 10 hours. A level
  with `max_age` `0` counts for the current login only. Malformed values fail the run with
  `InvalidConfig`. The legacy `loa-store-in-user-session` key is not read.
- The single sign-on session's levels count when it belongs to the user being authenticated
  and the request does not force re-authentication. Keycloak copies them only in the cookie
  authenticator.
- A session holds a level when it and every lower level the flow guards were reached within
  their max age; Keycloak walks the reached levels instead of the guarded ones. A level guarded
  twice counts for the shorter max age (Keycloak's lookup fails on duplicates).

## Single sign-on decision

- `prompt=login`, an `authenticated_at` older than `max_age`, or an `id_token_hint` naming
  another user than the session's: the user authenticates again (with `prompt=none`:
  `login_required`). The hint must be an ID token the realm issued to the client (expired ones
  count); anything else goes back as `invalid_request`. Keycloak ignores `id_token_hint` on
  authorization requests.
- Otherwise the session steps up when the requested level, capped at the highest level the flow
  can reach, is above what the session holds; else it is reused. A flow without level
  conditions reaches level 1, so asking such a flow for `acr` `1` means authenticating in the
  request. Keycloak steps up even to levels the flow cannot reach and then fails the flow; here a
  voluntary request is met with the highest reachable level and an essential one fails with
  `unmet_authentication_requirements`.
- In step-up the cookie step recognises the user (`Outcome::Recognized`) without succeeding, so
  the following alternatives run with the user known.
- `prompt=none`: no session or re-authentication → `login_required`; step-up →
  `unmet_authentication_requirements` (Keycloak answers `login_required` once a page would be
  needed); a reused session below an essential level → `unmet_authentication_requirements`;
  missing consent → `consent_required`. The session alone is not enough: the client's browser
  flow runs for the signed-in user without pages, so a step that denies answers
  `access_denied` and one that would show a page `interaction_required`; a required action
  that is pending for the user or that the realm triggers (as in Keycloak) answers
  `interaction_required`; the organization and delegation scopes are settled as in a login
  with pages. Clients renewing silently send such users through the normal login.

## Achieved level, `acr`, `amr`, `auth_time`

- A finished login reaches what its levels and the usable single sign-on levels hold, and at
  least level 1 when it authenticated the user. A login that only used the session keeps the
  session's level; in flows without levels that is `0`, so the earlier `1`/`0` `acr` values stay.
- Below an essential requested level the login ends with `unmet_authentication_requirements`
  right after the flow, before required actions and consent.
- `acr` is, of the requested values and then the mapped ones, the first standing for the
  highest level not above the achieved one; the level as a number when nothing is mapped. It is
  stored with the client session and the code, so refreshed tokens keep it.
- The user session after the login: single sign-on alone changes nothing; a step-up adds the
  new levels and methods and sets `authenticated_at`; any other login replaces them. Keycloak
  keeps earlier LoA entries across re-authentication.
- A sign-in through an identity provider counts as reaching level 1 in the login; it adds no
  method, since the provider's `amr` is not taken over.
- `amr` lists the user session's methods when tokens are issued, one per kind of credential a
  step verified: `pwd` for passwords, `otp` for OTP and recovery codes, `hwk` for security keys
  and passkeys. No `mfa` is added. The built-in `acr` scope carries both the `acr`
  and the `amr` mapper; Keycloak has no AMR mapper in its default scopes.
- `auth_time` is `authenticated_at`, so reusing the session does not move it.
- Offline sessions take `authenticated_at` and the assurance of their online session.

## Removing credentials

`delete-credential` (m7-browser-login.md) needs the level the client's browser flow checks the
credential's kind at (`CredentialLevels`: the highest guarded level whose sub-flow has a step
checking that kind; kinds no guarded sub-flow checks need none) and compares it with the level
the login reached (`Standing`). Keycloak (`AcrStore`) raises the requested level to it from
`kc_action`; here the client asks for it with `acr_values` or the `acr` claim, and a login
below it ends the action with `error`.

## Discovery

`acr_values_supported` lists the realm's mapped values, then `0` and the levels the browser
flow guards as numbers (`0` and `1` for a flow without levels). `claims_parameter_supported` is
`true`; only `acr` is read from it.

## Admin API

The realm's mapping is the `settings/acr-levels` group; clients carry theirs in
`oidc.acr_levels` and `oidc.default_acr_values`.

## Storage

The PostgreSQL user sessions gain an `authenticated_at` column (filled from `started_at`) and
the assurance in their state; realm and client settings gain empty mappings. Authentication
sessions in progress during the migration are deleted; their browsers start over from the
restart cookie.

## Not ported

`minimum.acr.value`, the ACR-to-URI map, levels derived from `kc_action` credential types,
and configurable `amr` reference values and their max ages.
