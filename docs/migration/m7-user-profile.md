---
title: "M7 - User profile validation (kc-core::user_profile)"
sidebar:
  label: "M7 - User profile validation"
  order: 7
---

| Keycloak | Kikkuroku |
|----------|-------------|
| `UserProfileContext` (`REGISTRATION`, `UPDATE_PROFILE`, `ACCOUNT`, `USER_API`, `IDP_REVIEW`) | `ProfileContext` (`Registration`, `UpdateProfile`, `Account`, `Admin`, `IdentityProviderFirstLogin`) |
| `UserProfileProvider.create(...)`, `validate()`, `create()` / `update()` | `UserProfile::validate(target, changes)` → `ProfileUpdate` (the new `User` and the changed attribute names) or every `FieldError`; nothing is stored |
| `UserModel` or `null` for a new user | `ProfileTarget::Existing(&User)` / `ProfileTarget::New(NewUser { id, realm, created_at })` |
| `AttributeMetadata` read/write/required predicates | `Access` (`Hidden`, `ReadOnly`, `Optional`, `Required`) per attribute from `UserProfile::attributes` |
| `ValidationException.Error` (message key, parameters) | `FieldError`: attribute, typed `FieldErrorKind`; a `kc_model::Violation` with Keycloak's keys (`key()`) and arguments (`arguments()`, the attribute first as Keycloak's `{0}`) |
| `Validator` SPI with `ValidatorConfig` maps | one rule per `Validation` variant (`ValueRule`: a `kc_model::Rule<str>` refusing with a profile error kind; length and number ranges use the shared `Length` and `Range`); `CustomValidator` + `ValidatorRegistry` for `Validation::Custom`; awaited ones (`AsyncValidator`, e.g. WebAssembly components) give verdicts fetched before the rules run (m24-wasm-extensions.md) |
| `double` validator | `Validation::Double` with `FiniteF64` bounds |
| `local-date` (locale-dependent short format), `iso-date` | `Validation::LocalDate`: ISO 8601 `YYYY-MM-DD` only |
| `DuplicateUsernameValidator`, `DuplicateEmailValidator` | plain duplicates are left to the caller (storage, or `taken_identities` for forms); `FieldErrorKind::AlreadyInUse` renders `usernameExistsMessage` / `emailExistsMessage`. Where e-mail addresses are unique, a username that is another user's e-mail address and an e-mail address that is another user's username are taken too, as in Keycloak (`crossed_identities`): registration, profile updates, the account API, the admin API's user create and update, and the first broker login (which offers to link the account found) refuse them. Storage cannot express this rule, so imports and user federation are not checked, and rows that collided before keep working: lookups by a typed name still prefer the username |

## Submitted changes

`AttributeChanges` maps attribute names to values. An attribute left out keeps its current
value; an empty list, or one with blank values only, clears it. Blank values are dropped;
usernames and e-mail addresses are trimmed and lower-cased (the `Username` and `Email` types
do the same). Values are compared as multisets.

## Access

Permissions work as in Keycloak: a role may edit with `edit`, view with `view` or `edit`;
username and e-mail without any permissions are open to both roles. Username and e-mail
follow Keycloak's built-in conditions on top of that:

| | username | e-mail |
|-|----------|--------|
| `EmailUsage::AsUsername` | never editable; shown read-only in `Account` and `Admin`, hidden elsewhere | editable in `Registration`, `Admin` and for new users, otherwise only with `edit_username`; hidden in `UpdateProfile` without `edit_username` |
| otherwise | editable for new users or with `edit_username`; hidden in `UpdateProfile` when not editable | editable |

The identifying attribute of a new user (the username, or the e-mail when it is the username)
stays editable whatever the permissions say, so registration always works. An attribute is
required only where it is editable: by roles, or - when the requirement has scopes - only
outside the admin context and when one of its scopes was requested
(`UserProfile::with_requested_scopes`). Service accounts need nothing but a username. Scope
selectors leave attributes out of the profile outside the admin context.

## Validation

- Every editable attribute is validated, changed or not, so incomplete profiles have to be
  completed in self-service (`update-profile`, `verify-profile`).
- Attributes the context may not edit must be left out or submitted unchanged (`ReadOnly`);
  an empty attribute may receive its default value.
- Single-valued attributes take at most one value (`ValueCount`, Keycloak's implicit
  `multivalued` validator); a configurable `multivalued` validator is not ported.
- Attributes without a length validation are limited to 2048 characters (Keycloak's
  `DEFAULT_MAX_LENGTH_ATTRIBUTES`). The e-mail format check always applies to `email`.
- Usernames and e-mail addresses must also fit `Username` / `Email`.
- Defaults fill every attribute that ends up empty, editable or not.
- Errors are collected over all attributes in display order, then the attributes outside the
  profile by name; duplicates per attribute are reported once.

### Differences per validation

- `Length`: counts characters (Keycloak: UTF-16 units) of the trimmed value; `trim-disabled`
  is not ported.
- `Email`: Keycloak's local-part and domain grammar (64 / 255 characters); IP literals are
  parsed, international domains are measured without punycode conversion; the SMTP
  `allowutf8` check for non-ASCII local parts is not ported.
- `Uri`: absolute `http`/`https` URLs, Keycloak's defaults; `allowedSchemes`, `allowFragment`
  and `requireValidUrl` are not configurable; whitespace is rejected.
- `Integer`: `i64`. `Double`: finite `f64`; `NaN` and infinities are not numbers.
- `Pattern`: whole-value match in Rust `regex` syntax (no look-around or backreferences); an
  invalid pattern rejects every value. A pattern is at most 512 characters and compiles to at
  most 10 MiB (`kc_core::profile_pattern`, the limits of the password policy's pattern; Keycloak
  sets none), and is compiled once per instance and kept in the same bounded cache instead of
  once per validated value. Larger patterns are refused when the profile is saved, and one
  stored before the limit rejects every value until it is shortened.
- `UsernameNotIdnHomograph`: Latin and Common scripts only, as `Validation.isUsernameValid`.
- `UsernameProhibitedCharacters`, `PersonNameProhibitedCharacters`: Keycloak's character sets;
  Java's `\s`/`\h` whitespace classes become Unicode whitespace.
- `Custom`: looked up in the `ValidatorRegistry`; an unregistered validator rejects every value
  (`UnknownValidator`) instead of failing the request. Extensions register validators with
  `Extensions::with_profile_validator(id, Arc<dyn CustomValidator>)` (Keycloak's `Validator`
  SPI). Every place that validates profiles gets them: the login (`LoginService::with_validators`,
  `FlowContext::validators`, e-mail change links included), the account API
  (`AccountState::with_validators`), the admin API (`AdminState::with_validators`) and
  imports of realm and tenant documents (`ImportProviders`). The configuration check does not
  ask whether a custom validator is registered (Keycloak refuses unknown validators).

## Requested scopes and `verify-profile` (M16)

| Keycloak | Kikkuroku |
|----------|-------------|
| `AuthenticationManager.getRequestedScopes` + `getRequestedClientScopes`: the client's default scopes and the optional ones the `scope` parameter names | `kc_core::requested_scopes(tx, realm, client, scope)`; the login computes it once per request and hands it to every step and required action (`FlowContext::scopes`, `StepContext::scopes`) |
| `VerifyUserProfile` (`VERIFY_PROFILE`, enabled by default since Keycloak 24) | `VerifyProfile` (`verify-profile`, enabled in new realms) |
| `VERIFY_PROFILE` event, detail `fields_to_update` | `verify_profile` event with `fields_to_update` (the attributes with errors, comma-separated), recorded when the page is shown |

- **Where scopes apply:** registration, `update-profile`, `verify-profile` and the identity
  provider review page see the login's requested scopes. Scope-dependent attributes appear,
  and scope-dependent requirements apply, only when the login asks for one of their scopes.
- **Account and admin:** the account API passes no scopes, so attributes with a scope selector
  stay out of the account context (Keycloak's account console requests none by default). The
  admin context sees every attribute.
- **`verify-profile`:**
  - It is due whenever the user's current values fail the realm's profile in the update
    profile context with the login's scopes.
  - It shows the update profile page with the current values and their errors. Once the
    profile passes, it is done without a page.
  - The answer is handled like `update-profile` and records `update_profile`. Clients cannot
    request it with `kc_action`, as in Keycloak.
  - Users without the attributes the default profile requires (e-mail, first and last name)
    complete them at their next login, as in Keycloak 24 and later.
- **Triggers:** `RequiredActionProvider::triggered` is asynchronous and gets the
  `ActionContext`. Every enabled action is checked, and the due one with the lowest priority
  runs. Challenges can record events (`ActionOutcome::Challenge::events`).

## Groups and input hints (M16)

| Keycloak | Kikkuroku |
|----------|-------------|
| annotation `inputType` (`text`, `textarea`, `select`, `select-radiobuttons`, `html5-*`) | `AttributeDefinition::input.kind`, an `InputKind` (`text`, `textarea`, `select`, `select_radio_buttons`, `email`, `tel`, `url`, `number`, `range`, `date_time_local`, `date`, `month`, `week`, `time`) |
| `inputTypePlaceholder`, `inputHelperTextBefore`, `inputHelperTextAfter` | `input.placeholder`, `input.helper_text_before`, `input.helper_text_after` |
| `inputOptionLabels` | `input.option_labels`: labels by option value |
| `inputOptionsFromValidation` (default `options`) | always the attribute's `options` validation; `select` and `select_radio_buttons` without one are refused (`error-input-without-options`) |
| `multiselect`, `multiselect-checkboxes`, `inputTypeSize`/`Cols`/`Rows`/`Minlength`/`Maxlength`/`Min`/`Max`/`Step`/`Pattern`, `kcNumberFormat` | not yet: login forms take one value per attribute; these stay free-form `annotations` |
| other annotations | `annotations`, passed on for themes |
| `user-profile-commons.ftl` renders groups and input types | the login pages (registration, update profile, review profile) render every input kind, its helper texts and options, and the group's header and description above the first field of each run of a group |

- **Form fields:** `FormField` carries `input` (`FieldInput`: kind, placeholder, helper texts and
  the offered options with their labels) and its `group` (`FieldGroup`). Any renderer gets
  them, not only the built-in theme.
- **Texts:** placeholder, helper texts, option labels, group headers and descriptions that are
  references (`${key}`) take the theme's or the realm's text for the key, as Keycloak does.
- **Fallback:** a `select` without options renders as a text input.
- **Account API:** the account representation lists each attribute's `input` (with its options)
  and the `groups` the shown attributes use.
- **Compatibility profile:** Keycloak's input annotations become the native `input` and back.
  Input types without a native kind stay annotations.

## Configuration checks and unmanaged attributes in the APIs (M16)

`PUT …/settings/user-profile` refuses, each at its path:

| Check | Path | Code |
|-------|------|------|
| an attribute or a group declared twice | `attributes[i].name`, `groups[i].name` | `error-duplicate` |
| an attribute in a group nobody declared | `attributes[i].group` | `error-unknown-attribute-group` |
| a pattern that does not compile, is longer than 512 characters or compiles to more than 10 MiB | `attributes[i].validations` | `error-malformed` |
| a minimum above the maximum (`length`, `integer`, `double`) | `attributes[i].validations` | `error-inverted-bounds` |
| an `options` validation without values | `attributes[i].validations` | `error-empty` |
| `username` or `email` declared multi-valued | `attributes[i].multivalued` | `error-multivalued-identity` |
| a select without an `options` validation | `attributes[i].input` | `error-input-without-options` |
| option labels for values the `options` validation does not offer | `attributes[i].input` | `error-unknown-option-label` |
| a default value for username, e-mail, first or last name | `attributes[i].defaultValue` | `error-default-for-root-attribute` |
| a default value the attribute's validations refuse (custom validators aside) | `attributes[i].defaultValue` | `error-invalid-default-value` |

- **As in Keycloak (`UPConfigUtils.validate`):** names, duplicates, unknown groups, default
  values and validator configurations.
- **This server's own:** the bounds, the empty options, the multi-valued identity and the
  labels.
- **Not checked:** whether selector and requirement scopes exist as client scopes (Keycloak
  refuses unknown ones). The settings are checked without reading storage.
- **Username and e-mail** need not be listed: they are part of every profile.

`UserProfile::unmanaged` lists the attributes outside the configuration that a context may see
under the realm's policy (`enabled`: everywhere; `admin_view`: read-only for admins;
`admin_edit`: admins only; `disabled`: nobody), as multi-valued attributes without
validations.

- **Admin API:** users are represented as the admin context sees them
  (`UserRepresentation::of(user, realm)`). Attributes admins may not view (permissions without
  `admin`) and unmanaged attributes the policy hides are left out of every user
  representation: reads, listings, searches, role holders, group members, organization
  members, service accounts and admin events. Leaving them out of an update keeps them.
- **Account API:** with `enabled`, the account shows its unmanaged attributes in `attributes`
  and `metadata` (multi-valued, optional); replacing the profile without one clears it, as for
  other editable attributes.

## E-mail as username

The username follows the e-mail address whenever the e-mail is set; a submitted username must
equal the current or the resulting one. Changing the e-mail in `UpdateProfile` or `Account`
marks it unverified; `Admin` keeps the flag; new users start unverified.

## Attributes outside the profile

Keycloak drops attributes it does not support. Here, changing an attribute that is not part of
the profile is an error:

- unmanaged, editable under the realm's `UnmanagedAttributes` policy: accepted (length-limited,
  multi-valued, the name must be a valid `AttributeName`);
- unmanaged and only visible (`AdminView` in the admin context): `ReadOnly`;
- unmanaged and not visible, left out by a scope selector, or `firstName`/`lastName` without a
  definition: `UnknownAttribute` (`updateReadOnlyAttributesRejectedMessage`).

Username, e-mail, first and last name are never unmanaged. Attributes that are not submitted
keep their values. A realm with localization offers `locale` in registration, account and
admin unless the configuration defines it; its value must be a supported locale.

## Not ported

| Keycloak feature | Reason |
|------------------|--------|
| `UPDATE_EMAIL` context and the update-email feature's e-mail rules | the `update-email` action comes with M11 |
| `SCIM` context | no SCIM |
| Internal read-only attribute patterns (`kc.read.only`: `LDAP_ID`, `KERBEROS_PRINCIPAL`, ...) | typed fields instead of attributes: an imported user's provider and id there are `UserOrigin::Federated(FederationLink)` (M16) |
| `user.attributes.` name prefix | legacy forms |
| Organization member e-mail domain check | with organization flows (M15) |
