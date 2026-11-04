/// Generates the bindings of a component implementing the extension points named, in
/// the order `protocol_mapper, idp_mapper, profile_validator, event_sink, route`: the
/// modules `plugin` and one per point, with the traits to implement, and `export!`.
/// Invoke it at the crate's root.
#[macro_export]
macro_rules! bindings {
    (protocol_mapper) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/protocol-mapper-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,

},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::protocol_mapper;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (idp_mapper) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/idp-mapper-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,

},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::idp_mapper;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (protocol_mapper, idp_mapper) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/protocol-mapper-component@0.1.0;
include kikkuroku:extension/idp-mapper-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,

},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::protocol_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::idp_mapper;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (profile_validator) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/profile-validator-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,

},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::profile_validator;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (protocol_mapper, profile_validator) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/protocol-mapper-component@0.1.0;
include kikkuroku:extension/profile-validator-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,

},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::protocol_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::profile_validator;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (idp_mapper, profile_validator) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/idp-mapper-component@0.1.0;
include kikkuroku:extension/profile-validator-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,

},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::idp_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::profile_validator;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (protocol_mapper, idp_mapper, profile_validator) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/protocol-mapper-component@0.1.0;
include kikkuroku:extension/idp-mapper-component@0.1.0;
include kikkuroku:extension/profile-validator-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,

},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::protocol_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::idp_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::profile_validator;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (event_sink) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/event-sink-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::event_sink;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (protocol_mapper, event_sink) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/protocol-mapper-component@0.1.0;
include kikkuroku:extension/event-sink-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::protocol_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::event_sink;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (idp_mapper, event_sink) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/idp-mapper-component@0.1.0;
include kikkuroku:extension/event-sink-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::idp_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::event_sink;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (protocol_mapper, idp_mapper, event_sink) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/protocol-mapper-component@0.1.0;
include kikkuroku:extension/idp-mapper-component@0.1.0;
include kikkuroku:extension/event-sink-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::protocol_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::idp_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::event_sink;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (profile_validator, event_sink) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/profile-validator-component@0.1.0;
include kikkuroku:extension/event-sink-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::profile_validator;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::event_sink;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (protocol_mapper, profile_validator, event_sink) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/protocol-mapper-component@0.1.0;
include kikkuroku:extension/profile-validator-component@0.1.0;
include kikkuroku:extension/event-sink-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::protocol_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::profile_validator;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::event_sink;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (idp_mapper, profile_validator, event_sink) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/idp-mapper-component@0.1.0;
include kikkuroku:extension/profile-validator-component@0.1.0;
include kikkuroku:extension/event-sink-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::idp_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::profile_validator;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::event_sink;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (protocol_mapper, idp_mapper, profile_validator, event_sink) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/protocol-mapper-component@0.1.0;
include kikkuroku:extension/idp-mapper-component@0.1.0;
include kikkuroku:extension/profile-validator-component@0.1.0;
include kikkuroku:extension/event-sink-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::protocol_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::idp_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::profile_validator;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::event_sink;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (route) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/route-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::route;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (protocol_mapper, route) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/protocol-mapper-component@0.1.0;
include kikkuroku:extension/route-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::protocol_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::route;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (idp_mapper, route) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/idp-mapper-component@0.1.0;
include kikkuroku:extension/route-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::idp_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::route;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (protocol_mapper, idp_mapper, route) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/protocol-mapper-component@0.1.0;
include kikkuroku:extension/idp-mapper-component@0.1.0;
include kikkuroku:extension/route-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::protocol_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::idp_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::route;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (profile_validator, route) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/profile-validator-component@0.1.0;
include kikkuroku:extension/route-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::profile_validator;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::route;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (protocol_mapper, profile_validator, route) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/protocol-mapper-component@0.1.0;
include kikkuroku:extension/profile-validator-component@0.1.0;
include kikkuroku:extension/route-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::protocol_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::profile_validator;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::route;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (idp_mapper, profile_validator, route) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/idp-mapper-component@0.1.0;
include kikkuroku:extension/profile-validator-component@0.1.0;
include kikkuroku:extension/route-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::idp_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::profile_validator;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::route;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (protocol_mapper, idp_mapper, profile_validator, route) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/protocol-mapper-component@0.1.0;
include kikkuroku:extension/idp-mapper-component@0.1.0;
include kikkuroku:extension/profile-validator-component@0.1.0;
include kikkuroku:extension/route-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::protocol_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::idp_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::profile_validator;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::route;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (event_sink, route) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/event-sink-component@0.1.0;
include kikkuroku:extension/route-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::event_sink;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::route;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (protocol_mapper, event_sink, route) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/protocol-mapper-component@0.1.0;
include kikkuroku:extension/event-sink-component@0.1.0;
include kikkuroku:extension/route-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::protocol_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::event_sink;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::route;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (idp_mapper, event_sink, route) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/idp-mapper-component@0.1.0;
include kikkuroku:extension/event-sink-component@0.1.0;
include kikkuroku:extension/route-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::idp_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::event_sink;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::route;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (protocol_mapper, idp_mapper, event_sink, route) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/protocol-mapper-component@0.1.0;
include kikkuroku:extension/idp-mapper-component@0.1.0;
include kikkuroku:extension/event-sink-component@0.1.0;
include kikkuroku:extension/route-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::protocol_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::idp_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::event_sink;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::route;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (profile_validator, event_sink, route) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/profile-validator-component@0.1.0;
include kikkuroku:extension/event-sink-component@0.1.0;
include kikkuroku:extension/route-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::profile_validator;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::event_sink;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::route;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (protocol_mapper, profile_validator, event_sink, route) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/protocol-mapper-component@0.1.0;
include kikkuroku:extension/profile-validator-component@0.1.0;
include kikkuroku:extension/event-sink-component@0.1.0;
include kikkuroku:extension/route-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::protocol_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::profile_validator;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::event_sink;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::route;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (idp_mapper, profile_validator, event_sink, route) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/idp-mapper-component@0.1.0;
include kikkuroku:extension/profile-validator-component@0.1.0;
include kikkuroku:extension/event-sink-component@0.1.0;
include kikkuroku:extension/route-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::idp_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::profile_validator;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::event_sink;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::route;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
    (protocol_mapper, idp_mapper, profile_validator, event_sink, route) => {
#[allow(
missing_debug_implementations,
unreachable_pub,
clippy::all,
clippy::pedantic,
reason = "generated from the WIT package"
)]
#[doc(hidden)]
mod __kikkuroku_bindings {
::kikkuroku_extension::__private::wit_bindgen::generate!({
inline: r####"
package kikkuroku:component;
package kikkuroku:extension@0.1.0 {


interface types {
    /// A JSON document.
    type json = string;

    /// Where a call comes from: the ids of the tenant and the realm.
    record call-context {
        tenant: string,
        realm: string,
    }

    /// Why a call produced no result.
    variant failure {
        /// The input cannot be handled; calling again with it fails the same way.
        invalid(string),
        /// Something the component depends on is unavailable; a later call may pass.
        unavailable(string),
        /// The component declines.
        refused(string),
    }
}

/// What every component tells about itself when it is installed.
interface plugin {
    use types.{json};

    /// The extension points of the server.
    enum extension-point {
        protocol-mapper,
        idp-mapper,
        profile-validator,
        event-sink,
        route,
    }

    record metadata {
        name: string,
        version: string,
        /// The extension points the component implements: exactly those whose interfaces it
        /// exports.
        points: list<extension-point>,
        /// JSON Schema of the installation settings; secret fields are `"writeOnly": true`.
        installation-schema: option<json>,
        /// JSON Schema of the settings of each use, an object of string values.
        usage-schema: option<json>,
        /// Hosts the component sends HTTP requests to; `*.example.com` covers its subdomains,
        /// and `{setting}` stands for the host of the URL in that installation setting, so
        /// whoever installs the component chooses where it sends.
        hosts: list<string>,
    }

    describe: func() -> metadata;
}

/// Lines for the server's log, with the tenant and the component.
interface log {
    enum level {
        trace,
        debug,
        info,
        warn,
        error,
    }

    log: func(level: level, message: string);
}

/// HTTP requests a component sends through the server: `https` only, to the hosts it declared,
/// within the server's limits. Only extension points that do I/O may send them.
interface http {
    record request {
        method: string,
        url: string,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    variant http-error {
        /// The request breaks the rules: not `https`, a host the component did not declare, an
        /// address the server does not reach, too many requests in one call, or an extension
        /// point that sends none.
        refused(string),
        /// The receiver cannot be reached or did not answer in time.
        unavailable(string),
        /// The answer is larger than the server reads.
        too-large,
    }

    send: func(request: request) -> result<response, http-error>;
}

/// Contributes claims to a token.
interface protocol-mapper {
    use types.{call-context, failure, json};

    /// A token being built: what the mappers before this one wrote.
    record token {
        /// A JSON object of claims.
        claims: json,
        /// Client ids the token is for.
        audiences: list<string>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the token is about: user, client, roles, groups, session (a JSON object).
        subject: json,
        token: token,
    }

    /// The token with this mapper's claims; it replaces the one passed in.
    map-claims: func(mapping: mapping) -> result<token, failure>;
}

/// Shapes the local account a brokered login creates or updates.
interface idp-mapper {
    use types.{call-context, failure, json};

    /// The account as the mappers before this one shaped it.
    record account {
        username: option<string>,
        email: option<string>,
        email-verified: bool,
        first-name: option<string>,
        last-name: option<string>,
        /// Attributes mappers set; they replace the account's values.
        attributes: list<tuple<string, list<string>>>,
    }

    record mapping {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this mapper.
        settings: list<tuple<string, string>>,
        /// What the provider said: `provider` (its alias), `subject`, `username`, `email`,
        /// `emailVerified`, `firstName`, `lastName` and `claims` (a JSON object).
        identity: json,
        account: account,
    }

    /// The account with this mapper's changes; it replaces the one passed in. Roles and groups
    /// stay with the built-in mappers.
    map-identity: func(mapping: mapping) -> result<account, failure>;
}

/// Checks values of the user profile's attributes.
interface profile-validator {
    use types.{call-context, failure, json};

    /// Why a value is refused: a message key the realm's texts translate, and its arguments.
    record violation {
        message: string,
        parameters: list<string>,
    }

    record value-check {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The settings of this validation of the attribute.
        settings: list<tuple<string, string>>,
        /// One non-blank value.
        value: string,
    }

    /// `none` when the value passes, what is wrong with it when it does not.
    check-value: func(check: value-check) -> result<option<violation>, failure>;
}

/// Receives the events of the realms that name it, at least once each, after the transaction
/// that recorded them committed.
interface event-sink {
    use types.{call-context, failure, json};

    record delivery {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        /// The event as webhooks receive it: `version`, `tenantId`, `realmId`, `type` and
        /// `event`. Repeated deliveries carry the same event id.
        event: json,
    }

    /// `unavailable` failures are delivered again later; the others are not.
    deliver: func(delivery: delivery) -> result<_, failure>;
}

/// Answers HTTP requests below `…/realms/{realm}/ext/{name}` of the realms it serves.
interface route {
    use types.{call-context, failure, json};

    record request {
        context: call-context,
        /// The installation settings, a JSON object.
        installation: json,
        method: string,
        /// Below the component's prefix, starting with `/`.
        path: string,
        query: option<string>,
        headers: list<tuple<string, string>>,
        body: list<u8>,
        /// The user and client of the request's access token, a JSON object, when it carries a
        /// valid one of the realm.
        subject: option<json>,
    }

    record response {
        status: u16,
        headers: list<tuple<string, string>>,
        body: list<u8>,
    }

    handle: func(request: request) -> result<response, failure>;
}

/// What every component implements; the server asks it once, when it loads the component.
world plugin-component {
    import log;
    export plugin;
}

world protocol-mapper-component {
    import log;
    export plugin;
    export protocol-mapper;
}

world idp-mapper-component {
    import log;
    export plugin;
    export idp-mapper;
}

world profile-validator-component {
    import log;
    export plugin;
    export profile-validator;
}

world event-sink-component {
    import log;
    import http;
    export plugin;
    export event-sink;
}

world route-component {
    import log;
    import http;
    export plugin;
    export route;
}

}
world component {
include kikkuroku:extension/protocol-mapper-component@0.1.0;
include kikkuroku:extension/idp-mapper-component@0.1.0;
include kikkuroku:extension/profile-validator-component@0.1.0;
include kikkuroku:extension/event-sink-component@0.1.0;
include kikkuroku:extension/route-component@0.1.0;
}
"####,
world: "kikkuroku:component/component",
with: {
"kikkuroku:extension/types@0.1.0": ::kikkuroku_extension::types,
"kikkuroku:extension/log@0.1.0": ::kikkuroku_extension::log,
"kikkuroku:extension/http@0.1.0": ::kikkuroku_extension::http,
},
runtime_path: "::kikkuroku_extension::__private::wit_bindgen::rt",
default_bindings_module: "crate::__kikkuroku_bindings",
});
}
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::plugin;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::protocol_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::idp_mapper;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::profile_validator;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::event_sink;
#[allow(unused_imports)]
pub use self::__kikkuroku_bindings::exports::kikkuroku::extension::route;
#[allow(unused_imports)]
pub(crate) use self::__kikkuroku_bindings::export;
};
}
