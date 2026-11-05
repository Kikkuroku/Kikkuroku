//! The paths extensions answer below each realm's `ext/`, which share the prefix with the routes
//! of components, named by their first segment.

use kc_model::ProviderId;

use super::Extensions;
use crate::extension::ExtensionError;

const SEPARATOR: char = '/';
/// Starts a path parameter, `{name}`, or a wildcard, `{*rest}`.
const PARAMETER: char = '{';

impl Extensions {
    /// The first segments of the extensions' realm routes: names below `ext/` no component may
    /// take.
    pub(crate) fn route_names(&self) -> impl Iterator<Item = &str> {
        self.routes
            .iter()
            .filter_map(|(path, _)| first_segment(path))
    }

    /// `self`, unless a realm route cannot be told from the routes of components: one whose
    /// first segment is missing or a parameter, which the router would refuse at startup, or one
    /// named like a component, whose requests below the name would reach the component.
    pub(crate) fn checked_routes(self) -> Result<Self, ExtensionError> {
        let refused = self
            .routes
            .iter()
            .find_map(|(path, _)| match first_segment(path) {
                None => Some(format!(
                    "the realm route {path} starts with no fixed segment"
                )),
                Some(name) if name.starts_with(PARAMETER) => {
                    Some(format!("the realm route {path} starts with a parameter"))
                }
                Some(name)
                    if self
                        .component_routes
                        .iter()
                        .any(|(id, _)| id.as_str() == name) =>
                {
                    Some(format!(
                        "the realm route {path} takes the name of the component {name}"
                    ))
                }
                Some(_) => None,
            });
        refused.map_or(Ok(self), |reason| Err(ExtensionError::new(reason)))
    }

    /// The route names that are provider ids, which realms' components cannot take.
    pub(super) fn route_ids(&self) -> impl Iterator<Item = ProviderId> + '_ {
        self.route_names()
            .filter_map(|name| ProviderId::parse(name).ok())
    }
}

fn first_segment(path: &str) -> Option<&str> {
    path.trim_start_matches(SEPARATOR)
        .split(SEPARATOR)
        .next()
        .filter(|segment| !segment.is_empty())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use axum::routing::get;
    use kc_model::RealmContext;

    use super::*;
    use crate::components::{RouteFailure, RouteHandler, RouteRequest, RouteResponse};

    struct Silent;

    #[async_trait]
    impl RouteHandler for Silent {
        async fn handle(
            &self,
            _: RealmContext,
            _: RouteRequest,
        ) -> Result<RouteResponse, RouteFailure> {
            Err(RouteFailure::Failed(String::new()))
        }
    }

    fn with_route(path: &str) -> Extensions {
        Extensions::default().with_realm_route(path, get(|| async {}))
    }

    fn refusal(extensions: Extensions) -> String {
        extensions
            .checked_routes()
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default()
    }

    #[test]
    fn routes_starting_with_a_fixed_segment_are_taken() {
        let extensions = with_route("/greeting").with_realm_route("/me/{id}", get(|| async {}));
        assert!(extensions.checked_routes().is_ok());
    }

    #[test]
    fn routes_the_router_could_not_tell_from_components_are_refused() {
        assert!(refusal(with_route("/{id}/x")).contains("parameter"));
        assert!(refusal(with_route("/{*rest}")).contains("parameter"));
        assert!(refusal(with_route("/")).contains("no fixed segment"));
        let shadowing = with_route("/whoami/x")
            .with_component_routes(ProviderId::from_builtin("whoami"), Arc::new(Silent));
        assert!(refusal(shadowing).contains("component whoami"));
    }

    #[test]
    fn route_names_are_reserved_from_realms_components() {
        let extensions =
            with_route("/greeting/{name}").with_realm_route("/Not An Id", get(|| async {}));
        assert_eq!(
            extensions.route_ids().collect::<Vec<_>>(),
            [ProviderId::from_builtin("greeting")]
        );
        assert!(
            extensions
                .provider_ids()
                .contains(&ProviderId::from_builtin("greeting"))
        );
    }
}
