use std::time::Duration;

use metrics::Label;

use super::names::{label, metric, value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ComponentOrigin {
    Operator,
    Realm,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ComponentCall<'a> {
    pub(crate) origin: ComponentOrigin,
    pub(crate) point: &'static str,
    pub(crate) component: Option<&'a str>,
    pub(crate) failure: Option<&'static str>,
    pub(crate) realm: Option<(&'a str, &'a str)>,
    pub(crate) elapsed: Duration,
}

pub(crate) fn component_call(call: &ComponentCall<'_>) {
    let origin = match call.origin {
        ComponentOrigin::Operator => value::component_origin::OPERATOR,
        ComponentOrigin::Realm => value::component_origin::REALM,
    };
    let labels: Vec<Label> = [
        Label::new(label::POINT, call.point),
        Label::new(label::ORIGIN, origin),
        Label::new(label::OUTCOME, call.failure.unwrap_or(value::SUCCESS)),
    ]
    .into_iter()
    .chain(
        call.component
            .map(|component| Label::new(label::COMPONENT, component.to_owned())),
    )
    .chain(call.realm.into_iter().flat_map(|(tenant, realm)| {
        [
            Label::new(label::TENANT, tenant.to_owned()),
            Label::new(label::REALM, realm.to_owned()),
        ]
    }))
    .collect();
    metrics::counter!(metric::COMPONENT_CALLS, labels).increment(1);
    metrics::histogram!(
        metric::COMPONENT_CALL_DURATION,
        label::POINT => call.point,
        label::ORIGIN => origin,
    )
    .record(call.elapsed);
}
