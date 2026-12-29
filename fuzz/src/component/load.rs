use kc_wasm::{Component, ExtensionPoint};

use super::ENGINE;

const NAME: &str = "fuzzed";

/// Loads `data` as a component: compiled, linked, and asked to describe itself under the
/// engine's limits. Loading fails or gives a component that implements exactly the points it
/// declared, at least one.
pub fn component_load(data: &[u8]) {
    let engine = &*ENGINE;
    let Ok(component) =
        engine
            .tokio
            .block_on(Component::load(&engine.runtime, NAME, data.to_vec()))
    else {
        return;
    };
    let points = component.points();
    assert!(!points.is_empty());
    for (point, implemented) in [
        (ExtensionPoint::ProtocolMapper, component.maps_claims()),
        (ExtensionPoint::IdpMapper, component.maps_identities()),
        (
            ExtensionPoint::ProfileValidator,
            component.validates_values(),
        ),
        (ExtensionPoint::EventSink, component.delivers_events()),
        (ExtensionPoint::Route, component.answers_requests()),
    ] {
        assert_eq!(points.contains(&point), implemented, "{point}");
    }
}
