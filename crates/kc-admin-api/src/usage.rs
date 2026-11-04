use futures::{StreamExt, TryStreamExt, stream};
use kc_model::validation::{FieldPath, Refused};
use kc_model::{Invalid, ProviderId, StringMap};

use crate::error::AdminError;
use crate::request::AdminRequest;
use crate::vocabulary::field;

/// A provider named for one use with its settings, at `at` in the request.
#[derive(Debug)]
pub struct ComponentUse<'a> {
    point: &'static str,
    provider: &'a ProviderId,
    config: &'a StringMap,
    at: FieldPath,
    provider_member: &'static str,
}

impl<'a> ComponentUse<'a> {
    pub(crate) fn new(
        point: &'static str,
        provider: &'a ProviderId,
        config: &'a StringMap,
        at: FieldPath,
    ) -> Self {
        Self {
            point,
            provider,
            config,
            at,
            provider_member: field::PROVIDER,
        }
    }

    pub(crate) fn with_provider_member(self, provider_member: &'static str) -> Self {
        Self {
            provider_member,
            ..self
        }
    }
}

fn malformed(at: FieldPath, reason: &str) -> Refused {
    Refused::new(
        at,
        Invalid::Malformed {
            reason: reason.to_owned(),
        },
    )
}

/// Refuses the uses naming one of the realm's installations whose component does not
/// implement the use's extension point or whose usage schema refuses its settings; providers
/// the server provides and unknown ones pass.
pub(crate) async fn check_uses<P>(
    request: &AdminRequest<P>,
    uses: impl IntoIterator<Item = ComponentUse<'_>>,
) -> Result<(), AdminError> {
    let refusals: Vec<Refused> = stream::iter(uses)
        .then(|component_use| refusal(request, component_use))
        .try_filter_map(|refused| std::future::ready(Ok(refused)))
        .try_collect()
        .await?;
    if refusals.is_empty() {
        Ok(())
    } else {
        Err(AdminError::validation(refusals))
    }
}

async fn refusal<P>(
    request: &AdminRequest<P>,
    component_use: ComponentUse<'_>,
) -> Result<Option<Refused>, AdminError> {
    let components = request.state.components();
    if components.provides(component_use.provider) {
        return Ok(None);
    }
    let extensions = request.tx.extensions();
    let Some(extension) = extensions
        .get_by_name(request.context(), component_use.provider)
        .await?
    else {
        return Ok(None);
    };
    let provider = component_use.at.at(component_use.provider_member);
    let Some(module) = extensions
        .get_module(request.context(), &extension.module)
        .await?
    else {
        return Ok(Some(malformed(provider, field::UNKNOWN_MODULE)));
    };
    let component = match components.inspect(&extension.module, module.bytes).await {
        Ok(component) => component,
        Err(reason) => return Ok(Some(malformed(provider, &reason))),
    };
    if !component
        .description()
        .points
        .iter()
        .any(|point| point == component_use.point)
    {
        return Ok(Some(malformed(provider, field::UNSUPPORTED_POINT)));
    }
    Ok(component
        .check_usage(component_use.config)
        .err()
        .map(|reason| malformed(component_use.at.at(field::CONFIG), &reason)))
}
