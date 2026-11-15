use std::sync::Arc;

use futures::{StreamExt, TryStreamExt, stream};
use kc_model::{AuthenticationSession, RequiredAction, User};

use super::super::registry::RequiredActions;
use super::super::{ActionContext, RequiredActionProvider};
use crate::error::{AuthError, AuthResult};

use super::{Progress, Running};

impl RequiredActions {
    /// The enabled action that is due with the lowest priority: listed for the user or the
    /// login, or triggered, and not settled in this run.
    pub(super) async fn pending<'a>(
        &'a self,
        run: &'a Running<'a>,
        session: &AuthenticationSession,
        user: &User,
        progress: &Progress,
    ) -> AuthResult<Option<(&'a RequiredAction, &'a Arc<dyn RequiredActionProvider>)>> {
        let candidates = run
            .defined
            .iter()
            .filter(|action| action.enabled && !progress.settled.contains(&action.alias))
            .filter_map(|action| {
                self.providers
                    .get(&action.provider)
                    .map(|provider| (action, provider))
            });
        let due: Vec<(&RequiredAction, &Arc<dyn RequiredActionProvider>)> =
            stream::iter(candidates)
                .map(Ok)
                .try_filter_map(|(action, provider)| async move {
                    let listed = user.required_actions.contains(&action.alias)
                        || session.required_actions.contains(&action.alias);
                    let due = listed
                        || provider
                            .triggered(&ActionContext {
                                flow: run.ctx,
                                standing: run.standing,
                                session,
                                user,
                                action,
                                requested: session
                                    .request
                                    .action
                                    .as_ref()
                                    .filter(|requested| requested.alias == action.alias),
                            })
                            .await?;
                    Ok::<_, AuthError>(due.then_some((action, provider)))
                })
                .try_collect()
                .await?;
        Ok(due.into_iter().min_by_key(|(action, _)| action.priority))
    }
}
