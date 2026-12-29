use kc_model::{ClientIdentifier, UserId};

use crate::endpoint::{ActiveToken, EndpointContext, active};
use crate::error::{OAuthErrorKind, OAuthResult, Reason};
use crate::grant::GrantContext;
use crate::params::Params;
use crate::token::{Actor, MayAct};
use crate::vocabulary::{exchanged_token_type, param};

/// Who acts for the subject in a delegation: the user of `token`, an access token issued to the
/// requesting client or naming it as audience. The subject token's `may_act` has to name that
/// user, and its `client_id`, if any, both the actor token's holder and the requesting client.
/// The actor keeps the `act` of their own token.
pub(super) async fn delegated_actor(
    ctx: &GrantContext<'_>,
    endpoint: &EndpointContext<'_>,
    params: &Params,
    subject: &ActiveToken,
    token: &str,
) -> OAuthResult<Actor> {
    if params.require(param::ACTOR_TOKEN_TYPE)? != exchanged_token_type::ACCESS_TOKEN {
        return Err(Reason::UnsupportedTokenType.into());
    }
    let actor = active(endpoint, token).await.map_err(|err| {
        if err.kind() == OAuthErrorKind::InvalidToken {
            Reason::InvalidActorToken.into()
        } else {
            err
        }
    })?;
    let holder = actor.claims.client_id == ctx.client.client_id;
    if let Some(bound) = &actor.claims.cnf {
        if !holder {
            return Err(Reason::ActorTokenNotForClient.into());
        }
        ctx.holds(bound)?;
    }
    if !holder && !actor.claims.aud.contains(ctx.client.client_id.as_str()) {
        return Err(Reason::ActorTokenNotForClient.into());
    }
    let may_act = subject
        .claims
        .may_act
        .as_ref()
        .ok_or(Reason::ActorNotAllowed)?;
    let parties = Parties {
        actor: actor.user.id,
        subject: subject.user.id,
        actor_client: &actor.claims.client_id,
        client: &ctx.client.client_id,
    };
    if !parties.allowed_by(may_act) {
        return Err(Reason::ActorNotAllowed.into());
    }
    Ok(Actor {
        iss: None,
        sub: may_act.sub,
        client_id: may_act.client_id.clone(),
        act: actor.claims.act.map(Box::new),
    })
}

/// Who a delegation involves.
struct Parties<'a> {
    actor: UserId,
    subject: UserId,
    /// The client the actor's token was issued to.
    actor_client: &'a ClientIdentifier,
    /// The client asking for the exchange.
    client: &'a ClientIdentifier,
}

impl Parties<'_> {
    /// `may_act` has to name the actor, someone other than the subject, and, when it names a
    /// client, both the actor's and the requesting one.
    fn allowed_by(&self, may_act: &MayAct) -> bool {
        may_act.sub == self.actor
            && self.actor != self.subject
            && may_act
                .client_id
                .as_ref()
                .is_none_or(|client_id| client_id == self.actor_client && client_id == self.client)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT: &str = "agent";
    const PORTAL: &str = "portal";

    fn may_act(sub: UserId, client: Option<&str>) -> MayAct {
        MayAct {
            sub,
            client_id: client.map(|client| client.parse().unwrap()),
        }
    }

    #[test]
    fn may_act_names_the_actor_and_its_clients() {
        let (actor, subject) = (UserId::generate(), UserId::generate());
        let (agent, portal): (ClientIdentifier, ClientIdentifier) =
            (AGENT.parse().unwrap(), PORTAL.parse().unwrap());
        let parties = Parties {
            actor,
            subject,
            actor_client: &agent,
            client: &agent,
        };
        assert!(parties.allowed_by(&may_act(actor, None)));
        assert!(parties.allowed_by(&may_act(actor, Some(AGENT))));
        assert!(!parties.allowed_by(&may_act(subject, None)));
        assert!(!parties.allowed_by(&may_act(actor, Some(PORTAL))));
        let elsewhere = Parties {
            client: &portal,
            ..parties
        };
        assert!(elsewhere.allowed_by(&may_act(actor, None)));
        assert!(!elsewhere.allowed_by(&may_act(actor, Some(AGENT))));
    }

    #[test]
    fn nobody_acts_for_themselves() {
        let user = UserId::generate();
        let agent: ClientIdentifier = AGENT.parse().unwrap();
        let parties = Parties {
            actor: user,
            subject: user,
            actor_client: &agent,
            client: &agent,
        };
        assert!(!parties.allowed_by(&may_act(user, None)));
    }
}
