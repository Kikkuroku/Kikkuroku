use async_trait::async_trait;
use kc_federation::Adoption;
use kc_model::User;

use crate::compensation::Compensation;
use crate::error::AuthResult;
use crate::provider::StepContext;

/// Removes the entry a provider made of a user the realm did not keep.
#[derive(Debug)]
struct Withdrawal(Adoption);

#[async_trait]
impl Compensation for Withdrawal {
    async fn undo(self: Box<Self>) {
        self.0.withdraw().await;
    }
}

/// `user`, whom the step just stored, with an entry at the writable provider taking new users
/// and linked to it; as they are when no provider takes them. The entry is added last, after
/// everything the realm checks, and its removal is the request's compensation: it goes again
/// when the request's transaction does not commit.
pub async fn adopted(ctx: &StepContext<'_>, user: User) -> AuthResult<User> {
    let Some(adoption) = ctx.federation.adopt(ctx.tx, ctx.realm, &user).await? else {
        return Ok(user);
    };
    let linked = adoption.adopted(user);
    ctx.compensate(Box::new(Withdrawal(adoption)));
    Ok(ctx.tx.users().update(linked).await?)
}
