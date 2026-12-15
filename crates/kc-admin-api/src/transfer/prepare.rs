//! Hashing the plain-text passwords of a document ahead of its import, so that the import's
//! transaction is not held while they are hashed.

use futures::{TryStreamExt, stream};
use kc_core::hash_password_in_bulk;
use kc_crypto::PasswordHashing;

use super::document::{
    PasswordDocument, PlainPassword, RealmDocument, TenantDocument, UserDocument,
};
use crate::error::AdminError;

/// `document` with the hash of every plain-text password computed, one after the other as bulk
/// password work. The passwords stay in place for the realm's policy to check.
///
/// # Errors
///
/// When hashing fails or finds no turn in time.
pub async fn with_hashed_passwords(
    document: RealmDocument,
    hashing: PasswordHashing,
) -> Result<RealmDocument, AdminError> {
    let users = stream::iter(document.users.iter().cloned().map(Ok::<_, AdminError>))
        .and_then(|user| hashed(user, hashing))
        .try_collect()
        .await?;
    Ok(RealmDocument { users, ..document })
}

/// `document` with the hash of every plain-text password of every realm computed.
///
/// # Errors
///
/// As [`with_hashed_passwords`].
pub async fn tenant_with_hashed_passwords(
    document: TenantDocument,
    hashing: PasswordHashing,
) -> Result<TenantDocument, AdminError> {
    let TenantDocument {
        schema,
        version,
        tenant,
        realms,
    } = document;
    let realms = stream::iter(realms.into_iter().map(Ok::<_, AdminError>))
        .and_then(|realm| with_hashed_passwords(realm, hashing))
        .try_collect()
        .await?;
    Ok(TenantDocument {
        schema,
        version,
        tenant,
        realms,
    })
}

async fn hashed(user: UserDocument, hashing: PasswordHashing) -> Result<UserDocument, AdminError> {
    let Some(PasswordDocument::Plain(plain)) = &user.password else {
        return Ok(user);
    };
    let hash = hash_password_in_bulk(hashing, plain.value.expose().to_owned()).await?;
    let password = PasswordDocument::Plain(PlainPassword {
        hashed: Some(hash),
        ..plain.clone()
    });
    Ok(UserDocument {
        password: Some(password),
        ..user
    })
}

#[cfg(test)]
mod tests {
    use kc_crypto::HashVerifiers;
    use serde_json::json;

    use super::*;

    const HASHING: PasswordHashing = PasswordHashing {
        memory_kib: 8,
        iterations: 1,
        parallelism: 1,
    };

    #[tokio::test]
    async fn plain_passwords_get_their_hash_and_nothing_else_changes() {
        let document: RealmDocument = serde_json::from_value(json!({
            "version": 1, "realm": {"name": "shop"},
            "users": [
                {"username": "jane", "password": {"value": "correct horse battery"}},
                {"username": "john"},
            ],
        }))
        .unwrap();
        let prepared = with_hashed_passwords(document.clone(), HASHING)
            .await
            .unwrap();
        let hash = prepared
            .users
            .first()
            .and_then(|jane| match &jane.password {
                Some(PasswordDocument::Plain(plain)) => plain.hashed.clone(),
                _ => None,
            })
            .unwrap();
        assert!(HashVerifiers::built_in().verify(&hash, "correct horse battery"));
        assert_eq!(prepared.users[1], document.users[1]);
        assert_eq!(
            serde_json::to_value(&prepared).unwrap(),
            serde_json::to_value(&document).unwrap(),
            "the hash is no part of the document"
        );
    }
}
