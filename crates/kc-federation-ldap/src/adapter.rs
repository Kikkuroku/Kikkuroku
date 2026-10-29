use std::collections::HashSet;
use std::fmt;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use kc_model::{LdapBind, LdapConnection, LdapTransport, LdapUrl};
use ldap3::adapters::PagedResults;
use ldap3::exop::PasswordModify;
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Mod, SearchEntry};
use rustls::ClientConfig;
use tokio::sync::Mutex;

use crate::directory::{Change, Directory, PasswordWrite, Scope, Search};
use crate::entry::Entry;
use crate::error::{LdapError, LdapResult};
use crate::tls::client_config;
use crate::vocabulary::{result, user};

/// A directory reached over LDAP: searches share a small pool of connections bound as the
/// realm, each made lazily and made again once the server closed it; password checks bind on
/// connections of their own.
pub struct LdapDirectory {
    settings: Settings,
    pool: Vec<Mutex<Option<Ldap>>>,
    next: AtomicUsize,
}

impl fmt::Debug for LdapDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapDirectory")
            .field("urls", &self.settings.urls)
            .field("transport", &self.settings.transport)
            .field("pool_size", &self.pool.len())
            .finish_non_exhaustive()
    }
}

/// What every connection is made with.
struct Settings {
    urls: Vec<LdapUrl>,
    transport: LdapTransport,
    tls: Arc<ClientConfig>,
    bind: LdapBind,
    connect_timeout: Duration,
    read_timeout: Duration,
    page_size: Option<NonZeroU32>,
}

impl LdapDirectory {
    /// The directory `connection` describes. Connects only when used; refused for settings
    /// that do not validate or certificates that do not parse.
    pub fn new(connection: &LdapConnection) -> LdapResult<Self> {
        connection
            .validate()
            .map_err(|err| LdapError::configuration(err.to_string()))?;
        Ok(Self {
            settings: Settings {
                urls: connection.urls.clone(),
                transport: connection.transport,
                tls: client_config(&connection.trusted_certificates)?,
                bind: connection.bind.clone(),
                connect_timeout: connection.connect_timeout,
                read_timeout: connection.read_timeout,
                page_size: connection.page_size,
            },
            pool: (0..connection.pool_size.get())
                .map(|_| Mutex::new(None))
                .collect(),
            next: AtomicUsize::new(0),
        })
    }

    /// A pooled connection bound as the realm, with its slot.
    async fn pooled(&self) -> LdapResult<(usize, Ldap)> {
        let index = self.next.fetch_add(1, Ordering::Relaxed) % self.pool.len();
        let mut slot = self.pool[index].lock().await;
        if let Some(ldap) = slot.as_mut()
            && !ldap.is_closed()
        {
            return Ok((index, ldap.clone()));
        }
        let ldap = self.settings.bound().await?;
        *slot = Some(ldap.clone());
        Ok((index, ldap))
    }

    /// `operation` on a pooled connection, once more on a new one when the first broke.
    async fn on_pooled<T, F, Fut>(&self, operation: F) -> LdapResult<T>
    where
        F: Fn(Ldap) -> Fut,
        Fut: Future<Output = Result<T, ldap3::LdapError>>,
    {
        let (index, ldap) = self.pooled().await?;
        match operation(ldap).await {
            Ok(value) => Ok(value),
            Err(err) if is_answer(&err) => Err(failed(&err)),
            Err(err) => {
                tracing::debug!(error = %err, "pooled LDAP connection broke, connecting again");
                *self.pool[index].lock().await = None;
                let (_, ldap) = self.pooled().await?;
                operation(ldap).await.map_err(|err| failed(&err))
            }
        }
    }
}

impl Settings {
    /// A connection to the first URL that answers, not bound yet.
    async fn open(&self) -> LdapResult<Ldap> {
        let mut reasons = Vec::new();
        for url in &self.urls {
            match self.connect(url).await {
                Ok(ldap) => return Ok(ldap),
                Err(err) => reasons.push(format!("{url}: {err}")),
            }
        }
        Err(LdapError::unavailable(format!(
            "no LDAP server answered ({})",
            reasons.join("; ")
        )))
    }

    async fn connect(&self, url: &LdapUrl) -> Result<Ldap, ldap3::LdapError> {
        let settings = LdapConnSettings::new()
            .set_conn_timeout(self.connect_timeout)
            .set_config(Arc::clone(&self.tls))
            .set_starttls(!url.is_tls() && self.transport == LdapTransport::StartTls);
        let (connection, ldap) = LdapConnAsync::with_settings(settings, url.as_str()).await?;
        tokio::spawn(async move {
            if let Err(err) = connection.drive().await {
                tracing::debug!(error = %err, "LDAP connection ended");
            }
        });
        Ok(ldap)
    }

    /// A connection bound as the realm.
    async fn bound(&self) -> LdapResult<Ldap> {
        let mut ldap = self.open().await?;
        match &self.bind {
            LdapBind::Anonymous => Ok(ldap),
            LdapBind::Simple { password, .. } if password.expose().is_empty() => {
                Err(LdapError::credentials("an empty password binds nobody"))
            }
            LdapBind::Simple { name, password } => {
                let answer = ldap
                    .with_timeout(self.read_timeout)
                    .simple_bind(name.as_str(), password.expose())
                    .await
                    .map_err(|err| failed(&err))?;
                match answer.rc {
                    result::SUCCESS => Ok(ldap),
                    result::INVALID_CREDENTIALS => Err(LdapError::credentials(format!(
                        "the directory refused the bind as {name}"
                    ))),
                    _ => Err(LdapError::refused(format!(
                        "the bind as {name} failed: {answer}"
                    ))),
                }
            }
        }
    }
}

#[async_trait]
impl Directory for LdapDirectory {
    async fn search(&self, search: &Search<'_>) -> LdapResult<Vec<Entry>> {
        let base = search.base.as_str();
        let scope = match search.scope {
            Scope::OneLevel => ldap3::Scope::OneLevel,
            Scope::Subtree => ldap3::Scope::Subtree,
        };
        let filter = search.filter.to_string();
        let attributes: Vec<String> = search
            .attributes
            .iter()
            .map(|attribute| (*attribute).to_owned())
            .collect();
        let timeout = self.settings.read_timeout;
        let page_size = self.settings.page_size;
        self.on_pooled(|mut ldap| {
            let filter = filter.clone();
            let attributes = attributes.clone();
            async move {
                let found = match page_size {
                    Some(size) => {
                        let pages =
                            PagedResults::new(i32::try_from(size.get()).unwrap_or(i32::MAX));
                        let mut stream = ldap
                            .with_timeout(timeout)
                            .streaming_search_with(pages, base, scope, &filter, attributes)
                            .await?;
                        let mut entries = Vec::new();
                        while let Some(entry) = stream.next().await? {
                            entries.push(entry);
                        }
                        stream.finish().await.success()?;
                        entries
                    }
                    None => {
                        ldap.with_timeout(timeout)
                            .search(base, scope, &filter, attributes)
                            .await?
                            .success()?
                            .0
                    }
                };
                Ok(found
                    .into_iter()
                    .map(SearchEntry::construct)
                    .map(|entry| Entry::new(entry.dn, entry.attrs, entry.bin_attrs))
                    .collect())
            }
        })
        .await
    }

    async fn authenticate(&self, dn: &str, password: &str) -> LdapResult<bool> {
        if password.is_empty() {
            return Ok(false);
        }
        let mut ldap = self.settings.open().await?;
        let answer = ldap
            .with_timeout(self.settings.read_timeout)
            .simple_bind(dn, password)
            .await
            .map_err(|err| failed(&err));
        let _ = ldap.unbind().await;
        match answer?.rc {
            result::SUCCESS => Ok(true),
            result::INVALID_CREDENTIALS => Ok(false),
            rc => Err(LdapError::refused(format!(
                "the bind as {dn} failed with result code {rc}"
            ))),
        }
    }

    async fn check(&self) -> LdapResult<()> {
        let mut ldap = self.settings.bound().await?;
        let _ = ldap.unbind().await;
        Ok(())
    }

    async fn add(&self, dn: &str, attributes: &[(String, Vec<Vec<u8>>)]) -> LdapResult<()> {
        let timeout = self.settings.read_timeout;
        self.on_pooled(|mut ldap| {
            let attributes: Vec<(Vec<u8>, HashSet<Vec<u8>>)> = attributes
                .iter()
                .map(|(name, values)| (name.clone().into_bytes(), values.iter().cloned().collect()))
                .collect();
            async move {
                ldap.with_timeout(timeout)
                    .add(dn, attributes)
                    .await?
                    .success()
                    .map(|_| ())
            }
        })
        .await
    }

    async fn modify(&self, dn: &str, changes: &[Change]) -> LdapResult<()> {
        let timeout = self.settings.read_timeout;
        self.on_pooled(|mut ldap| {
            let mods: Vec<Mod<Vec<u8>>> = changes.iter().map(modification).collect();
            async move {
                ldap.with_timeout(timeout)
                    .modify(dn, mods)
                    .await?
                    .success()
                    .map(|_| ())
            }
        })
        .await
    }

    async fn delete(&self, dn: &str) -> LdapResult<()> {
        let timeout = self.settings.read_timeout;
        self.on_pooled(|mut ldap| async move {
            ldap.with_timeout(timeout)
                .delete(dn)
                .await?
                .success()
                .map(|_| ())
        })
        .await
    }

    async fn set_password(&self, dn: &str, password: &str, write: PasswordWrite) -> LdapResult<()> {
        if password.is_empty() {
            return Err(LdapError::refused("an empty password is no password"));
        }
        match write {
            PasswordWrite::ModifyOperation => {
                let timeout = self.settings.read_timeout;
                self.on_pooled(|mut ldap| async move {
                    ldap.with_timeout(timeout)
                        .extended(PasswordModify {
                            user_id: Some(dn),
                            old_pass: None,
                            new_pass: Some(password),
                        })
                        .await?
                        .success()
                        .map(|_| ())
                })
                .await
            }
            PasswordWrite::ActiveDirectory => {
                self.modify(
                    dn,
                    &[Change::Replace {
                        attribute: user::UNICODE_PASSWORD.to_owned(),
                        values: vec![unicode_password(password)],
                    }],
                )
                .await
            }
        }
    }
}

fn modification(change: &Change) -> Mod<Vec<u8>> {
    let values = |values: &[Vec<u8>]| values.iter().cloned().collect::<HashSet<_>>();
    match change {
        Change::Replace {
            attribute,
            values: given,
        } => Mod::Replace(attribute.clone().into_bytes(), values(given)),
        Change::Add {
            attribute,
            values: given,
        } => Mod::Add(attribute.clone().into_bytes(), values(given)),
        Change::Remove {
            attribute,
            values: given,
        } => Mod::Delete(attribute.clone().into_bytes(), values(given)),
    }
}

/// `password` as Active Directory's `unicodePwd` takes it: in quotes, as UTF-16LE.
fn unicode_password(password: &str) -> Vec<u8> {
    [user::PASSWORD_QUOTE]
        .into_iter()
        .chain(password.chars())
        .chain([user::PASSWORD_QUOTE])
        .collect::<String>()
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// Whether `err` is the directory's answer to an operation, not a broken connection.
fn is_answer(err: &ldap3::LdapError) -> bool {
    matches!(err, ldap3::LdapError::LdapResult { .. })
}

fn failed(err: &ldap3::LdapError) -> LdapError {
    if is_answer(err) {
        LdapError::refused(err.to_string())
    } else {
        LdapError::unavailable(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_directory_passwords_are_quoted_utf16le() {
        assert_eq!(
            unicode_password("Pä1"),
            [0x22, 0, b'P', 0, 0xe4, 0, b'1', 0, 0x22, 0]
        );
    }
}
