use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_model::{LdapBind, LdapConnection, LdapDn, LdapTransport, LdapUrl, Secret};
use kc_net::Destinations;
use ldap3::adapters::{Adapter, EntriesOnly, PagedResults};
use ldap3::exop::PasswordModify;
use ldap3::{
    Ldap, LdapConnAsync, LdapConnSettings, LdapError as ProtocolError, Mod, SearchEntry, StdStream,
};
use rustls::ClientConfig;

use crate::directory::{Bind, BindRefusal, Change, Directory, PasswordWrite, Scope, Search};
use crate::entry::Entry;
use crate::error::{LdapError, LdapResult};
use crate::pool::{Connector, Pool};
use crate::tls::client_config;
use crate::vocabulary::{report, result, user};

/// A directory reached over LDAP: searches share a small pool of connections bound as the
/// realm, each made lazily and made again once the server closed it; password checks bind on
/// connections of their own.
pub struct LdapDirectory {
    pool: Pool<Settings>,
}

impl fmt::Debug for LdapDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let connection = &self.pool.connector().connection;
        f.debug_struct("LdapDirectory")
            .field("urls", &connection.urls)
            .field("transport", &connection.transport)
            .field("pool_size", &self.pool.size())
            .finish_non_exhaustive()
    }
}

/// What every connection is made with.
struct Settings {
    connection: LdapConnection,
    tls: Arc<ClientConfig>,
    destinations: Destinations,
}

impl LdapDirectory {
    /// The directory `connection` describes, at the addresses `destinations` allow. Connects
    /// only when used; refused for settings that do not validate, certificates that do not
    /// parse, or connections without encryption that `destinations` refuse.
    pub fn new(connection: &LdapConnection, destinations: &Destinations) -> LdapResult<Self> {
        connection
            .validate()
            .map_err(|err| LdapError::configuration(err.to_string()))?;
        connection
            .urls
            .iter()
            .try_for_each(|url| {
                destinations.admit(
                    url.host(),
                    url.is_tls() || connection.transport == LdapTransport::StartTls,
                )
            })
            .map_err(|err| LdapError::configuration(err.to_string()))?;
        let settings = Settings {
            connection: connection.clone(),
            tls: client_config(&connection.trusted_certificates)?,
            destinations: destinations.clone(),
        };
        Ok(Self {
            pool: Pool::new(settings, connection.pool_size),
        })
    }

    /// `operation` on a pooled connection, once more on a new connection in the same slot when
    /// the first broke.
    async fn on_pooled<T, F, Fut>(&self, operation: F) -> LdapResult<T>
    where
        F: Fn(Ldap) -> Fut,
        Fut: Future<Output = Result<T, ProtocolError>>,
    {
        let pooled = self.pool.take().await?;
        match operation(pooled.connection.clone()).await {
            Err(err) if Failure::of(&err) == Failure::Broken => {
                tracing::debug!(error = %err, "pooled LDAP connection broke, connecting again");
                let renewed = self.pool.replace(&pooled).await?;
                operation(renewed.connection)
                    .await
                    .map_err(|err| failed(&err))
            }
            done => done.map_err(|err| failed(&err)),
        }
    }
}

impl Settings {
    /// A connection to the first URL that answers, not bound yet.
    async fn open(&self) -> LdapResult<Ldap> {
        let mut reasons = Vec::new();
        for url in &self.connection.urls {
            match self.connect(url).await {
                Ok(ldap) => return Ok(ldap),
                Err(err) => reasons.push([url.as_str(), report::CAUSE, &err.to_string()].concat()),
            }
        }
        Err(LdapError::unavailable(format!(
            "no LDAP server answered ({})",
            reasons.join(report::SEPARATOR)
        )))
    }

    /// A connection to an address of `url` that `destinations` allow; certificates are still
    /// verified for the URL's host.
    async fn connect(&self, url: &LdapUrl) -> Result<Ldap, ProtocolError> {
        let stream = self
            .destinations
            .connect(url.host(), url.port(), self.connection.connect_timeout)
            .await?
            .into_std()?;
        let settings = LdapConnSettings::new()
            .set_conn_timeout(self.connection.connect_timeout)
            .set_config(Arc::clone(&self.tls))
            .set_starttls(self.connection.transport == LdapTransport::StartTls)
            .set_std_stream(StdStream::Tcp(stream));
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
        match &self.connection.bind {
            LdapBind::Anonymous => Ok(ldap),
            LdapBind::Simple { name, password } => {
                let answer = ldap
                    .with_timeout(self.connection.read_timeout)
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
impl Connector for Settings {
    type Connection = Ldap;

    async fn connect(&self) -> LdapResult<Ldap> {
        self.bound().await
    }

    fn is_closed(&self, connection: &mut Ldap) -> bool {
        connection.is_closed()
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
        let connection = &self.pool.connector().connection;
        let (timeout, page_size) = (connection.read_timeout, connection.page_size);
        let found = self
            .on_pooled(|mut ldap| {
                let filter = filter.clone();
                let attributes = attributes.clone();
                async move {
                    match page_size {
                        Some(size) => {
                            let pages =
                                PagedResults::new(i32::try_from(size.get()).unwrap_or(i32::MAX));
                            let adapters: Vec<Box<dyn Adapter<'_, String, Vec<String>>>> =
                                vec![Box::new(EntriesOnly::new()), Box::new(pages)];
                            let mut stream = ldap
                                .with_timeout(timeout)
                                .streaming_search_with(adapters, base, scope, &filter, attributes)
                                .await?;
                            let mut entries = Vec::new();
                            while let Some(entry) = stream.next().await? {
                                entries.push(entry);
                            }
                            stream.finish().await.success()?;
                            Ok(entries)
                        }
                        None => ldap
                            .with_timeout(timeout)
                            .search(base, scope, &filter, attributes)
                            .await?
                            .success()
                            .map(|(entries, _)| entries),
                    }
                }
            })
            .await?;
        found
            .into_iter()
            .map(SearchEntry::construct)
            .map(|entry| {
                LdapDn::parse(&entry.dn)
                    .map(|dn| Entry::new(dn, entry.attrs, entry.bin_attrs))
                    .map_err(|_| {
                        LdapError::refused(format!(
                            "the directory sent the entry {}, whose name does not parse",
                            entry.dn
                        ))
                    })
            })
            .collect()
    }

    async fn authenticate(&self, dn: &LdapDn, password: &Secret) -> LdapResult<Bind> {
        if password.expose().is_empty() {
            return Ok(Bind::Refused(BindRefusal::Credentials));
        }
        let settings = self.pool.connector();
        let mut ldap = settings.open().await?;
        let answer = ldap
            .with_timeout(settings.connection.read_timeout)
            .simple_bind(dn.as_str(), password.expose())
            .await
            .map_err(|err| failed(&err));
        let _ = ldap.unbind().await;
        let answer = answer?;
        match answer.rc {
            result::SUCCESS => Ok(Bind::Accepted),
            result::INVALID_CREDENTIALS => {
                Ok(Bind::Refused(BindRefusal::from_diagnostic(&answer.text)))
            }
            rc => Err(LdapError::refused(format!(
                "the bind as {dn} failed with result code {rc}"
            ))),
        }
    }

    async fn check(&self) -> LdapResult<()> {
        let mut ldap = self.pool.connector().bound().await?;
        let _ = ldap.unbind().await;
        Ok(())
    }

    async fn add(&self, dn: &LdapDn, attributes: &[(String, Vec<Vec<u8>>)]) -> LdapResult<()> {
        let timeout = self.pool.connector().connection.read_timeout;
        self.on_pooled(|mut ldap| {
            let attributes: Vec<(Vec<u8>, HashSet<Vec<u8>>)> = attributes
                .iter()
                .map(|(name, values)| (name.clone().into_bytes(), values.iter().cloned().collect()))
                .collect();
            async move {
                ldap.with_timeout(timeout)
                    .add(dn.as_str(), attributes)
                    .await?
                    .success()
                    .map(|_| ())
            }
        })
        .await
    }

    async fn modify(&self, dn: &LdapDn, changes: &[Change]) -> LdapResult<()> {
        let timeout = self.pool.connector().connection.read_timeout;
        self.on_pooled(|mut ldap| {
            let mods: Vec<Mod<Vec<u8>>> = changes.iter().map(modification).collect();
            async move {
                ldap.with_timeout(timeout)
                    .modify(dn.as_str(), mods)
                    .await?
                    .success()
                    .map(|_| ())
            }
        })
        .await
    }

    async fn delete(&self, dn: &LdapDn) -> LdapResult<()> {
        let timeout = self.pool.connector().connection.read_timeout;
        self.on_pooled(|mut ldap| async move {
            ldap.with_timeout(timeout)
                .delete(dn.as_str())
                .await?
                .success()
                .map(|_| ())
        })
        .await
    }

    async fn set_password(
        &self,
        dn: &LdapDn,
        password: &Secret,
        write: PasswordWrite,
    ) -> LdapResult<()> {
        if password.expose().is_empty() {
            return Err(LdapError::refused("an empty password is no password"));
        }
        match write {
            PasswordWrite::ModifyOperation => {
                let timeout = self.pool.connector().connection.read_timeout;
                self.on_pooled(|mut ldap| async move {
                    ldap.with_timeout(timeout)
                        .extended(PasswordModify {
                            user_id: Some(dn.as_str()),
                            old_pass: None,
                            new_pass: Some(password.expose()),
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
                        values: vec![unicode_password(password.expose())],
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

/// What a failed operation tells about its connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// The connection broke; a new one may carry the operation.
    Broken,
    /// The server did not answer in time; the connection stays.
    Late,
    /// The server answered with an error, or with something unreadable.
    Refused,
    /// The settings do not make a valid operation, e.g. a filter that does not parse.
    Misconfigured,
}

impl Failure {
    fn of(err: &ProtocolError) -> Self {
        match err {
            ProtocolError::Io { .. }
            | ProtocolError::OpSend { .. }
            | ProtocolError::ResultRecv { .. }
            | ProtocolError::IdScrubSend { .. }
            | ProtocolError::MiscSend { .. }
            | ProtocolError::EndOfStream
            | ProtocolError::Rustls { .. } => Self::Broken,
            ProtocolError::Timeout { .. } => Self::Late,
            ProtocolError::FilterParsing
            | ProtocolError::AdapterInit(_)
            | ProtocolError::UrlParsing { .. }
            | ProtocolError::UnknownScheme(_)
            | ProtocolError::InvalidScopeString(_)
            | ProtocolError::EmptyUnixPath
            | ProtocolError::PortInUnixPath
            | ProtocolError::MismatchedStreamType
            | ProtocolError::DNSName { .. } => Self::Misconfigured,
            _ => Self::Refused,
        }
    }
}

fn failed(err: &ProtocolError) -> LdapError {
    match Failure::of(err) {
        Failure::Broken | Failure::Late => LdapError::unavailable(err.to_string()),
        Failure::Refused => LdapError::refused(err.to_string()),
        Failure::Misconfigured => LdapError::configuration(err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use kc_net::Plaintext;

    use super::*;

    fn connection(url: &str, transport: LdapTransport) -> LdapConnection {
        LdapConnection {
            transport,
            ..LdapConnection::new(vec![LdapUrl::parse(url).unwrap()], LdapBind::Anonymous)
        }
    }

    #[test]
    fn directories_without_encryption_are_refused_where_the_destinations_refuse_them() {
        let refusing = Destinations::default().with_plaintext(Plaintext::Refused);
        let plain = connection("ldap://ldap.example.com", LdapTransport::Plain);
        assert!(LdapDirectory::new(&plain, &refusing).is_err());
        assert!(LdapDirectory::new(&plain, &Destinations::default()).is_ok());
        for encrypted in [
            connection("ldap://ldap.example.com", LdapTransport::StartTls),
            connection("ldaps://ldap.example.com", LdapTransport::Plain),
        ] {
            assert!(LdapDirectory::new(&encrypted, &refusing).is_ok());
        }
    }

    #[test]
    fn active_directory_passwords_are_quoted_utf16le() {
        assert_eq!(
            unicode_password("Pä1"),
            [0x22, 0, b'P', 0, 0xe4, 0, b'1', 0, 0x22, 0]
        );
    }
}
