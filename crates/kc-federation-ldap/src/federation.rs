use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_federation::{
    FederatedUser, FederationError, FederationErrorKind, FederationProvider, FederationResult,
    Lookup, ProviderSettings, UserFederation,
};
use kc_model::vocabulary::attribute;
use kc_model::{
    Component, ComponentId, LdapConnection, LdapFederation, LdapScope, LdapVendor, Secret,
    Timestamp, User, Username,
};
use moka::sync::Cache;

use crate::adapter::LdapDirectory;
use crate::directory::{Change, Directory, PasswordWrite, Scope, Search};
use crate::entry::Entry;
use crate::error::{LdapError, LdapErrorKind};
use crate::filter::Filter;
use crate::guid::{guid_bytes, guid_text};
use crate::mapper::{EntryMapper, LdapMappers};
use crate::vocabulary::user;

/// The providers' directories kept at most.
const DIRECTORIES: u64 = 1024;

/// LDAP directories as user federation providers. Each provider gets its own `LdapDirectory`,
/// made again once its connection settings change; its mappers, of the kinds `mappers` knows,
/// read the users' profiles and grants from their entries.
pub struct LdapUserFederation {
    directories: Cache<ComponentId, Arc<Cached>>,
    mappers: LdapMappers,
}

struct Cached {
    connection: LdapConnection,
    directory: Arc<LdapDirectory>,
}

impl Default for LdapUserFederation {
    fn default() -> Self {
        Self::new(LdapMappers::built_in())
    }
}

impl fmt::Debug for LdapUserFederation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapUserFederation")
            .field("directories", &self.directories.entry_count())
            .field("mappers", &self.mappers)
            .finish()
    }
}

impl LdapUserFederation {
    pub fn new(mappers: LdapMappers) -> Self {
        Self {
            directories: Cache::new(DIRECTORIES),
            mappers,
        }
    }

    /// The settings and directory of `provider`.
    fn provider<'a>(
        &self,
        provider: &'a Component,
    ) -> FederationResult<(&'a LdapFederation, Arc<LdapDirectory>)> {
        let federation = provider.config.ldap_federation().ok_or_else(|| {
            FederationError::new(
                FederationErrorKind::Misconfigured,
                format!("{} is no LDAP provider", provider.name),
            )
        })?;
        if let Some(cached) = self
            .directories
            .get(&provider.id)
            .filter(|cached| cached.connection == federation.connection)
        {
            return Ok((federation, Arc::clone(&cached.directory)));
        }
        let directory = Arc::new(LdapDirectory::new(&federation.connection).map_err(failed)?);
        self.directories.insert(
            provider.id,
            Arc::new(Cached {
                connection: federation.connection.clone(),
                directory: Arc::clone(&directory),
            }),
        );
        Ok((federation, directory))
    }
}

#[async_trait]
impl UserFederation for LdapUserFederation {
    fn settings(&self, component: &Component) -> Option<ProviderSettings> {
        component
            .config
            .ldap_federation()
            .map(ProviderSettings::from)
    }

    async fn find(
        &self,
        provider: FederationProvider<'_>,
        lookup: Lookup<'_>,
    ) -> FederationResult<Option<FederatedUser>> {
        let (federation, directory) = self.provider(provider.component)?;
        let mappers = self.mappers.configured(provider.mappers)?;
        let condition = match lookup {
            Lookup::Username(username) => Filter::equals(
                federation.users.username_attribute.as_str(),
                username.as_str(),
            ),
            Lookup::Email(email) => {
                let Some(holder) = mappers
                    .iter()
                    .find_map(|mapper| mapper.search_attribute(attribute::EMAIL))
                else {
                    return Ok(None);
                };
                Filter::equals(holder, email.as_str())
            }
        };
        match only_entry(directory.as_ref(), federation, &mappers, condition).await? {
            Some(entry) => federated_user(directory.as_ref(), federation, &mappers, &entry).await,
            None => Ok(None),
        }
    }

    async fn get(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
    ) -> FederationResult<Option<FederatedUser>> {
        let (federation, directory) = self.provider(provider.component)?;
        let mappers = self.mappers.configured(provider.mappers)?;
        match only_entry(
            directory.as_ref(),
            federation,
            &mappers,
            identified(federation, external_id),
        )
        .await?
        {
            Some(entry) => federated_user(directory.as_ref(), federation, &mappers, &entry).await,
            None => Ok(None),
        }
    }

    async fn authenticate(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
        password: &str,
    ) -> FederationResult<bool> {
        let (federation, directory) = self.provider(provider.component)?;
        match only_entry(
            directory.as_ref(),
            federation,
            &[],
            identified(federation, external_id),
        )
        .await?
        {
            Some(entry) => directory
                .authenticate(&entry.dn, &Secret::new(password))
                .await
                .map_err(failed),
            None => Ok(false),
        }
    }

    async fn check(&self, provider: FederationProvider<'_>) -> FederationResult<()> {
        let (_, directory) = self.provider(provider.component)?;
        directory.check().await.map_err(failed)
    }

    fn managed(&self, provider: FederationProvider<'_>) -> FederationResult<BTreeSet<String>> {
        Ok(self
            .mappers
            .configured(provider.mappers)?
            .iter()
            .flat_map(|mapper| mapper.sets())
            .collect())
    }

    fn written(&self, provider: FederationProvider<'_>) -> FederationResult<BTreeSet<String>> {
        Ok(self
            .mappers
            .configured(provider.mappers)?
            .iter()
            .flat_map(|mapper| mapper.writes())
            .collect())
    }

    async fn update(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
        user: &User,
    ) -> FederationResult<()> {
        let (federation, directory) = self.provider(provider.component)?;
        let mappers = self.mappers.configured(provider.mappers)?;
        let entry = user_entry(directory.as_ref(), federation, &mappers, external_id).await?;
        let changes: Vec<Change> = mappers
            .iter()
            .flat_map(|mapper| mapper.written(&entry, user))
            .collect();
        if changes.is_empty() {
            return Ok(());
        }
        directory.modify(&entry.dn, &changes).await.map_err(failed)
    }

    async fn set_password(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
        password: &str,
    ) -> FederationResult<()> {
        let (federation, directory) = self.provider(provider.component)?;
        let entry = user_entry(directory.as_ref(), federation, &[], external_id).await?;
        let write = match federation.vendor {
            LdapVendor::ActiveDirectory => PasswordWrite::ActiveDirectory,
            LdapVendor::Other => PasswordWrite::ModifyOperation,
        };
        directory
            .set_password(&entry.dn, &Secret::new(password), write)
            .await
            .map_err(failed)
    }

    async fn users(
        &self,
        provider: FederationProvider<'_>,
        changed_since: Option<Timestamp>,
    ) -> FederationResult<Vec<FederatedUser>> {
        let (federation, directory) = self.provider(provider.component)?;
        let mappers = self.mappers.configured(provider.mappers)?;
        let changed = changed_since.map(|since| changed_after(federation, since));
        let entries = user_entries(directory.as_ref(), federation, &mappers, changed).await?;
        let mut users = Vec::with_capacity(entries.len());
        for entry in &entries {
            users.extend(federated_user(directory.as_ref(), federation, &mappers, entry).await?);
        }
        Ok(users)
    }
}

/// The entry of the user `external_id`, with the attributes `mappers` read; refused once the
/// directory no longer has it.
async fn user_entry(
    directory: &dyn Directory,
    federation: &LdapFederation,
    mappers: &[Box<dyn EntryMapper>],
    external_id: &str,
) -> FederationResult<Entry> {
    only_entry(
        directory,
        federation,
        mappers,
        identified(federation, external_id),
    )
    .await?
    .ok_or_else(|| {
        FederationError::new(
            FederationErrorKind::Refused,
            "the directory no longer has the user's entry",
        )
    })
}

/// The condition of entries the directory changed at or after `since`.
fn changed_after(federation: &LdapFederation, since: Timestamp) -> Filter {
    let (attribute, format) = match federation.vendor {
        LdapVendor::ActiveDirectory => (user::WHEN_CHANGED, user::ACTIVE_DIRECTORY_TIME),
        LdapVendor::Other => (user::MODIFY_TIMESTAMP, user::GENERALIZED_TIME),
    };
    Filter::AtLeast {
        attribute: attribute.to_owned(),
        value: since.format(format).to_string(),
    }
}

/// The one user entry matching `condition`, with the attributes `mappers` read; refused when
/// several match.
async fn only_entry(
    directory: &dyn Directory,
    federation: &LdapFederation,
    mappers: &[Box<dyn EntryMapper>],
    condition: Filter,
) -> FederationResult<Option<Entry>> {
    let found = user_entries(directory, federation, mappers, Some(condition)).await?;
    match <[Entry; 1]>::try_from(found) {
        Ok([entry]) => Ok(Some(entry)),
        Err(found) if found.is_empty() => Ok(None),
        Err(_) => Err(FederationError::new(
            FederationErrorKind::Refused,
            "several user entries match",
        )),
    }
}

/// The user entries matching `condition`, all without one, with the attributes `mappers`
/// read.
async fn user_entries(
    directory: &dyn Directory,
    federation: &LdapFederation,
    mappers: &[Box<dyn EntryMapper>],
    condition: Option<Filter>,
) -> FederationResult<Vec<Entry>> {
    let users = &federation.users;
    let filter = Filter::And(
        users
            .object_classes
            .iter()
            .map(|class| Filter::equals(user::OBJECT_CLASS, class.as_str()))
            .chain(
                users
                    .filter
                    .iter()
                    .map(|filter| Filter::Raw(filter.clone())),
            )
            .chain(condition)
            .collect(),
    );
    let read: Vec<String> = mappers
        .iter()
        .flat_map(|mapper| mapper.attributes())
        .collect();
    let attributes: Vec<&str> = [
        users.username_attribute.as_str(),
        users.uuid_attribute.as_str(),
    ]
    .into_iter()
    .chain(read.iter().map(String::as_str))
    .collect();
    let scope = match users.scope {
        LdapScope::OneLevel => Scope::OneLevel,
        LdapScope::Subtree => Scope::Subtree,
    };
    directory
        .search(&Search {
            base: &users.dn,
            scope,
            filter: &filter,
            attributes: &attributes,
        })
        .await
        .map_err(failed)
}

/// The condition the entry of the user `external_id` matches: Active Directory's binary
/// `objectGUID` by its bytes, any other id as text.
fn identified(federation: &LdapFederation, external_id: &str) -> Filter {
    let attribute = federation.users.uuid_attribute.as_str();
    match guid_bytes(external_id) {
        Some(value) if is_object_guid(federation) => Filter::EqualsBytes {
            attribute: attribute.to_owned(),
            value,
        },
        _ => Filter::equals(attribute, external_id),
    }
}

fn is_object_guid(federation: &LdapFederation) -> bool {
    federation.vendor == LdapVendor::ActiveDirectory
        && federation
            .users
            .uuid_attribute
            .as_str()
            .eq_ignore_ascii_case(user::OBJECT_GUID)
}

/// The user of `entry`, as `mappers` read them with the entries they search for; none
/// without a valid username or an id.
async fn federated_user(
    directory: &dyn Directory,
    federation: &LdapFederation,
    mappers: &[Box<dyn EntryMapper>],
    entry: &Entry,
) -> FederationResult<Option<FederatedUser>> {
    let related = related_entries(directory, mappers, entry).await?;
    Ok(read_user(federation, mappers, entry, &related))
}

/// The entries each of `mappers` searches for besides the user's `entry`, in their order.
async fn related_entries(
    directory: &dyn Directory,
    mappers: &[Box<dyn EntryMapper>],
    entry: &Entry,
) -> FederationResult<Vec<Vec<Entry>>> {
    let mut found = Vec::with_capacity(mappers.len());
    for mapper in mappers {
        found.push(match mapper.related(entry) {
            Some(search) => {
                let attributes: Vec<&str> = search.attributes.iter().map(String::as_str).collect();
                directory
                    .search(&Search {
                        base: &search.base,
                        scope: search.scope,
                        filter: &search.filter,
                        attributes: &attributes,
                    })
                    .await
                    .map_err(failed)?
            }
            None => Vec::new(),
        });
    }
    Ok(found)
}

/// The user of `entry` as `mappers` read it with the `related` entries of each; none without
/// a valid username or an id.
fn read_user(
    federation: &LdapFederation,
    mappers: &[Box<dyn EntryMapper>],
    entry: &Entry,
    related: &[Vec<Entry>],
) -> Option<FederatedUser> {
    let users = &federation.users;
    let id = users.uuid_attribute.as_str();
    let external_id = if is_object_guid(federation) {
        entry
            .binary(id)
            .first()
            .map(Vec::as_slice)
            .or_else(|| entry.first(id).map(str::as_bytes))
            .and_then(guid_text)
    } else {
        entry.first(id).map(str::to_owned)
    };
    let username = Username::parse(entry.first(users.username_attribute.as_str())?).ok()?;
    Some(
        mappers
            .iter()
            .zip(
                related
                    .iter()
                    .map(Vec::as_slice)
                    .chain(std::iter::repeat(&[][..])),
            )
            .fold(
                FederatedUser::new(external_id?, username),
                |user, (mapper, found)| mapper.map_related(entry, found, user),
            ),
    )
}

fn failed(err: LdapError) -> FederationError {
    let kind = match err.kind() {
        LdapErrorKind::Unavailable => FederationErrorKind::Unavailable,
        LdapErrorKind::Credentials | LdapErrorKind::Configuration => {
            FederationErrorKind::Misconfigured
        }
        _ => FederationErrorKind::Refused,
    };
    FederationError::new(kind, err)
}

#[cfg(test)]
mod tests {
    use kc_model::{LdapAttribute, LdapBind, LdapDn, LdapUrl, LdapUsers};

    use super::*;

    fn active_directory() -> LdapFederation {
        let attribute = |name: &str| LdapAttribute::parse(name).unwrap();
        LdapFederation {
            vendor: LdapVendor::ActiveDirectory,
            ..LdapFederation::new(
                LdapConnection::new(
                    vec![LdapUrl::parse("ldap://ad.example").unwrap()],
                    LdapBind::Anonymous,
                ),
                LdapUsers {
                    dn: LdapDn::parse("cn=users,dc=example,dc=org").unwrap(),
                    scope: LdapScope::Subtree,
                    object_classes: vec![attribute("person")],
                    filter: None,
                    username_attribute: attribute("sAMAccountName"),
                    rdn_attribute: attribute("cn"),
                    uuid_attribute: attribute("objectGUID"),
                },
            )
        }
    }

    #[test]
    fn active_directory_guids_are_read_and_searched_as_bytes() {
        let federation = active_directory();
        let guid: Vec<u8> = (0..16).collect();
        let entry = Entry::new(
            LdapDn::parse("cn=jane,cn=users,dc=example,dc=org").unwrap(),
            [("sAMAccountName".to_owned(), vec!["jane".to_owned()])],
            [("objectGUID".to_owned(), vec![guid.clone()])],
        );
        let user = read_user(&federation, &[], &entry, &[]).unwrap();
        assert_eq!(user.external_id, "03020100-0504-0706-0809-0a0b0c0d0e0f");
        assert_eq!(
            identified(&federation, &user.external_id),
            Filter::EqualsBytes {
                attribute: "objectGUID".to_owned(),
                value: guid,
            }
        );
        assert_eq!(
            identified(&federation, "not-a-guid"),
            Filter::equals("objectGUID", "not-a-guid")
        );

        let other = LdapFederation {
            vendor: LdapVendor::Other,
            ..federation
        };
        assert_eq!(
            identified(&other, &user.external_id),
            Filter::equals("objectGUID", user.external_id.as_str())
        );
        assert_eq!(read_user(&other, &[], &entry, &[]), None);
    }
}
