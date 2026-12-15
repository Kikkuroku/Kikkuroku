use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_federation::{
    FederatedUser, FederationError, FederationErrorKind, FederationProvider, FederationResult,
    GrantChange, Lookup, PasswordCheck, ProviderSettings, UserFederation,
};
use kc_model::vocabulary::attribute;
use kc_model::{
    Component, ComponentId, LdapConnection, LdapDn, LdapFederation, LdapScope, LdapVendor, Secret,
    Timestamp, User, Username,
};
use kc_net::Destinations;
use moka::sync::Cache;

use crate::adapter::LdapDirectory;
use crate::directory::{Bind, BindRefusal, Change, Directory, PasswordWrite, Scope, Search};
use crate::dn::escaped_value;
use crate::entry::Entry;
use crate::error::{LdapError, LdapErrorKind};
use crate::filter::Filter;
use crate::guid::{guid_bytes, guid_text};
use crate::mapper::{EntryMapper, LdapMappers, RelatedWrite};
use crate::vocabulary::{dn, filter, user};

/// The providers' directories kept at most.
const DIRECTORIES: u64 = 1024;

/// LDAP directories as user federation providers. Each provider gets its own `LdapDirectory`,
/// made again once its connection settings change; its mappers, of the kinds `mappers` knows,
/// read the users' profiles and grants from their entries.
pub struct LdapUserFederation {
    directories: Cache<ComponentId, Arc<Cached>>,
    mappers: LdapMappers,
    destinations: Destinations,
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
            .field("destinations", &self.destinations)
            .finish()
    }
}

impl LdapUserFederation {
    /// Directories at public addresses only, unless [`Self::with_destinations`] allows more.
    pub fn new(mappers: LdapMappers) -> Self {
        Self {
            directories: Cache::new(DIRECTORIES),
            mappers,
            destinations: Destinations::default(),
        }
    }

    #[must_use]
    pub fn with_destinations(self, destinations: Destinations) -> Self {
        Self {
            destinations,
            ..self
        }
    }

    /// The settings and directory of `provider`.
    fn provider<'a>(
        &self,
        provider: &'a Component,
    ) -> FederationResult<(&'a LdapFederation, Arc<LdapDirectory>)> {
        let federation = ldap_settings(provider)?;
        if let Some(cached) = self
            .directories
            .get(&provider.id)
            .filter(|cached| cached.connection == federation.connection)
        {
            return Ok((federation, Arc::clone(&cached.directory)));
        }
        let directory = Arc::new(
            LdapDirectory::new(&federation.connection, &self.destinations).map_err(failed)?,
        );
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
    ) -> FederationResult<PasswordCheck> {
        let (federation, directory) = self.provider(provider.component)?;
        let Some(entry) = only_entry(
            directory.as_ref(),
            federation,
            &[],
            identified(federation, external_id),
        )
        .await?
        else {
            return Ok(PasswordCheck::Invalid);
        };
        let bind = directory
            .authenticate(&entry.dn, &Secret::new(password))
            .await
            .map_err(failed)?;
        Ok(match bind {
            Bind::Accepted => PasswordCheck::Valid,
            Bind::Refused(BindRefusal::PasswordExpired | BindRefusal::PasswordReset) => {
                PasswordCheck::Expired
            }
            Bind::Refused(BindRefusal::AccountDisabled) => PasswordCheck::Disabled,
            Bind::Refused(BindRefusal::Credentials | BindRefusal::AccountLocked) => {
                PasswordCheck::Invalid
            }
        })
    }

    /// Connects and binds on a directory of its own, the provider's cached one left alone:
    /// the settings checked may not be saved yet.
    async fn check(&self, provider: FederationProvider<'_>) -> FederationResult<()> {
        let federation = ldap_settings(provider.component)?;
        LdapDirectory::new(&federation.connection, &self.destinations)
            .map_err(failed)?
            .check()
            .await
            .map_err(failed)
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

    /// Applies the writes the mappers make of `change` to every group entry their searches
    /// find; the searches leave out groups that already are as the change wants them.
    async fn write_grant(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
        change: &GrantChange,
    ) -> FederationResult<bool> {
        let (federation, directory) = self.provider(provider.component)?;
        let mappers = self.mappers.configured(provider.mappers)?;
        let entry = user_entry(directory.as_ref(), federation, &mappers, external_id).await?;
        let writes: Vec<RelatedWrite> = mappers
            .iter()
            .flat_map(|mapper| mapper.grant_writes(&entry, change))
            .collect();
        for write in &writes {
            let attributes: Vec<&str> =
                write.search.attributes.iter().map(String::as_str).collect();
            let found = directory
                .search(&Search {
                    base: &write.search.base,
                    scope: write.search.scope,
                    filter: &write.search.filter,
                    attributes: &attributes,
                })
                .await
                .map_err(failed)?;
            for group in found {
                directory
                    .modify(&group.dn, std::slice::from_ref(&write.change))
                    .await
                    .map_err(failed)?;
            }
        }
        Ok(!writes.is_empty())
    }

    /// Writes the password as the vendor takes it, then what the mappers change of the entry
    /// once it is set.
    async fn set_password(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
        password: &str,
    ) -> FederationResult<()> {
        let (federation, directory) = self.provider(provider.component)?;
        let mappers = self.mappers.configured(provider.mappers)?;
        let entry = user_entry(directory.as_ref(), federation, &mappers, external_id).await?;
        let write = match federation.vendor {
            LdapVendor::ActiveDirectory => PasswordWrite::ActiveDirectory,
            LdapVendor::Other => PasswordWrite::ModifyOperation,
        };
        directory
            .set_password(&entry.dn, &Secret::new(password), write)
            .await
            .map_err(failed)?;
        let changes: Vec<Change> = mappers
            .iter()
            .flat_map(|mapper| mapper.password_set(&entry))
            .collect();
        if changes.is_empty() {
            Ok(())
        } else {
            directory.modify(&entry.dn, &changes).await.map_err(failed)
        }
    }

    /// Adds the entry below the users' base, named by its RDN attribute's value, with the
    /// user object classes, the username and what the mappers write; then writes the mappers'
    /// changes once more against the entry the directory made, e.g. its account controls.
    async fn create(
        &self,
        provider: FederationProvider<'_>,
        user: &User,
    ) -> FederationResult<String> {
        let (federation, directory) = self.provider(provider.component)?;
        let mappers = self.mappers.configured(provider.mappers)?;
        let users = &federation.users;
        let attributes = new_entry(federation, &mappers, user);
        let rdn = users.rdn_attribute.as_str();
        let named = attributes
            .iter()
            .find(|(attribute, _)| attribute.eq_ignore_ascii_case(rdn))
            .and_then(|(_, values)| values.first())
            .and_then(|value| String::from_utf8(value.clone()).ok())
            .ok_or_else(|| {
                FederationError::new(
                    FederationErrorKind::Misconfigured,
                    format!("no mapper writes the RDN attribute {rdn} of new entries"),
                )
            })?;
        let dn = [
            rdn,
            &filter::EQUALS.to_string(),
            &escaped_value(&named),
            &dn::RDN_SEPARATOR.to_string(),
            users.dn.as_str(),
        ]
        .concat();
        let dn = LdapDn::parse(&dn).map_err(|_| {
            FederationError::new(
                FederationErrorKind::Misconfigured,
                format!("the new entry's name {dn} is no distinguished name"),
            )
        })?;
        let username = Filter::equals(users.username_attribute.as_str(), user.username.as_str());
        let named_alike =
            user_entries(directory.as_ref(), federation, &[], Some(username.clone())).await?;
        if !named_alike.is_empty() {
            return Err(FederationError::new(
                FederationErrorKind::Conflict,
                "the directory already has a user of that name",
            ));
        }
        directory.add(&dn, &attributes).await.map_err(failed)?;
        match completed(directory.as_ref(), federation, &mappers, username, user).await {
            Ok(id) => Ok(id),
            Err(err) => {
                let _ = removed(directory.as_ref(), &dn).await;
                Err(err)
            }
        }
    }

    async fn delete(
        &self,
        provider: FederationProvider<'_>,
        external_id: &str,
    ) -> FederationResult<()> {
        let (federation, directory) = self.provider(provider.component)?;
        match only_entry(
            directory.as_ref(),
            federation,
            &[],
            identified(federation, external_id),
        )
        .await?
        {
            Some(entry) => removed(directory.as_ref(), &entry.dn).await,
            None => Ok(()),
        }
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

/// The attributes of a new entry for `user`: the user object classes, the username and what
/// `mappers` write, attributes without values left out.
fn new_entry(
    federation: &LdapFederation,
    mappers: &[Box<dyn EntryMapper>],
    user: &User,
) -> Vec<(String, Vec<Vec<u8>>)> {
    let users = &federation.users;
    let blank = Entry::new(users.dn.clone(), [], []);
    let written = mappers
        .iter()
        .flat_map(|mapper| mapper.written(&blank, user))
        .filter_map(|change| match change {
            Change::Replace { attribute, values } if !values.is_empty() => {
                Some((attribute, values))
            }
            _ => None,
        });
    [
        (
            user::OBJECT_CLASS.to_owned(),
            users
                .object_classes
                .iter()
                .map(|class| class.as_str().as_bytes().to_vec())
                .collect(),
        ),
        (
            users.username_attribute.as_str().to_owned(),
            vec![user.username.as_str().as_bytes().to_vec()],
        ),
    ]
    .into_iter()
    .chain(written)
    .collect()
}

/// The entry of the user `external_id`, with the attributes `mappers` read; refused once the
/// directory no longer has it.
fn ldap_settings(provider: &Component) -> FederationResult<&LdapFederation> {
    provider.config.ldap_federation().ok_or_else(|| {
        FederationError::new(
            FederationErrorKind::Misconfigured,
            format!("{} is no LDAP provider", provider.name),
        )
    })
}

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

/// Writes the mappers' changes against the entry the directory made of a new user, found by
/// `username`; the entry's id.
async fn completed(
    directory: &dyn Directory,
    federation: &LdapFederation,
    mappers: &[Box<dyn EntryMapper>],
    username: Filter,
    user: &User,
) -> FederationResult<String> {
    let entry = only_entry(directory, federation, mappers, username)
        .await?
        .ok_or_else(|| {
            FederationError::new(
                FederationErrorKind::Refused,
                "the directory does not find the entry it added",
            )
        })?;
    let changes: Vec<Change> = mappers
        .iter()
        .flat_map(|mapper| mapper.written(&entry, user))
        .collect();
    if !changes.is_empty() {
        directory
            .modify(&entry.dn, &changes)
            .await
            .map_err(failed)?;
    }
    entry_id(federation, &entry).ok_or_else(|| {
        FederationError::new(
            FederationErrorKind::Misconfigured,
            format!("the new entry has no {}", federation.users.uuid_attribute),
        )
    })
}

/// Deletes the user entry `dn`. An entry that cannot be deleted is logged as an error with
/// its name, for an operator to remove: it may be one the realm keeps no user for.
async fn removed(directory: &dyn Directory, dn: &LdapDn) -> FederationResult<()> {
    directory.delete(dn).await.map_err(|err| {
        tracing::error!(entry = %dn, error = %err, "a user entry was not removed from the directory");
        failed(err)
    })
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

/// The id of the user of `entry`: its UUID attribute, Active Directory's `objectGUID` in its
/// text form.
fn entry_id(federation: &LdapFederation, entry: &Entry) -> Option<String> {
    let id = federation.users.uuid_attribute.as_str();
    if is_object_guid(federation) {
        entry
            .binary(id)
            .first()
            .map(Vec::as_slice)
            .or_else(|| entry.first(id).map(str::as_bytes))
            .and_then(guid_text)
    } else {
        entry.first(id).map(str::to_owned)
    }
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
    let external_id = entry_id(federation, entry);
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
