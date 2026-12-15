use axum::http::HeaderMap;
use axum::http::header::ORIGIN;
use chrono::Utc;
use kc_authn::Compensations;
use kc_core::security_log;
use kc_crypto::x509::KeyPurpose;
use kc_login::Browser;
use kc_model::realm::ThemeSettings;
use kc_model::{Locale, Organization, Realm};
use kc_oidc::Issuer;
use kc_storage::TenantTransaction;
use url::Url;

use crate::client_certificates::ClientCertificates;
use crate::context::RealmRequest;
use crate::error::ApiError;
use crate::paths::fetch_metadata;
use crate::routes::cookies::{BrowserCookies, CookieScope};
use crate::state::AppState;
use crate::tenancy::path_of;

use super::Site;

impl Site {
    pub(in crate::routes) async fn load(
        state: &AppState,
        request: &RealmRequest,
    ) -> Result<Self, ApiError> {
        let keys = state
            .oidc()
            .keys
            .key_ring(request.tx.as_ref(), request.realm.context())
            .await?;
        let issuer = state.issuer(&request.tenant, &request.realm);
        let own_host = state.config().tenancy.resolution.own_host(&request.tenant);
        let cookies = if request.shared_host {
            CookieScope::shared(&issuer, &path_of(&request.tenant.name, &request.realm.name))
        } else {
            CookieScope::of(&issuer, own_host, &request.realm.name)
        };
        let now = Utc::now();
        let trust = state
            .oidc()
            .client_certificates
            .as_deref()
            .and_then(ClientCertificates::trust);
        let client_certificate = request
            .client_certificate
            .as_ref()
            .filter(|chain| {
                trust.is_none_or(|trust| trust.verify(chain, now, KeyPurpose::ClientAuth).is_ok())
            })
            .map(|chain| chain.leaf().clone());
        Ok(Self {
            cookies,
            issuer,
            keys,
            now,
            realm: request.realm.clone(),
            quotas: state.quotas(&request.tenant),
            picked: None,
            brand: None,
            compensations: Compensations::default(),
            ip_address: request.ip_address,
            user_agent: request.user_agent.clone(),
            client_certificate,
            navigation: request.navigation,
        })
    }

    /// The site for a request that picks `tag` as its locale (`kc_locale`), when the realm
    /// supports it.
    pub(in crate::routes) fn picking(self, tag: Option<&str>) -> Self {
        let picked = tag
            .and_then(|tag| Locale::parse(tag).ok())
            .filter(|locale| {
                self.realm
                    .localization
                    .as_ref()
                    .is_some_and(|localization| localization.supports(locale))
            });
        Self { picked, ..self }
    }

    /// The site whose pages show `brand`'s theme over the realm's.
    pub(in crate::routes) fn branded(self, brand: Option<Organization>) -> Self {
        Self { brand, ..self }
    }

    /// The settings the pages show.
    pub(super) fn shown(&self) -> ThemeSettings {
        self.brand.as_ref().map_or_else(
            || self.realm.theme.clone(),
            |brand| brand.theme.over(&self.realm.theme),
        )
    }

    pub(in crate::routes) fn browser<'a>(
        &'a self,
        tx: &'a dyn TenantTransaction,
        cookies: &'a BrowserCookies,
    ) -> Browser<'a> {
        Browser {
            tx,
            realm: &self.realm,
            issuer: self.issuer(),
            ip_address: self.ip_address,
            user_agent: self.user_agent.as_ref(),
            binding: cookies.binding.as_ref(),
            identity: cookies.identity.as_deref(),
            restart: cookies.restart.as_deref(),
            locale: self.picked.as_ref(),
            client_certificate: self.client_certificate.as_ref(),
            quotas: &self.quotas,
            navigation: self.navigation,
            compensations: &self.compensations,
        }
    }

    /// Commits `tx`, the request's transaction a login ran in. What the login's steps did
    /// outside it stays when it commits and is undone when it does not.
    pub(in crate::routes) async fn commit(
        &self,
        tx: Box<dyn TenantTransaction>,
    ) -> Result<(), ApiError> {
        match tx.commit().await {
            Ok(()) => {
                self.compensations.discard();
                Ok(())
            }
            Err(err) => {
                self.compensations.run().await;
                Err(err.into())
            }
        }
    }

    /// Undoes what the login's steps did outside the request's transaction, which will not
    /// commit.
    pub(in crate::routes) async fn abandon(&self) {
        self.compensations.run().await;
    }

    pub(in crate::routes) fn issuer(&self) -> Issuer<'_> {
        Issuer {
            url: &self.issuer,
            keys: &self.keys,
            now: self.now,
        }
    }

    pub(in crate::routes) fn realm(&self) -> &Realm {
        &self.realm
    }

    fn url(&self) -> Option<Url> {
        Url::parse(&self.issuer).ok()
    }

    /// The request comes from the realm's own pages, or says nothing about where it comes from
    /// (neither `Origin` nor fetch metadata, as from clients other than browsers). Without an
    /// `Origin`, or with an opaque one (sent when the referrer policy hides it), it counts only
    /// when the browser's fetch metadata says the request is same-origin. Other requests are
    /// security events.
    pub(in crate::routes) fn same_origin(&self, headers: &HeaderMap) -> bool {
        let same = self.posted_from_own_pages(headers);
        if !same {
            security_log::record(security_log::kind::FOREIGN_ORIGIN);
        }
        same
    }

    fn posted_from_own_pages(&self, headers: &HeaderMap) -> bool {
        let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
        let site = header(fetch_metadata::SITE);
        match header(ORIGIN.as_str()) {
            None if site.is_none() => true,
            None | Some(fetch_metadata::OPAQUE_ORIGIN) => site == Some(fetch_metadata::SAME_ORIGIN),
            Some(origin) => self
                .url()
                .is_some_and(|url| url.origin().ascii_serialization() == origin),
        }
    }
}
