//! How many tenants a run spreads over and how many users each has.

use std::env;

use crate::vocabulary::{TENANT_PREFIX, USER_PREFIX};

const TENANTS: &str = "KC_LOAD_TENANTS";
const USERS: &str = "KC_LOAD_USERS";
const DEFAULT_TENANTS: usize = 20;
const DEFAULT_USERS: usize = 50;

/// Tenants and users per tenant; many small tenants or a few large ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mix {
    pub tenants: usize,
    pub users: usize,
}

impl Mix {
    /// From `KC_LOAD_TENANTS` and `KC_LOAD_USERS`, at least one of each.
    pub fn from_env() -> Self {
        let read = |name: &str, default: usize| {
            env::var(name)
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(default)
                .max(1)
        };
        Self {
            tenants: read(TENANTS, DEFAULT_TENANTS),
            users: read(USERS, DEFAULT_USERS),
        }
    }

    /// The tenant and user a load test user plays, spread over every tenant first.
    pub fn assigned(self, index: usize) -> (String, String) {
        (
            tenant(index % self.tenants),
            user(index / self.tenants % self.users),
        )
    }
}

pub fn tenant(index: usize) -> String {
    format!("{TENANT_PREFIX}{index:04}")
}

pub fn user(index: usize) -> String {
    format!("{USER_PREFIX}{index:05}")
}
