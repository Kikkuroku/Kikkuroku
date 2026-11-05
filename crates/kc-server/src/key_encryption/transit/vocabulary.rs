//! The HTTP API of the Transit engine and the auth methods of `OpenBao` and Vault.

pub(super) const API_VERSION: &str = "v1";
pub(super) const ENCRYPT: &str = "encrypt";
pub(super) const DECRYPT: &str = "decrypt";
pub(super) const AUTH: &str = "auth";
pub(super) const LOGIN: &str = "login";
pub(super) const TOKEN_HEADER: &str = "x-vault-token";
pub(super) const NAMESPACE_HEADER: &str = "x-vault-namespace";
pub(super) const HTTP: &str = "http";
/// The most bytes of an answer read.
pub(super) const MAX_ANSWER_BYTES: usize = 64 * 1024;
/// Joins the reasons an error answer gives.
pub(super) const REASONS: &str = "; ";
/// A token is renewed once this share of its lease passed: two thirds.
pub(super) const RENEWED_AFTER: (u32, u32) = (2, 3);
