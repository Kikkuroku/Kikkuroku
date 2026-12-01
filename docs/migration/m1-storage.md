---
title: "M1 - storage (kc-storage)"
sidebar:
  label: "M1 - Storage"
  order: 1
---

Replaces Keycloak's storage providers (`RealmProvider`, `ClientProvider`, `UserProvider`, ...)
and the storage part of `KeycloakSession` / `KeycloakTransactionManager`.

## Shape

- `Store::begin(TenantContext)` → `TenantTransaction`: a snapshot-isolated unit of work bound to
  one tenant. Repositories hang off the transaction (`tx.clients()`, `tx.users()`, ...).
- `Store::begin_system()` → `SystemTransaction`: tenant management, and the leases of jobs one
  instance runs at a time (`job_leases()`: take or renew, read, release; leases are versioned
  apart from tenants, so taking one never conflicts with a tenant change).
- Repository methods take a `RealmContext` (realm-scoped) and owned entities; writes return
  the stored value (e.g. credential `update` returns the bumped version) instead of mutating.
- Errors: opaque `StorageError` with `kind()` (`NotFound`, `Duplicate`, `TenantMismatch`,
  `InvalidReference`, `Constraint`, `StaleVersion`, `Conflict`, `Encryption`, `Unavailable`,
  `Backend`), `entity()`, `referenced()`, `is_retryable()` (conflicts, and `Unavailable`: the
  storage cannot do the work now; work that failed so before its commit did not take effect,
  a commit that failed so may have) and `is_unavailable()`.

## Why tenant-bound transactions

A request resolves its tenant once and opens one transaction for it. Code inside cannot reach
another tenant - there is no API for it. SQL backends map the binding onto row-level security
(`SET LOCAL kc.tenant_id`), so even a buggy query cannot cross tenants.

## Contract highlights

The full contract is in the trait docs (`crates/kc-storage/src/repository`) and is executable:
`kc_storage::testkit` holds 17 conformance scenarios every backend runs via
`kc_storage::conformance_tests!`.

- Wrong tenant (context or entity) → `TenantMismatch`; other realm → behaves as missing.
- Uniqueness → `Duplicate`; dangling reference → `InvalidReference`; cycles, entity in use,
  immutable field changed → `Constraint`.
- Moves in a tree (groups, components) take turns within a realm: of two concurrent
  transactions each giving a node another parent, the one finishing second fails with a
  retryable `Conflict`, so together they close no parent cycle. Each move alone passed the
  cycle check in its own snapshot before, and moves that close a cycle only together both
  committed. Walks up the tree (`GroupRepository::ancestors`, `path`, `with_ancestors`) visit
  a node once, so they end on a cycle stored by an earlier build; such a cycle is repaired by
  moving one of its groups to the top.
- A failed operation leaves the transaction unchanged and usable (SQL: savepoints).
- Concurrent conflicting writers: the loser fails with a retryable error at write or commit.
- Deletes cascade like Keycloak's JPA model and `preRemove` hooks (client → its roles, service
  account, consents; component → children and federated users; IdP → mappers and federated
  identities; group → subtree; ...).
- Lists are sorted byte-wise and paged with `Page`.

## Differences to Keycloak

| Keycloak | Kikkuroku |
|----------|-------------|
| Live adapters writing through on every setter | load → new value → `update` |
| `ModelDuplicateException` | `StorageError` with `ErrorKind::Duplicate` |
| Flow deletion checks in the admin service | `Constraint` from storage while the flow is bound |
| IdP alias renames propagated by events | rename blocked while mappers/links use the alias |
| Credential priority reordering | order derived from credential kind |
