# ADR-0048: TUIC v5 multi-user inbound

- Status: Accepted (2026-12-10)
- Date: 2026-12-10
- Deciders: @mogeko
- Related: ADR-0008, ADR-0023, ADR-0028, ADR-0029, ADR-0032, ADR-0036,
  ADR-0043, ADR-0045

## Context

P3-3 delivered TUIC v5 with one credential per inbound (ADR-0036). P3-7 adds
multiple credentials on one listener without changing the wire protocol: every
credential is still a UUID plus a password, and authentication is still the
TLS-exporter token check defined by ADR-0036.

The reference implementations treat the user list as an unbounded
configuration map:

- sing-box v1.14.7 accepts `users: []TUICUser` and copies it into
  `map[[16]byte]int` / `map[int]string` without a count check
  ([option/tuic.go](https://github.com/SagerNet/sing-box/blob/v1.14.7/option/tuic.go),
  [protocol/tuic/inbound.go](https://github.com/SagerNet/sing-box/blob/v1.14.7/protocol/tuic/inbound.go),
  [sing-quic service.go](https://github.com/SagerNet/sing-quic/blob/ffca1ff8aeb0/tuic/service.go)).
- Mihomo v1.19.34 stores `Users map[string]string` and copies it into the
  transport's map
  ([listener/config/tuic.go](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/listener/config/tuic.go),
  [listener/tuic/server.go](https://github.com/MetaCubeX/mihomo/blob/v1.19.34/listener/tuic/server.go)).
- `tuic-server` 1.0.0 stores `HashMap<Uuid, Box<[u8]>>`, rejects only an empty
  map, and looks up the UUID with `HashMap::get`
  ([config.rs](https://docs.rs/crate/tuic-server/1.0.0/source/src/config.rs),
  [connection/mod.rs](https://docs.rs/crate/tuic-server/1.0.0/source/src/connection/mod.rs)).

None of them caps the user count. A bound is therefore a marmo safety
requirement, not a protocol requirement or an interop requirement.

A TUIC "user" is only an authentication credential. The UUID is the TLS
exporter label, the password is its context, and after authentication every
credential has the same routing policy; the protocol carries no account,
privilege, or per-user session object. sing-box's optional `name` is
display-only metadata and is not on the wire. The library owns the
materialized credential table and the verification of its tokens. It does not
own user lifecycle: provisioning, revocation, persistence, quotas, billing,
per-user routing, or per-user observability belong to the embedder's control
plane. Architecture §5 already requires no filesystem I/O and no global state,
and `Instance` is the composition root (ADR-0008, ADR-0032). This ADR records
that boundary explicitly so P3-7 does not grow into a user-management API.

The password cannot be hashed: the exporter context must be the raw shared
secret. Secret storage and retrieval therefore remain the embedder's
responsibility; the library holds the materialized secret in memory and
zeroizes it (ADR-0023, ADR-0032).

Current code constraints that shape the implementation:

- `RawInbound` carries one `uuid`/`password` pair and zeroizes both on drop.
- `marmo_proto::vless::Uuid` implements a constant-time `PartialEq` and
  `matches`, but not `Hash`; the decision adds a byte-wise `Hash`.
- `ConfigBuilder::build()` round-trips typed inbounds through `Inbound::to_raw`
  into `RawConfig`, so the public variant and the raw shape must change
  together.
- The accepted schema revision is `3`, and ADR-0045 accepts exactly one
  revision.

## Decision (recommended)

Add a bounded, build-time credential table to the TUIC inbound. Keep schema
revision 3. Do not add user management.

### Configuration

Accept a `users` array on a TUIC inbound:

```json
{
  "tag": "tuic-in",
  "protocol": "tuic",
  "listen": "0.0.0.0:443",
  "users": [
    { "uuid": "00000000-0000-0000-0000-000000000001", "password": "…" },
    { "uuid": "00000000-0000-0000-0000-000000000002", "password": "…" }
  ],
  "tls": {
    "certificate": "-----BEGIN CERTIFICATE-----…",
    "private_key": "-----BEGIN PRIVATE KEY-----…"
  }
}
```

Rules:

- Exactly one of `users` or the legacy `uuid` + `password` pair is required.
  Supplying both, or neither, is a configuration error. The legacy pair is
  normalized to a one-entry table and remains accepted; it is not deprecated
  in this decision.
- `users` is non-empty and has at most 1024 entries.
- Every entry requires a valid UUID and a non-empty password. Duplicate UUIDs
  are rejected at build time, not overwritten as the reference maps do.
- `users` is rejected on every non-TUIC inbound.
- Unknown fields remain errors. In particular, `users[].name` is not accepted:
  marmo's configuration is not a sing-box document, and a display name is
  embedder metadata, not authentication material.
- The schema revision stays 3. Existing single-user documents remain valid and
  the library accepts only one revision; bumping to 4 for an additive field
  would force every existing document to change. A later incompatible change
  can still increment it under ADR-0045.

### Public Rust API

Add a public `marmo::config::TuicUser { uuid: Uuid, password: SecretString }`
and replace the `uuid`/`password` fields of `Inbound::Tuic` with
`users: Vec<TuicUser>`:

```rust
Inbound::Tuic {
    tag,
    listen,
    users,
    tls,
    congestion_control,
    auth_timeout_s,
    sniffing,
}
```

This is a pre-stability Rust API break, recorded in `CHANGELOG`. JSON input
remains backward compatible through the legacy pair. `Inbound::to_raw` emits
`users` for every TUIC inbound, including a one-entry table, so the raw and
typed shapes do not diverge.

Internally, build a `TuicCredentials { entries: HashMap<Uuid, SecretString> }`
in `instance/context.rs`, fill it during `build()`, and pass it to
`serve_connection` as `Arc<TuicCredentials>`. The runtime type is deliberately
named credential, not user, to keep the account-management reading out of the
code. The map is preallocated from the validated `Vec<TuicUser>` and never
grows after `build()`.

### Bounds and lookup

| Bound | Value |
| --- | --- |
| Credentials per inbound | 1024 |
| Lookup | `HashMap<Uuid, SecretString>`, preallocated |
| Exporter derivations per authentication | 1 |
| Secret lifetime | instance lifetime; zeroized on drop |

1024 is a library safety bound, not a protocol constant. It covers realistic
public deployments, and the table consumes tens to hundreds of KiB against a
4 MiB configuration cap. Raising the bound requires a new ADR.

The runtime table is a `HashMap<Uuid, SecretString>` built with
`with_capacity(users.len())`. The UUID is the key and the password is the
value, so a successful lookup returns the secret needed for the exporter and
no per-entry `Arc` is required; the whole table is shared as
`Arc<TuicCredentials>`. UUIDs and passwords zeroize when the map drops.
`TuicCredentials::lookup(&Uuid) -> Option<&SecretString>` is the only
connection-path accessor.

`Uuid` does not implement `Hash` today. Add a byte-wise `Hash` implementation
in `marmo-proto` that feeds the 16 UUID bytes to the hasher. This is
consistent with `Eq`: equal UUIDs hash equally. Hash computation and bucket
selection are not a constant-time guarantee, but the UUID is a peer-supplied
identifier and not the shared secret; the token comparison remains
`token_matches` and constant-time. `HashMap::get` still uses the constant-time
`Eq` for candidate keys in the selected bucket. UUIDs remain redacted from
logs.

Authentication looks up the UUID, then derives the exporter token once using
the UUID as label and the stored password as context, and compares the token
with `token_matches`. An unknown UUID or a mismatched token closes the whole
QUIC connection, exactly as P3-3 does. UUIDs are 128-bit random identifiers, so
lookup timing is not treated as a secret.

The preallocated map never grows after `build()`. std's `RandomState` protects
lookups against hash flooding, and `max_connections` bounds concurrent
authentication attempts. The map is never iterated on the connection path, so
bucket order is not observable.

### Zeroization and errors

`RawTuicUser { uuid: String, password: String }` implements `Drop` to zeroize
both fields, because `RawInbound::Drop` only reaches its own fields today.
Parsed `Uuid` and `SecretString` already zeroize on drop. Configuration errors
name the offending `inbounds[i].users[j].uuid` or `...password` path and never
include the secret. Runtime errors remain the existing TUIC errors and never
carry a credential.

### Lifecycle and management

The table is a snapshot taken in `build()` and is immutable for the instance
lifetime. Changing it means rebuilding the `Instance` with a new configuration.
There is no mutation API, no persistence, and no filesystem or database read
in the library. Hot reload is P5-3; an injected credential provider would
follow the ADR-0028/0029 pattern and needs its own ADR. It is not part of P3-7.

The following remain outside the library boundary: user CRUD, enable/disable
and kick/revoke, password reset or hashing, per-user quotas and rate limits,
billing, per-user logs, metrics, routing, and audit. Multiple `Instance`s may
hold different tables; there is no global registry.

### Metrics

Reuse the existing aggregate TUIC counters. Do not add a per-user label: it
would multiply cardinality and turn an authentication credential into an
observability identifier.

## Alternatives

1. **Leave the credential table unbounded.** Matches sing-box, Mihomo, and
   `tuic-server`, but violates architecture §5's bounded-state rule and turns
   a 4 MiB configuration into a large per-authentication scan. Rejected.
2. **Cap at 64 or 256.** Cheaper worst-case scan, but rejects realistic
   public-server deployments and forces an early follow-up ADR. Rejected; the
   1024 recommendation keeps the same bound shape with more headroom.
3. **Cap at 4096 or higher.** Still bounded, but the scan and table grow
   without a demonstrated requirement; 1024 already exceeds typical
   self-hosted use. Rejected until an embedder asks for it.
4. **Keep `uuid`/`password` and add `users` alongside them.** Avoids nothing:
   adding a field to the public variant is already a Rust API break, and two
   sources of truth invite inconsistent validation. Rejected.
5. **Bump the schema revision to 4.** Makes new documents identifiable, but
   rejects every existing version-3 document and every document that omits
   `version`. The addition is backward compatible, so revision 3 stays.
   Rejected.
6. **Accept `users[].name` for sing-box parity.** It is not on the wire,
   would either be logged (PII) or ignored (dead configuration), and marmo's
   document already differs from sing-box in field names. Rejected.
7. **Inject a credential provider now.** Useful for database-backed or
   hot-reloaded users, but adds a hot-path trait, lifecycle, error, and timing
   contract with no P3-7 requirement. ADR-0028/0029 define the pattern for a
   later ADR. Rejected for P3-7.
8. **Own user management in the library (CRUD, quotas, REST).** This is a
   control plane, conflicts with no-CLI/no-daemon and composition-root rules,
   and cannot hash the password anyway. Rejected.
9. **Scan a `Vec` or array linearly.** Keeps every comparison constant-time
   and avoids adding `Hash` to `Uuid`. At 1024 entries it compares 16 KiB per
   authentication, which is negligible next to the QUIC handshake, but the
   lookup is O(n) and would need revisiting if the bound is raised. Rejected
   in favor of the clearer O(1) map; the constant-time requirement applies to
   the token, not the lookup key.

## Consequences

Positive:

- TUIC matches the reference multi-user capability without a wire change.
- The credential table is bounded, build-time allocated, and fully zeroized.
- `Uuid` gains a byte-wise `Hash` consistent with its constant-time equality,
  so future credential tables can use it as a key.
- The boundary is explicit: the library authenticates credentials; the
  embedder manages users and secret storage.
- A duplicate UUID is a deterministic configuration error instead of a silent
  last-wins overwrite.

Negative:

- The public `Inbound::Tuic` shape changes; embedders constructing it must
  migrate to `users`.
- Configurations with more than 1024 credentials are rejected until a new ADR.
- Users cannot be added or revoked without rebuilding the instance.
- There is no per-user routing, quota, or observability; an embedder that
  needs them must add them outside the library.
- The raw password requirement means the library cannot hash or reset secrets.

Tests and observation:

- Configuration tests: legacy single user, multi-user, both forms supplied,
  neither form supplied, empty `users`, duplicate UUID, 1025 entries, invalid
  UUID, empty password, `users` on a non-TUIC inbound, and `name` rejected.
- Validation tests: error paths for each `users[j]` field.
- Runtime tests over loopback QUIC: two credentials authenticate on one
  listener with concurrent TCP and UDP; a valid UUID with another user's
  password fails; an unknown UUID fails; the connection closes on failure;
  authentication timeout; associations and streams do not cross credentials;
  the P3-8 pool still works with a multi-user table.
- Interop: sing-box v1.14.x server with two `users` entries, both clients in
  both directions, recorded in `docs/protocols/interop.md`.
- No new decoder, so the existing `fuzz/fuzz_targets/tuic.rs` target and
  `cargo +nightly fuzz build` are unchanged.
- Commands: `cargo test --workspace --locked --all-features`,
  `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked
  --all-features -- -D warnings`, and the ignored interop run for `tuic::`.

Docs updated on acceptance: `docs/architecture.md` (TUIC inbound, configuration,
security, metrics, and bounds), `docs/protocols/tuic.md`,
`docs/security/audit.md` (raw password, zeroization, constant-time token,
credential-table bound), roadmap P3-7 to Done, `CHANGELOG.md`, and the ADR
index.

## Approval

- [x] Accept the recommendation: 1024 credentials, schema revision 3,
      `Inbound::Tuic { users }`, no user-management API.
- [ ] Accept with a different credential bound: 64 / 256 / 4096.
- [ ] Keep the public `uuid`/`password` fields and add `users` alongside them.
- [ ] Bump the schema revision to 4.
- [ ] Add an injected credential provider or hot reload in P3-7.
- [ ] Reject.
