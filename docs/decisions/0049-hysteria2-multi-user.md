# ADR-0049: Hysteria2 multi-user authentication

- Status: Accepted (2026-12-11)
- Date: 2026-12-11
- Deciders: @mogeko
- Related: ADR-0008, ADR-0023, ADR-0028, ADR-0029, ADR-0032, ADR-0037,
  ADR-0045, ADR-0046, ADR-0048

## Context

P3-4 delivered Hysteria2 with one authentication string per inbound
(ADR-0037). P3-11 adds multiple users without changing the wire protocol: the
client still sends one HTTP/3 `POST /auth` request with a `Hysteria-Auth`
header, and the server still answers `233 HyOK` only after authentication.

The protocol treats the header as an opaque string. The reference server's
`userpass` authenticator gives it the form `username:password`:

- split at the first `:`; the password may contain further colons;
- usernames are case-insensitive and are lowercased before lookup;
- the user table is a Go map with no count limit;
- the password comparison is ordinary `!=`, not constant-time.

Reference code:
[`extras/auth/userpass.go`](https://github.com/HyNetworks/hysteria/blob/app/v2.14.0/extras/auth/userpass.go).
sing-box has the same auth-string model with a `users` array of
`{ name, password }` entries
([`option/hysteria2.go`](https://github.com/SagerNet/sing-box/blob/v1.14.7/option/hysteria2.go));
its `name` is display-only, and clients still send `name:password`.

The library boundary is the same as ADR-0048: a static credential table is
configuration, not a user-management API. The table is materialized in
`build()`, the library performs no filesystem I/O, there is no global registry,
and changing users requires rebuilding the instance. Provisioning, persistence,
revocation, quotas, per-user routing, and per-user observability stay with the
embedder.

Hysteria2 differs from TUIC in one security-relevant way. The server receives
the password string inside the TLS-protected header, so unlike TUIC's
session-bound exporter it could store a password verifier and compare
`H(salt || candidate)`. P3-11 does not do that: the configuration is currently
a plaintext credential table shared with clients and reference servers, a
verifier would add a new field, algorithm, salt, parameters, and migration,
and it would diverge from the reference and sing-box config shapes. A verifier
design needs its own threat model and ADR. P3-11 keeps the raw shared secret as
a `SecretString`, zeroizes it, and leaves at-rest protection to the embedder.

Current code constraints:

- `Inbound::Hysteria2` carries one `password: SecretString`; `InboundConfig`,
  `InboundKind`, and `serve_connection` pass it as an `Arc<SecretString>`.
- The inbound auth closure compares the whole header with `auth_matches`, a
  constant-time comparison in `marmo-proto`.
- A failed auth returns the configured static masquerade response, or `404`.
- `RawInbound` currently has `users: Option<Vec<RawTuicUser>>`; the raw entry
  type is TUIC-specific and needs to be shared with Hysteria2 if both
  protocols use the same `users` field.
- The accepted schema revision is `3`, and ADR-0045 accepts exactly one
  revision.

## Decision (recommended)

Support two mutually exclusive authentication modes on a Hysteria2 inbound:
the existing single `password` and a bounded `users` table whose entries are
`{ id, password }`.

### Configuration

Single-user mode is unchanged:

```json
{
  "tag": "hy2-in",
  "protocol": "hysteria2",
  "listen": "0.0.0.0:443",
  "password": "…",
  "tls": { "certificate": "…", "private_key": "…" }
}
```

Multi-user mode:

```json
{
  "tag": "hy2-in",
  "protocol": "hysteria2",
  "listen": "0.0.0.0:443",
  "users": [
    { "id": "alice", "password": "…" },
    { "id": "bob", "password": "…" }
  ],
  "tls": { "certificate": "…", "private_key": "…" }
}
```

Rules:

- Exactly one of `password` or `users` is required. Supplying both, or neither,
  is a configuration error.
- `users` is non-empty and has at most 1024 entries. This is a library safety
  bound, not a protocol or reference limit.
- `id` is the authentication identity: non-empty, ASCII, and must not contain
  `:`. IDs are compared ASCII case-insensitively; duplicate IDs after folding
  are rejected at build time. The original spelling is preserved for
  round-trip and diagnostics.
- `password` is non-empty and may contain `:`. Passwords are compared exactly
  and case-sensitively.
- The schema revision stays 3: existing single-user documents remain valid,
  the addition is backward compatible, and the library accepts only one
  revision (ADR-0045).
- The `users` field is shared with TUIC. The raw entry becomes
  `RawInboundUser { uuid: Option<String>, id: Option<String>, password: String }`;
  TUIC requires `uuid` and rejects `id`, Hysteria2 requires `id` and rejects
  `uuid`. The opposite key is a validation error with a path such as
  `inbounds[0].users[1].id`.
- A `name` field is not accepted. It is display metadata, not the wire
  identity, and marmo's configuration is not a sing-box document.

### Public Rust API

Replace the `password` field with an explicit auth enum:

```rust
#[non_exhaustive]
pub enum Hysteria2Auth {
    /// One opaque `Hysteria-Auth` string.
    Password(SecretString),
    /// `id:password` credentials, matched case-insensitively by `id`.
    Users(Vec<Hysteria2User>),
}

pub struct Hysteria2User {
    pub id: String,
    pub password: SecretString,
}

Inbound::Hysteria2 {
    tag,
    listen,
    auth: Hysteria2Auth,
    tls,
    congestion,
    udp,
    masquerade,
}
```

This is a pre-stability Rust API break, recorded in `CHANGELOG`. JSON input
remains backward compatible: `password` maps to `Password`, `users` maps to
`Users`, and `Inbound::to_raw` emits the same shape. `Hysteria2Auth` is
`#[non_exhaustive]` so a later auth mode can be added without another
exhaustive-match break.

### Runtime table and lookup

Build an immutable state once in `build()`:

```rust
enum Hysteria2AuthState {
    Password(SecretString),
    Users(HashMap<String, SecretString>),
}
```

- `Users` is preallocated from the validated entries and keyed by the
  ASCII-lowercased ID. The map is shared as `Arc<Hysteria2AuthState>` and never
  grows after `build()`.
- Single mode compares the whole `Hysteria-Auth` value with `auth_matches`.
  A password containing `:` is valid in this mode because there is no split.
- Multi-user mode uses `split_once(':')`. A missing colon, an empty ID, an
  unknown ID, or a mismatched password is a failed authentication.
- The candidate ID is ASCII-lowercased before lookup. The matched password is
  compared with `auth_matches`, so password comparison remains constant-time.
- The ID is an identifier, not a secret; lookup timing is not treated as a
  secret. Failed authentication always takes the same masquerade path,
  whether the ID is unknown, the password is wrong, or the string is malformed.
- On success only, set the authenticated flag and apply `Hysteria-CC-RX` /
  Brutal bandwidth updates. No relay stream or datagram is accepted before
  authentication, as in P3-4.

The outbound does not change. Its existing `password` field is the opaque
`Hysteria-Auth` string; for a `userpass` server an embedder sets it to
`id:password`. This is documented, not a new config field.

### User identity and observability

The ID is used only for authentication lookup. P3-11 does not add per-user
metrics, logs, routing, quotas, or audit, and does not expose the authenticated
ID through `Metadata`. That would create cardinality and PII issues and needs
its own decision.

### Bounds and lifecycle

| Bound | Value |
| --- | --- |
| Users per inbound | 1024 |
| Lookup | `HashMap<String, SecretString>`, ASCII-lowercased keys |
| Password comparison | constant-time `auth_matches` |
| Secret lifetime | instance lifetime; zeroized on drop |
| Table lifetime | immutable `build()` snapshot |

The table is built from validated configuration and never reloaded. Changing
it means rebuilding the `Instance`. Hot reload is P5-3; an injected credential
provider would follow the ADR-0028/0029 pattern and needs its own ADR. The
library does not own user CRUD, persistence, password reset, hashing, quotas,
billing, or per-user audit.

## Alternatives

1. **Add a Hysteria2-specific `userpass` field instead of sharing `users`.**
   Closer to the official Hysteria configuration map, but gives the library
   two multi-user field names and makes the shared raw entry unnecessary only
   at the cost of an inconsistent schema. Rejected.
2. **Use `users` as a JSON object (`{ "alice": "…" }`).** Matches the Hysteria
   `userpass` map shape, but map error paths, duplicate-key behavior, and
   deterministic diagnostics are weaker than an array. Rejected; the array
   also matches TUIC.
3. **Name the entry field `name`.** It is a sing-box display label, not the
   authentication identity; using it would either log PII or create dead
   configuration. Rejected.
4. **Make IDs case-sensitive.** Simpler, but diverges from the reference
   `userpass` behavior; a client using a different case would fail where
   Hysteria succeeds. ASCII case-insensitive matching is the compatibility
   choice. Rejected.
5. **Use Unicode case folding instead of ASCII.** The HTTP/3 adapter only
   accepts visible ASCII header values, and Unicode folding introduces
   expansion and duplicate ambiguity. IDs are restricted to ASCII. Rejected.
6. **Leave the table unbounded.** Matches the reference, but violates the
   bounded-state rule and turns a 4 MiB configuration into a large auth table.
   Rejected.
7. **Cap at 64 or 256.** Cheaper, but rejects realistic public deployments and
   forces a follow-up ADR. Rejected; 1024 is the recommended safety bound.
8. **Cap at 4096 or higher.** Still bounded, but no demonstrated requirement;
   1024 already exceeds typical self-hosted use. Rejected until an embedder
   asks for it.
9. **Keep `password` and add `users` alongside it.** Two sources of truth and
   an invariant that both the parser and embedders must maintain; the public
   API break is unavoidable either way. Rejected.
10. **Store a password verifier instead of the raw secret.** Technically
    possible because Hysteria2 receives the password in the header, but it
    needs a new field, hash algorithm, salt, parameters, migration, and a
    decision about reference compatibility. It is a separate credential-storage
    ADR, not P3-11. Rejected for this item.
11. **Inject a credential provider or support hot reload now.** No P3-11
    requirement; it adds a hot-path trait and lifecycle contract. ADR-0028/
    ADR-0029 define the pattern for a later ADR, and P5-3 tracks reload.
    Rejected.
12. **Own user management in the library (CRUD, quotas, API).** This is a
    control plane, conflicts with the no-CLI/no-daemon and composition-root
    rules, and does not belong in an embeddable proxy library. Rejected.
13. **Scan a `Vec` linearly instead of using a `HashMap`.** Viable at 1024
    entries, but string IDs need case folding and a map keeps lookup O(1) and
    the code consistent with the TUIC table (ADR-0048). Rejected.

## Consequences

Positive:

- Hysteria2 matches the reference multi-user capability without a wire change.
- The credential table is bounded, build-time allocated, and zeroized.
- Password comparison stays constant-time; failed authentication keeps the
  masquerade behavior and does not reveal which failure occurred.
- The single-password mode and existing client configurations remain valid.
- The raw `users` shape is now shared with TUIC, with protocol-specific keys.

Negative:

- The public `Inbound::Hysteria2` shape changes; embedders constructing it must
  migrate to `Hysteria2Auth`.
- Configurations with more than 1024 users are rejected until a new ADR.
- Users cannot be added or revoked without rebuilding the instance.
- There is no per-user routing, quota, or observability.
- The library stores raw shared secrets; a verifier design remains future work.
- IDs are ASCII-only and case-insensitive, so non-ASCII or case-distinct IDs
  are not supported.
- The outbound still uses the opaque `password` field; multi-user clients must
  write `id:password` there.

Tests and observation:

- Configuration tests: single password, multi-user, both/neither supplied,
  empty `users`, 1024/1025 boundary, empty ID, ID containing `:`, non-ASCII
  ID, empty password, duplicate IDs after case folding, `users` on a
  non-TUIC/Hysteria2 inbound, Hysteria2 with `uuid`, TUIC with `id`, and
  `name` rejected.
- Runtime tests over loopback QUIC: single-password regression; two users on
  one listener with concurrent TCP; wrong password; unknown ID; missing colon;
  case-insensitive ID; password containing `:`; failure returns the configured
  masquerade or 404 and never 233; pooled connections remain correct.
- Interop: Hysteria 2.14.0 with `auth.type: userpass` and two users, checked in
  both directions (Hysteria client to marmo inbound; marmo outbound to
  Hysteria server), TCP and UDP, recorded in `docs/protocols/interop.md`.
- No new decoder; the existing Hysteria2 fuzz target and `cargo +nightly fuzz
  build` are unchanged.
- Commands: `cargo test --workspace --locked --all-features`,
  `cargo +1.88.0 test --workspace --locked --all-features`,
  `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --locked
  --all-features -- -D warnings`, and the ignored `hysteria2::` interop run.

Docs updated on acceptance: `docs/architecture.md` (Hysteria2 auth,
configuration, security, metrics, and bounds), `docs/protocols/hysteria2.md`,
`docs/security/audit.md`, roadmap P3-11 to Done, `CHANGELOG.md`, and the ADR
index.

## Approval

- [x] Accept the recommendation: shared `users`, `id`, ASCII
      case-insensitive IDs, 1024 entries, schema 3, `Hysteria2Auth` enum, no
      verifier storage.
- [ ] Use a Hysteria2-specific `userpass` field instead of shared `users`.
- [ ] Name the identity field `name` instead of `id`.
- [ ] Make IDs case-sensitive.
- [ ] Use a different bound: 64 / 256 / 4096.
- [ ] Add a password verifier in P3-11.
- [ ] Reject.
