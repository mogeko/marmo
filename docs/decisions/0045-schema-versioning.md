# ADR-0045: Schema revision policy

- Status: Accepted (2026-12-06)
- Date: 2026-12-06
- Deciders: @mogeko
- Related: ADR-0023, ADR-0032, ADR-0044

## Context

`version` is currently a single `u8`, and only `2` is accepted. ADR-0023 used
that field for the 1→2 change (inline PEM TLS credentials). ADR-0044 replaces
the `mux` and `xudp` booleans and is also a breaking configuration change.

The storage format is already a single integer; this ADR is not about changing
it. The open question is the policy around it: whether to adopt `major.minor`,
when the number increments, and what happens at stability. The answer is to
keep the current format and make that policy explicit.

A `major.minor` proposal (`2.1`) was considered and rejected. It adds a second
component, a parser, and a major/minor policy, and it classifies two
field-level breaking changes differently: PEM would be a major and mux a minor.
They are the same kind of change, so treating them differently is unreasonable.

The project is published at `0.0.4` and has not declared API or configuration
stability. The version field should identify the document shape; it should not
pretend to be semver.

## Decision (recommended)

Keep the existing single-integer storage and treat `version` as a **monotonic
schema revision**, not a semver major or minor. The rejected alternative was
`major.minor`; the increment and freeze rules below were previously unstated:

- Keep a single integer, serialized as a JSON number: `"version": 3`.
- The revision is independent of the crate version: one shape can stay stable
  across several crate releases, and a crate release can ship a new revision.
- Every incompatible document change increments it by one. ADR-0023's PEM
  change was `1→2`; ADR-0044's mux/xudp change is `2→3`. They are the same kind
  of change and are handled the same way.
- The library accepts exactly one revision. Every other value is rejected with
  an actionable error. No migration parser is provided unless a later ADR adds
  one.
- Before the stability milestone, revisions may increment frequently;
  breaking changes are allowed and documented in `CHANGELOG`.
- At the stability milestone, the current revision is frozen. After it, an
  incompatible change increments the revision; a backward-compatible addition
  does not.
- An omitted `version` defaults to the current revision, matching today's
  omitted-field behavior. An explicit value is recommended in documentation.
- The number is a revision counter, not a semver major. `3`, `4`, `5`, ... are
  expected before the stability milestone and carry no "major" weight.
- Keep `Config::version() -> u8`. Do not add a `SchemaVersion` struct, a string
  form, or a second parser. `u8` allows 255 revisions, which is ample; a future
  ADR can widen it if that ever binds.

### Stability milestone

The **stability milestone** is the release that first commits to
backward-compatible schema revisions. Its version number is a release decision
and is not fixed by this ADR; it may be `0.1.0`, `1.0`, or another number. The
schema revision is not tied to the crate version.

### Rules

- Exactly one revision is accepted. There is no "accept a range" mode; a range
  becomes a compatibility matrix and permanent test surface.
- No migration parser by default. A future migration, if needed, is its own
  ADR and a separate code path.
- The version is checked before any other field, with a path-aware error that
  names the required revision.
- Every revision updates `CHANGELOG`, examples, tests, README snippets, and
  the configuration section of `docs/architecture.md`.
- The JSON field stays a number. There is no string form and no dual parser.

## Alternatives

1. **`major.minor` (`2.1`).** Adds a second component and a major/minor policy,
   and classifies PEM and mux differently even though they are the same kind of
   field-level change. Rejected.
2. **Single integer read as a semver major.** The same values, but `3`, `4`,
   `5` look like major inflation. Keep the integer and define it as a revision
   counter instead. Rejected as a framing, not as a storage format.
3. **Keep `version: 2` and change the shape in place.** The same number would
   mean different shapes depending on the release; an old `mux: true` would
   fail with a field error instead of a version error. ADR-0023 already used
   the version field to make a breaking syntax change explicit. Rejected.
4. **Accept a range of revisions with migration.** A migration matrix, tests
   for every pair, and long-lived compatibility code before the stability
   milestone. Rejected.
5. **Remove the version field until the stability milestone.** The strict
   parser still rejects old shapes, but there is no explicit "this document
   predates the change" signal and removing/readding the field is a larger
   break. Rejected.
6. **Date or commit-based version.** Not human-meaningful and not stable
   against rebases. Rejected.
7. **Bump only at generation boundaries.** PEM and mux would either be treated
   differently or the break would be silent; both contradict the reason the
   field exists. Rejected.

## Consequences

Positive:

- One integer, one parser, no major/minor policy.
- PEM `1→2` and mux `2→3` are treated the same: both are incompatible shape
  changes.
- The number is a revision counter; growth is expected and is not a semver
  major.
- The stability milestone has one clear freeze point.

Negative:

- The revision becomes `3`, then `4`, `5`, ... before the stability milestone.
  Documentation must say it is a counter, not a major, so readers do not
  mistake it for semver.
- Every version 2 document must become `"version": 3`; `"mux": true` and
  `"xudp": true` fail at parse time.
- `Config::version()` remains `u8`; if the revision ever exceeds 255, a later
  ADR must widen it.

Tests and observation:

- Parse `3`; reject `2`, `4`, `"3"`, `"2.1"`, and `null`.
- Builder default and omitted `version` resolve to the current revision.
- Error path is `version`, and the `2` message names the mux/xudp change.
- `Config::version()` still returns the accepted revision.

Docs updated on acceptance: `docs/architecture.md` §14, `README.md`,
`crates/marmo/README.md`, every example and test config, and `CHANGELOG.md`.

## Approval

- [x] Accept the recommendation (single monotonic revision, mux bumps `2→3`,
      one accepted revision, freeze at the stability milestone).
- [ ] Accept but keep `version: 2` and change the shape in place: ...
- [ ] Accept but use `major.minor` after all: ...
- [ ] Choose an alternative: ...
