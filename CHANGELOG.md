# Changelog

All notable changes to this project are documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.2] - 2026-12-30

Released as `v0.4.2`.

### Fixed

- Report only committed purge counts when a transaction fails.

## [0.4.1] - 2026-12-29

Released as `v0.4.1`.

### Dependencies

- [`wake`](https://github.com/luminyra/wake/compare/v0.4.0...v0.4.1) updates its Go module dependencies, including `cask v0.8.1`, `dove v0.6.0`, `dove/outbox v0.6.0`, `veto v0.4.1`.

## [0.4.0] - 2026-12-27

Released as `v0.4.0`.

### Added

- `Options.ChainOnly` makes `Verify` report an unchained event as a break, for stores whose events are all chained.

### Changed

- `Streams` also lists the streams that have a chain head but no events. A chain whose events were all deleted no longer escapes a job that verifies every stream; one that was purged verifies with nothing checked. A `Store` of your own has to do the same, and its `Chain` has to return unchained events for a range that includes 0.
- `Retain` calls its function for those streams too, and fails on a chain whose events were deleted.

### Fixed

- `Verify` reports events numbered at or before the anchor, or after the head, instead of ignoring them. That includes events whose head was deleted.

## [0.3.0] - 2026-12-23

Released as `v0.3.0`.

### Changed

- `SQLConfig.Table` may contain upper-case letters, as the tables of the other Luminyra libraries may. PostgreSQL folds them.
- `SQL.Query` compares the cursor as a row, `(occurred_at, id) < (...)`, so that a page deep in the trail costs the same as the first one instead of a scan from the start of the trail.
- `SQL.CreateTables` joins the transaction of the store's `cask.DB` in its context, and its statements reach cask's hooks.
- Requires cask v0.8.0, for `cask.SplitName`.

### Fixed

- `SQL.CreateTables` inside a transaction no longer waits forever for a second connection on a SQLite pool of one.

## [0.2.2] - 2026-12-20

Released as `v0.2.2`.

### Fixed

- `SQL.Query` returns `ErrBadCursor` for a forged cursor whose event ID is not a UUID, instead of a PostgreSQL error that HTTP layers answered with a 500.
- `Memory.Atomic` restores the store correctly when fn calls `Purge` and then fails; it used to panic or keep a half-applied purge.
- `Memory.Chain` sorts with `cmp.Compare` instead of a subtracting comparator that could overflow.
- The `Bearer` pattern only redacts a token after `Basic` when it is the base64 of `user:password`, so that ordinary text such as "basic understanding" is no longer replaced.

## [0.2.1] - 2026-12-18

Released as `v0.2.1`.

### Added

- `Query.Page` builds a page and its `Next` cursor from the events a query fetched, so that a `Store` outside this package, such as one on another database layer, can paginate with cursors that `Query.Validate` accepts.

## [0.2.0] - 2026-12-16

Released as `v0.2.0`.

### Changed

- Configuration structs carry `toml` tags instead of `yaml` tags, so services load them from TOML files with `github.com/luminyra/codec/toml` and `conf`. YAML configuration files no longer fill them. Requires cask v0.5.0 and dove/outbox v0.4.0.

## [0.1.0] - 2026-12-15

Released as `v0.1.0`.

### Added

- `Event` model: actor of kind user, agent, service or system with an optional on-behalf-of principal, action, resource with an optional parent, required outcome, reason, request and trace IDs, client and structured attributes, validated with veto.
- `Recorder.Record` fills events from the context's `Origin`, redacts them and appends them in the caller's transaction, or in its own.
- `Redactor` with safe defaults (secret key suffixes, JWT, bearer, API key, private key, URL password and assignment patterns, length limits) and declarative `Rules` for keys, paths, allowed keys, patterns and limits; `Emails` masking.
- Per-stream SHA-256 hash chains with `Recorder.Verify`, `Hash`, `Link` and `Checker`.
- `Recorder.Purge` and `Recorder.Retain`, which remove chain prefixes and keep an anchor so that purged streams still verify.
- `Recorder.Query` with filters by stream, actor, delegation, resource, parent, action, outcome, request, trace and time, and stable cursor pagination; `ParseQuery` and `Query.Values` for HTTP endpoints.
- `Options.Export` stages each event through a `dove.Publisher`, such as a dove outbox, in the same transaction.
- `NewSQL` store on cask for PostgreSQL and SQLite, with an append-only trigger, and `NewMemory` for tests.
