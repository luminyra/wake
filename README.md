<img align="right" src="https://images.luminyra.dev/luminyra/github/wake/logo-v5.webp" alt="A folded paper boat leaving two curved lines behind it." width="96" height="96">

# wake

[![Go Reference](https://pkg.go.dev/badge/github.com/luminyra/wake.svg)](https://pkg.go.dev/github.com/luminyra/wake)
[![CI](https://github.com/luminyra/wake/actions/workflows/ci.yml/badge.svg)](https://github.com/luminyra/wake/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/luminyra/wake)](https://goreportcard.com/report/github.com/luminyra/wake)
[![Go 1.27+](https://img.shields.io/badge/Go-1.27%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/doc/devel/release)

wake keeps audit trails for Go services. The name is the trail a ship leaves behind it. Each event records who did what to which resource, when, how it ended and why. Events are written in the same transaction as the change they describe, have their secrets removed before they are stored, and can be hash-chained so that edits and deletions made behind the service's back can be detected.

- **One event model.** An actor (user, agent, service or system), optionally acting on behalf of another principal; an action verb; a resource with an optional parent; an outcome (success, denied, failed or pending); a reason; request and trace IDs; the client; and structured attributes.
- **Safe by default.** Password, token, key, cookie and other secret attributes are replaced, and JWTs, bearer credentials, provider API keys, private keys and URL passwords are removed from every string, before an event is stored, exported or logged. Turning this off takes an explicit setting.
- **Transactional and append-only.** On PostgreSQL, through [cask](https://github.com/luminyra/cask), an event commits or rolls back with the caller's transaction. A trigger rejects updates.
- **Tamper evidence.** Optionally, each stream's events form a SHA-256 hash chain that `Verify` checks, and that stays verifiable after old events are purged.
- **Query and export.** Pages through events by actor, delegation, resource, action, outcome, request, trace and time, with stable cursors. Each event can also be staged in a [dove outbox](https://github.com/luminyra/dove/tree/main/outbox) and streamed to other systems.

<p align="center"><img src="https://images.luminyra.dev/luminyra/github/wake/cover.webp" alt="A red paper boat leaves a curved blue wake and a trail of gold flecks." width="640"></p>

## Contents

- [When to use it](#when-to-use-it) · [Install](#install) · [Getting started](#getting-started)
- [Common tasks](#common-tasks) · [How it works](#how-it-works) · [Guarantees and limits](#guarantees-and-limits) · [API at a glance](#api-at-a-glance) · [Development](#development)

## When to use it

Use wake for the trail that operators, customers and auditors read: an admin disabled a member, an agent sent an email on a user's behalf, a policy denied a key creation, a sign-in failed. Such records must outlive the request, must not hold secrets, and must not disappear when someone edits the database.

wake is not for request logs, metrics or traces; use [obs](https://github.com/luminyra/obs) for those. It does not decide who may read the trail. It has no HTTP API or UI either: a service exposes its own endpoints, and wake provides the query struct and parser that keep them short.

## Install

```sh
go get github.com/luminyra/wake
```

wake needs Go 1.27 or later. The module depends on the standard library and on Luminyra's cask, dove, errs and veto. A store needs a database driver, such as `github.com/jackc/pgx/v5/stdlib` for PostgreSQL.

## Getting started

<p align="center"><a href="https://images.luminyra.dev/luminyra/github/wake/demo.webp"><img src="https://images.luminyra.dev/luminyra/github/wake/demo.webp" alt="An assistant creates key k-9 for user u-42. Wake records the successful action, redacts the secret and verifies one event in the hash chain." width="760"></a></p>

Open the store on the service's `cask.DB`, create its tables (or copy `Schema()` into a migration) and build a `Recorder`:

```go
db, err := cask.Open("pgx", cfg.Database, cask.Config{Dialect: cask.Postgres})
if err != nil {
    return err
}
store, err := wake.NewSQL(db, wake.SQLConfig{})
if err != nil {
    return err
}
if err := store.CreateTables(ctx); err != nil {
    return err
}
audit, err := wake.New(store, wake.Options{Chain: true})
if err != nil {
    return err
}
```

Record an event inside the transaction that makes the change. It commits with the change, or rolls back with it:

```go
err = db.Tx(ctx, func(ctx context.Context) error {
    if err := members.Disable(ctx, memberID); err != nil {
        return err
    }
    _, err := audit.Record(ctx, wake.Event{
        Stream:   orgID,
        Actor:    wake.UserActor(adminID),
        Action:   "member.disable",
        Resource: wake.Resource{Type: "member", ID: memberID, Parent: wake.Ref{Type: "org", ID: orgID}},
        Outcome:  wake.Success,
        Attrs:    map[string]any{"revoked_keys": 3},
    })
    return err
})
```

Called outside a transaction, `Record` runs its own transaction. Read the events back a page at a time:

```go
page, err := audit.Query(ctx, wake.Query{Stream: orgID, ResourceType: "member", ResourceID: memberID})
for _, e := range page.Events {
    fmt.Println(e.OccurredAt, e.Actor.ID, e.Action, e.Outcome)
}
// page.Next is the cursor of the next page, empty on the last one.
```

`wake.NewMemory()` is a store for tests and examples. Its `Atomic` method behaves like a transaction. See the [runnable examples](example_test.go).

## Common tasks

### Describe the actor, including delegation

An actor has a kind and an ID. `UserActor`, `AgentActor`, `ServiceActor` and `SystemActor` build the four kinds. When an agent or an operator acts for someone, name that principal with `For`:

```go
actor := wake.AgentActor("assistant-7").For(wake.Principal{Kind: wake.User, ID: "u-42"})
```

`Query.ActorID` finds what the agent did, and `Query.OnBehalfOfID` finds everything done for the user, whoever did it. Use `System` for the application's own work, such as a retention job or a reaction to an event from another service, with an ID that names that part of the application.

### Fill events from the request

Middleware that has authenticated the caller puts an `Origin` into the context once. `Record` fills any event's empty actor, request ID, trace ID and client from that origin:

```go
func auditOrigin(next http.Handler) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        ctx := wake.WithOrigin(r.Context(), wake.Origin{
            Actor:     wake.UserActor(userID(r)),
            RequestID: r.Header.Get("X-Request-Id"),
            TraceID:   trace.SpanContextFromContext(r.Context()).TraceID().String(),
            Client:    wake.Client{IP: clientIP(r), UserAgent: r.UserAgent()},
        })
        next.ServeHTTP(w, r.WithContext(ctx))
    })
}
```

An event that sets one of those fields itself keeps its own value.

### Choose streams

A stream partitions events for hash chains, retention and listing. Use the tenant: an app ID, an organization ID or a workspace ID. An event recorded without a stream gets `Options.Stream(event)`, such as its resource's parent, or `DefaultStream`. Keep the number of events in one stream within what one writer at a time can append when chaining is on (see [How it works](#how-it-works)).

### Record outcomes honestly

`Outcome` is required: wake never assumes success. Record `Denied` when authorization or a policy refused an action, with the policy in `Reason`; `Failed` when it was attempted and did not take effect; and `Pending` when it waits for an approval or an asynchronous result. Then record a second event with the same resource when it ends. A denied or failed action usually happens outside the transaction that would have made the change, or after it rolled back, so record it standalone.

### Redact

Redaction runs before an event is stored and before it is exported. It cannot be skipped by leaving an option empty. The defaults:

- Attribute values are replaced with `[REDACTED]` wherever they sit when their key, lower-cased and stripped of `-`, `_`, `.` and spaces, ends with one of `DefaultKeys`. These include `password`, `secret`, `token`, `apikey`, `privatekey`, `credential`, `authorization`, `cookie`, `signature`, `otp` and `recoverycode`. So `X-Api-Key` and `refresh_token` are replaced, and `token_count` is not.
- Every string attribute, the reason and the user agent go through `DefaultPatterns`: PEM private keys, JWTs, `Bearer` credentials and `Basic` credentials (base64 of `user:password`, so prose such as "basic understanding" is kept), provider API keys (`sk-…`, `ghp_…`, `xoxb-…`, `AKIA…` and others), the password of a URL such as `postgres://app:…@db`, and `password=…`/`token: …` assignments.
- Attribute strings are cut to 1,024 runes, the reason to 2,048 runes and the client fields to 512 runes. An event whose attributes still take more than 16 KiB of JSON fails with `ErrInvalid`.

Add rules for your own data with `NewRedactor`. The defaults stay unless `Rules.NoDefaults` is set:

```go
red, err := wake.NewRedactor(wake.Rules{
    Keys:     []string{"ssn", "iban"},                   // key suffixes, at any depth
    Paths:    []string{"payment.card.number", "items.*.note"}, // exact dotted paths; arrays are transparent
    Allow:    []string{"next_page_token"},               // not a secret, though it ends in "token"
    Patterns: []wake.Pattern{wake.Emails},               // mask a***@example.com
    MaxValue: 256,
})
audit, err := wake.New(store, wake.Options{Redactor: red})
```

`Emails` is not a default because an audit trail often needs the address it is about. Add it when addresses are personal data the trail can do without. A custom `Pattern` names its replacement, `[REDACTED:<name>]`, or computes it with `Replace`.

Logging an `Event` with slog prints its ID, stream, actor, action, resource, outcome and sequence number only, never its reason, client or attributes. An event logged before `Record` has redacted it cannot leak.

### Verify the chain

With `Options.Chain`, `Verify` reads a stream from its anchor to its head and checks that no event is missing, that every hash covers its event and the previous hash, and that no event sits before the anchor or after the head:

```go
report, err := audit.Verify(ctx, orgID)
var broken *wake.ChainError
if errors.As(err, &broken) { // also errors.Is(err, wake.ErrTampered)
    alert("audit trail of %s broken at seq %d: %s", broken.Stream, broken.Seq, broken.Problem)
}
```

Run it from a scheduled job over `audit.Streams(ctx)`, which also lists a chain whose events are all gone, so that deleting a whole stream shows.

`Verify` ignores unchained events, because a store may mix them with chained ones. If every event of your store is chained, set `Options.ChainOnly`: `Verify` then reports an unchained event, which someone could otherwise insert to add a record to the trail. Do not set it on a store with events from before you set `Chain`, until those are purged.

Copy `report.Head` somewhere the database's administrators cannot write, such as another system, a signed log, or an exported event. A chain only proves that each event follows the one before it. Whoever can rewrite every row and the head can rewrite the whole chain, and only a head kept elsewhere exposes that.

`Hash`, `Link` and `Checker` are exported, so that a system receiving exported events can check the chain itself.

### Purge old events

Purge a stream's events that occurred before a time, or let `Retain` choose a period per stream:

```go
removed, err := audit.Retain(ctx, func(stream string) time.Duration {
    if enterprise[stream] {
        return 7 * 365 * 24 * time.Hour
    }
    return 90 * 24 * time.Hour // zero or negative keeps a stream's events
})
```

`Purge` removes unchained events by occurrence time. In a chained stream it removes only the longest prefix of the chain whose events all occurred before the cutoff. The last event it removes becomes the stream's anchor: its sequence number and hash are kept in the head, and `Verify` starts there. A purged chain therefore still verifies. Because a purge only removes a prefix, an event recorded late about an old action stays until the events chained before it are purged too. Run purges from one scheduled job, such as with [tick](https://github.com/luminyra/tick). `Verify` copes with a purge that moves the anchor while it runs.

### Expose a query endpoint

`ParseQuery` reads URL parameters into a `Query` and validates it with [veto](https://github.com/luminyra/veto). The parameters are `stream`, `actor_kind`, `actor`, `on_behalf_of`, `resource_type`, `resource_id`, `parent_type`, `parent_id`, `action`, `outcome`, `request_id`, `trace_id`, `since`, `until`, `limit`, `cursor` and `order=asc`. Errors are `*veto.Error`, which [trans](https://github.com/luminyra/trans) answers with a 400. **Scope the query after parsing it**: wake does no authorization.

```go
func listAudit(w http.ResponseWriter, r *http.Request) error {
    q, err := wake.ParseQuery(r.URL.Query())
    if err != nil {
        return err // 400 with every violation
    }
    q.Stream = appID(r) // the caller's tenant, never the client's choice
    page, err := audit.Query(r.Context(), q)
    if err != nil {
        return err
    }
    return trans.WriteJSON(w, http.StatusOK, page)
}
```

`Page` and `Event` encode as JSON with snake_case fields. `Query.Values` encodes a query back into parameters, for links. Results are ordered by occurrence time and then ID, newest first unless `Ascending` is set. A cursor works only with the query that issued it: `Query.Validate` rejects it otherwise, and stores fail with `ErrBadCursor`, as they do for a forged cursor. Pages hold `DefaultLimit` (50) events unless `Limit` asks for another number, up to `MaxLimit` (1,000).

### Export events

Set `Options.Export` to a `dove.Publisher` that stages messages in the store's transaction, so that an event is exported if and only if it commits:

```go
ob, err := outbox.New(db.Pool(), outbox.Config{Dialect: outbox.Postgres})
audit, err := wake.New(store, wake.Options{
    Chain:       true,
    Export:      ob.TxPublisher(db.TxOf),
    ExportTopic: "audit.events",
})
```

Each message carries the redacted event as JSON, with its ID as the message ID, its stream as the key (so the outbox keeps a stream's events in order), and `content-type: application/json`. A failing export fails `Record` and rolls the event back. Run the outbox relay to forward the messages to NATS or another broker.

### Test with the memory store

```go
audit, _ := wake.New(wake.NewMemory(), wake.Options{Chain: true})
```

The memory store stores attributes as canonical JSON and decodes them on read, as the SQL store does, so tests see the same values (`json.Number` for numbers). `Atomic` holds the store and undoes its appends if the function fails.

### Write a store

A service whose database layer is not cask can implement `Store` itself, for example to append events in the transactions of its own ORM. `Link` chains an appended event while the store holds the stream's head, and `Query.Page` turns the events a query fetched into a page whose `Next` cursor `Query.Validate` and `Query.Position` accept:

```go
func (s *store) Query(ctx context.Context, q wake.Query) (wake.Page, error) {
    after, err := q.Position() // zero on the first page
    if err != nil {
        return wake.Page{}, err
    }
    events, err := s.fetch(ctx, q, after, q.Size()+1) // q's filters and order, after the position
    if err != nil {
        return wake.Page{}, err
    }
    return q.Page(events), nil
}
```

Store attributes as canonical JSON and decode them with numbers as `json.Number`, as the stores of this package do, so that chained events verify after a round trip.

## How it works

`Record` fills the event from the context's origin, defaults its stream and occurrence time, assigns a UUIDv7 ID and the recording time (both times in UTC, to the microsecond, as PostgreSQL keeps them), and validates it with veto. An invalid event fails with `ErrInvalid`. The message names the fields, and a veto error is not exposed, so a service does not answer a client with a 400 for its own mistake. Then `Record` redacts the event and, in one `Store.Atomic` step, appends it and exports it.

Attributes are stored as canonical JSON: an object with sorted keys, numbers as their literal text and no insignificant space. Encoding the decoded result again gives the same bytes. On PostgreSQL the column is `json`, not `jsonb`, because `jsonb` rewrites numbers such as `1e+21`. Cast it to `jsonb` in ad hoc queries.

A chained append locks the stream's row in `<table>_heads` (`SELECT … FOR UPDATE`), sets the event's `Seq` to the head's plus one and its `PrevHash` to the head's hash, and computes `Hash` as the hex SHA-256 of the previous hash, a newline and the canonical event. The canonical event is a JSON array of every field but the two hashes, starting with the version tag `wake/1`. Then it inserts the event and moves the head. The lock is held until the transaction ends. Appends to one stream therefore wait for each other's transactions, while other streams are not affected. Unchained events have `Seq` 0, take no lock, and are not covered by `Verify`.

The PostgreSQL schema has a primary key on the ID, a unique `(stream, seq)` for chained events, indexes for stream, time, actor, resource, request ID and trace ID, and a `BEFORE UPDATE` trigger that rejects every update. Add indexes for other filters you use often, such as `(action, occurred_at, id)`. Grant the service's role `SELECT`, `INSERT` and `DELETE` (for purges) on the events table, and `SELECT`, `INSERT` and `UPDATE` on the heads table.

## Guarantees and limits

- An event recorded in a transaction of the store's `cask.DB` commits and rolls back with it. Use the same `*cask.DB`: a transaction is found through the context and belongs to one DB. With `Export`, the staged message shares that transaction.
- Secrets matching the redaction rules never reach the store, the export or a log record of an `Event`. Redaction cannot recognize a secret it has no rule for: name sensitive attributes by key, or add patterns.
- `Verify` detects a changed field, a removed event, a removed tail, and an event inserted into the chain unless every later hash and the head were recomputed too. It covers unchained events only with `Options.ChainOnly`. It cannot detect a rewrite of the whole chain together with its head, a stream deleted together with its head, or a head whose anchor was moved to pass a deletion off as a purge. Keep heads elsewhere for that.
- `Purge` keeps every remaining chained event verifiable. The anchor lives in the heads table, so protect that table like the events.
- Pagination is stable: the order by occurrence time and ID is total and does not change. An event committed later with an earlier occurrence time can appear on a page already read.
- Supported databases are PostgreSQL and SQLite. SQLite serializes writers, so use it for tests and single-process tools. MySQL is not supported yet.

## API at a glance

| Task | API |
| --- | --- |
| Describe an event | `Event`, `Actor`, `Principal`, `Kind`, `Resource`, `Ref`, `Outcome`, `Client` |
| Build actors | `UserActor`, `AgentActor`, `ServiceActor`, `SystemActor`, `Actor.For` |
| Record | `New`, `Options`, `Recorder.Record`, `WithOrigin`, `OriginFrom` |
| Redact | `NewRedactor`, `Rules`, `Pattern`, `DefaultRedactor`, `DefaultKeys`, `DefaultPatterns`, `Emails` |
| Query | `Recorder.Query`, `Query`, `Page`, `ParseQuery`, `Query.Values`, `Query.Validate`, `Query.Page` |
| Verify | `Recorder.Verify`, `Report`, `ChainError`, `ErrTampered`, `Hash`, `Link`, `Checker` |
| Purge | `Recorder.Purge`, `Recorder.Retain`, `Recorder.Streams` |
| Store | `Store`, `NewSQL`, `SQLConfig`, `SQL.Schema`, `SQL.CreateTables`, `NewMemory`, `Head` |
| Errors | `ErrInvalid` (`WAKE_INVALID`), `ErrBadCursor` (`WAKE_BAD_CURSOR`), `ErrTampered` (`WAKE_TAMPERED`) |

## Development

`make check` checks formatting and module metadata, vets, runs `go fix`, and runs shuffled race tests with at least 95% statement coverage. Every store passes one contract, covering transactions, export, pagination, filters, redaction, tampering, concurrent chained appends and purges. The contract runs on the memory store and on SQLite in `make check`, and on a disposable PostgreSQL 18.7 container in `make integration`, together with an export through a real dove outbox.

## Versioning

wake follows [semantic versioning](https://semver.org/). Minor releases before v1.0 may change the API. Changes are listed in the [changelog](CHANGELOG.md).

## Contributing

Questions, bug reports and pull requests are welcome. See the [contributing guide](https://github.com/luminyra/.github/blob/main/CONTRIBUTING.md) and [security policy](https://github.com/luminyra/.github/blob/main/SECURITY.md).

wake is released under the [MIT License](LICENSE).
