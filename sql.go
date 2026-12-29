package wake

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"uuid"

	"github.com/luminyra/cask"
)

// SQLConfig configures a SQL store.
type SQLConfig struct {
	// Table is the events table, "wake_events" by default. The chain heads
	// live in Table + "_heads". Names are ASCII letters, digits and
	// underscores, up to 41 bytes, without a schema.
	Table string `toml:"table" json:"table" env:"TABLE" default:"wake_events" usage:"audit events table; heads go in <table>_heads"`
}

// SQL is a Store on a cask.DB, for PostgreSQL or SQLite. Events recorded
// with a context that carries a transaction of the same cask.DB commit and
// roll back with it. It is safe for concurrent use.
//
// On SQLite, which serializes writers, use it for tests and single-process
// tools.
type SQL struct {
	db     *cask.DB
	pg     bool
	events string
	heads  string
}

// NewSQL returns a SQL store on db. Create its tables with CreateTables, or
// put Schema in a migration. It fails with ErrInvalid for an invalid table
// name or a dialect other than PostgreSQL and SQLite.
func NewSQL(db *cask.DB, cfg SQLConfig) (*SQL, error) {
	if db == nil {
		return nil, invalidf("nil cask.DB")
	}
	table := cfg.Table
	if table == "" {
		table = "wake_events"
	}
	switch schema, _, err := cask.SplitName(table, 41); {
	case err != nil:
		return nil, invalidf("table: %v", err)
	case schema != "":
		return nil, invalidf("table name %q has a schema: use the connection's search_path", table)
	}
	s := &SQL{db: db, events: table, heads: table + "_heads"}
	switch d := db.Dialect(); {
	case d.Is(cask.Postgres):
		s.pg = true
	case d.Is(cask.SQLite):
	default:
		return nil, invalidf("dialect %s is not supported", d.Name())
	}
	return s, nil
}

// Schema returns the idempotent DDL of the store's tables, indexes and
// append-only trigger, one statement per element.
func (s *SQL) Schema() []string {
	r := strings.NewReplacer("wake_events_heads", s.heads, "wake_events", s.events)
	src := sqliteSchema
	if s.pg {
		src = postgresSchema
	}
	out := make([]string, len(src))
	for i, stmt := range src {
		out[i] = r.Replace(stmt)
	}
	return out
}

// CreateTables runs Schema, in the transaction in ctx if there is one.
// Prefer a migration in production.
func (s *SQL) CreateTables(ctx context.Context) error {
	for _, stmt := range s.Schema() {
		if _, err := s.db.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("wake: create tables: %w", err)
		}
	}
	return nil
}

const eventColumns = `id, stream, seq, occurred_at, recorded_at, actor_kind, actor_id,
	on_behalf_of_kind, on_behalf_of_id, action, resource_type, resource_id, parent_type, parent_id,
	outcome, reason, request_id, trace_id, client_ip, user_agent, attrs, prev_hash, hash`

var postgresSchema = []string{
	`CREATE TABLE IF NOT EXISTS wake_events (
	id uuid PRIMARY KEY,
	stream text NOT NULL,
	seq bigint NOT NULL DEFAULT 0,
	occurred_at timestamptz NOT NULL,
	recorded_at timestamptz NOT NULL,
	actor_kind text NOT NULL,
	actor_id text NOT NULL,
	on_behalf_of_kind text NOT NULL DEFAULT '',
	on_behalf_of_id text NOT NULL DEFAULT '',
	action text NOT NULL,
	resource_type text NOT NULL,
	resource_id text NOT NULL DEFAULT '',
	parent_type text NOT NULL DEFAULT '',
	parent_id text NOT NULL DEFAULT '',
	outcome text NOT NULL,
	reason text NOT NULL DEFAULT '',
	request_id text NOT NULL DEFAULT '',
	trace_id text NOT NULL DEFAULT '',
	client_ip text NOT NULL DEFAULT '',
	user_agent text NOT NULL DEFAULT '',
	attrs json NOT NULL DEFAULT '{}',
	prev_hash text NOT NULL DEFAULT '',
	hash text NOT NULL DEFAULT ''
)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS wake_events_chain ON wake_events (stream, seq) WHERE seq > 0`,
	`CREATE INDEX IF NOT EXISTS wake_events_stream ON wake_events (stream, occurred_at, id)`,
	`CREATE INDEX IF NOT EXISTS wake_events_time ON wake_events (occurred_at, id)`,
	`CREATE INDEX IF NOT EXISTS wake_events_actor ON wake_events (actor_id, occurred_at, id)`,
	`CREATE INDEX IF NOT EXISTS wake_events_resource ON wake_events (resource_type, resource_id, occurred_at, id)`,
	`CREATE INDEX IF NOT EXISTS wake_events_request ON wake_events (request_id) WHERE request_id <> ''`,
	`CREATE INDEX IF NOT EXISTS wake_events_trace ON wake_events (trace_id) WHERE trace_id <> ''`,
	`CREATE TABLE IF NOT EXISTS wake_events_heads (
	stream text PRIMARY KEY,
	seq bigint NOT NULL,
	hash text NOT NULL,
	purged_seq bigint NOT NULL DEFAULT 0,
	purged_hash text NOT NULL DEFAULT ''
)`,
	`CREATE OR REPLACE FUNCTION wake_events_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	RAISE EXCEPTION 'wake: % is append-only', TG_TABLE_NAME;
END
$$`,
	`CREATE OR REPLACE TRIGGER wake_events_append_only BEFORE UPDATE ON wake_events
	FOR EACH ROW EXECUTE FUNCTION wake_events_append_only()`,
}

var sqliteSchema = []string{
	`CREATE TABLE IF NOT EXISTS wake_events (
	id TEXT PRIMARY KEY,
	stream TEXT NOT NULL,
	seq INTEGER NOT NULL DEFAULT 0,
	occurred_at TEXT NOT NULL,
	recorded_at TEXT NOT NULL,
	actor_kind TEXT NOT NULL,
	actor_id TEXT NOT NULL,
	on_behalf_of_kind TEXT NOT NULL DEFAULT '',
	on_behalf_of_id TEXT NOT NULL DEFAULT '',
	action TEXT NOT NULL,
	resource_type TEXT NOT NULL,
	resource_id TEXT NOT NULL DEFAULT '',
	parent_type TEXT NOT NULL DEFAULT '',
	parent_id TEXT NOT NULL DEFAULT '',
	outcome TEXT NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	request_id TEXT NOT NULL DEFAULT '',
	trace_id TEXT NOT NULL DEFAULT '',
	client_ip TEXT NOT NULL DEFAULT '',
	user_agent TEXT NOT NULL DEFAULT '',
	attrs TEXT NOT NULL DEFAULT '{}',
	prev_hash TEXT NOT NULL DEFAULT '',
	hash TEXT NOT NULL DEFAULT ''
)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS wake_events_chain ON wake_events (stream, seq) WHERE seq > 0`,
	`CREATE INDEX IF NOT EXISTS wake_events_stream ON wake_events (stream, occurred_at, id)`,
	`CREATE INDEX IF NOT EXISTS wake_events_time ON wake_events (occurred_at, id)`,
	`CREATE INDEX IF NOT EXISTS wake_events_actor ON wake_events (actor_id, occurred_at, id)`,
	`CREATE INDEX IF NOT EXISTS wake_events_resource ON wake_events (resource_type, resource_id, occurred_at, id)`,
	`CREATE INDEX IF NOT EXISTS wake_events_request ON wake_events (request_id) WHERE request_id <> ''`,
	`CREATE INDEX IF NOT EXISTS wake_events_trace ON wake_events (trace_id) WHERE trace_id <> ''`,
	`CREATE TABLE IF NOT EXISTS wake_events_heads (
	stream TEXT PRIMARY KEY,
	seq INTEGER NOT NULL,
	hash TEXT NOT NULL,
	purged_seq INTEGER NOT NULL DEFAULT 0,
	purged_hash TEXT NOT NULL DEFAULT ''
)`,
	`CREATE TRIGGER IF NOT EXISTS wake_events_append_only BEFORE UPDATE ON wake_events
BEGIN
	SELECT RAISE(ABORT, 'wake: wake_events is append-only');
END`,
}

// text scans text, byte and UUID columns into a string.
type text string

func (t *text) Scan(src any) error {
	switch v := src.(type) {
	case string:
		*t = text(v)
	case []byte:
		*t = text(v)
	case [16]byte:
		*t = text(uuid.UUID(v).String())
	default:
		return fmt.Errorf("wake: cannot scan %T into text", src)
	}
	return nil
}

// moment scans a timestamptz, or the fixed-width text of SQLite.
type moment time.Time

func (m *moment) Scan(src any) error {
	switch v := src.(type) {
	case time.Time:
		*m = moment(v.UTC())
		return nil
	case string:
		return m.parse(v)
	case []byte:
		return m.parse(string(v))
	}
	return fmt.Errorf("wake: cannot scan %T into a time", src)
}

func (m *moment) parse(s string) error {
	t, err := time.Parse(time.RFC3339Nano, s)
	*m = moment(t.UTC())
	return err
}

type eventRow struct {
	ID             text   `db:"id"`
	Stream         string `db:"stream"`
	Seq            int64  `db:"seq"`
	OccurredAt     moment `db:"occurred_at"`
	RecordedAt     moment `db:"recorded_at"`
	ActorKind      string `db:"actor_kind"`
	ActorID        string `db:"actor_id"`
	OnBehalfOfKind string `db:"on_behalf_of_kind"`
	OnBehalfOfID   string `db:"on_behalf_of_id"`
	Action         string `db:"action"`
	ResourceType   string `db:"resource_type"`
	ResourceID     string `db:"resource_id"`
	ParentType     string `db:"parent_type"`
	ParentID       string `db:"parent_id"`
	Outcome        string `db:"outcome"`
	Reason         string `db:"reason"`
	RequestID      string `db:"request_id"`
	TraceID        string `db:"trace_id"`
	ClientIP       string `db:"client_ip"`
	UserAgent      string `db:"user_agent"`
	Attrs          text   `db:"attrs"`
	PrevHash       string `db:"prev_hash"`
	Hash           string `db:"hash"`
}

func (r *eventRow) event() (Event, error) {
	attrs, err := decodeAttrs([]byte(r.Attrs))
	if err != nil {
		return Event{}, fmt.Errorf("wake: event %s: attributes: %w", r.ID, err)
	}
	return Event{
		ID: string(r.ID), Stream: r.Stream, Seq: r.Seq,
		OccurredAt: time.Time(r.OccurredAt), RecordedAt: time.Time(r.RecordedAt),
		Actor: Actor{Kind: Kind(r.ActorKind), ID: r.ActorID,
			OnBehalfOf: Principal{Kind: Kind(r.OnBehalfOfKind), ID: r.OnBehalfOfID}},
		Action: r.Action,
		Resource: Resource{Type: r.ResourceType, ID: r.ResourceID,
			Parent: Ref{Type: r.ParentType, ID: r.ParentID}},
		Outcome: Outcome(r.Outcome), Reason: r.Reason, RequestID: r.RequestID, TraceID: r.TraceID,
		Client: Client{IP: r.ClientIP, UserAgent: r.UserAgent}, Attrs: attrs,
		PrevHash: r.PrevHash, Hash: r.Hash,
	}, nil
}

func decodeRows(rows []eventRow) ([]Event, error) {
	out := make([]Event, len(rows))
	for i := range rows {
		e, err := rows[i].event()
		if err != nil {
			return nil, err
		}
		out[i] = e
	}
	return out, nil
}

// at binds a time: a timestamptz on PostgreSQL, fixed-width text on SQLite
// so that it sorts.
func (s *SQL) at(t time.Time) any {
	if s.pg {
		return stamp(t)
	}
	return stamp(t).Format(timeLayout)
}

func (s *SQL) forUpdate() string {
	if s.pg {
		return " FOR UPDATE"
	}
	return ""
}

// Atomic runs fn in a transaction of the store's cask.DB, joining one in
// ctx.
func (s *SQL) Atomic(ctx context.Context, fn func(context.Context) error) error {
	return s.db.Tx(ctx, fn)
}

type headRow struct {
	Seq        int64  `db:"seq"`
	Hash       string `db:"hash"`
	PurgedSeq  int64  `db:"purged_seq"`
	PurgedHash string `db:"purged_hash"`
}

func (s *SQL) head(ctx context.Context, stream string, lock bool) (Head, error) {
	q := `SELECT seq, hash, purged_seq, purged_hash FROM ` + s.heads + ` WHERE stream = @stream`
	if lock {
		q += s.forUpdate()
	}
	h, err := s.db.Get[headRow](ctx, q, cask.Args{"stream": stream})
	if errors.Is(err, cask.ErrNotFound) {
		return Head{}, nil
	}
	return Head(h), err
}

// Append stores e, and with chain links it after its stream's head, which
// it locks until the transaction ends.
func (s *SQL) Append(ctx context.Context, e *Event, chain bool) error {
	if !chain {
		return s.insert(ctx, e)
	}
	return s.db.Tx(ctx, func(ctx context.Context) error {
		if _, err := s.db.Exec(ctx, `INSERT INTO `+s.heads+` (stream, seq, hash) VALUES (@stream, 0, '')
			ON CONFLICT (stream) DO NOTHING`, cask.Args{"stream": e.Stream}); err != nil {
			return err
		}
		head, err := s.head(ctx, e.Stream, true)
		if err != nil {
			return err
		}
		if head, err = Link(head, e); err != nil {
			return err
		}
		if err := s.insert(ctx, e); err != nil {
			return err
		}
		_, err = s.db.Exec(ctx, `UPDATE `+s.heads+` SET seq = @seq, hash = @hash WHERE stream = @stream`,
			cask.Args{"seq": head.Seq, "hash": head.Hash, "stream": e.Stream})
		return err
	})
}

func (s *SQL) insert(ctx context.Context, e *Event) error {
	attrs, err := canonicalAttrs(e.Attrs)
	if err != nil {
		return invalidf("attributes do not encode: %v", err)
	}
	_, err = s.db.Exec(ctx, `INSERT INTO `+s.events+` (`+eventColumns+`) VALUES (
		@id, @stream, @seq, @occurred_at, @recorded_at, @actor_kind, @actor_id,
		@on_behalf_of_kind, @on_behalf_of_id, @action, @resource_type, @resource_id, @parent_type, @parent_id,
		@outcome, @reason, @request_id, @trace_id, @client_ip, @user_agent, @attrs, @prev_hash, @hash)`,
		cask.Args{
			"id": e.ID, "stream": e.Stream, "seq": e.Seq,
			"occurred_at": s.at(e.OccurredAt), "recorded_at": s.at(e.RecordedAt),
			"actor_kind": string(e.Actor.Kind), "actor_id": e.Actor.ID,
			"on_behalf_of_kind": string(e.Actor.OnBehalfOf.Kind), "on_behalf_of_id": e.Actor.OnBehalfOf.ID,
			"action": e.Action, "resource_type": e.Resource.Type, "resource_id": e.Resource.ID,
			"parent_type": e.Resource.Parent.Type, "parent_id": e.Resource.Parent.ID,
			"outcome": string(e.Outcome), "reason": e.Reason, "request_id": e.RequestID, "trace_id": e.TraceID,
			"client_ip": e.Client.IP, "user_agent": e.Client.UserAgent, "attrs": string(attrs),
			"prev_hash": e.PrevHash, "hash": e.Hash,
		})
	return err
}

// Query returns the page of events that q selects.
func (s *SQL) Query(ctx context.Context, q Query) (Page, error) {
	pos, err := q.Position()
	if err != nil {
		return Page{}, err
	}
	if q.Cursor != "" {
		// Record assigns UUIDs; a cursor naming any other ID was forged, and
		// PostgreSQL would reject it as a uuid.
		if id, err := uuid.Parse(pos.ID); err != nil || id.String() != pos.ID {
			return Page{}, ErrBadCursor
		}
	}
	var where []string
	args := cask.Args{"limit": q.Size() + 1}
	for _, f := range []struct{ col, v string }{
		{"stream", q.Stream}, {"actor_kind", string(q.ActorKind)}, {"actor_id", q.ActorID},
		{"on_behalf_of_id", q.OnBehalfOfID}, {"resource_type", q.ResourceType}, {"resource_id", q.ResourceID},
		{"parent_type", q.ParentType}, {"parent_id", q.ParentID}, {"action", q.Action},
		{"outcome", string(q.Outcome)}, {"request_id", q.RequestID}, {"trace_id", q.TraceID},
	} {
		if f.v != "" {
			where = append(where, f.col+" = @"+f.col)
			args[f.col] = f.v
		}
	}
	if !q.Since.IsZero() {
		where = append(where, "occurred_at >= @since")
		args["since"] = s.at(q.Since)
	}
	if !q.Until.IsZero() {
		where = append(where, "occurred_at < @until")
		args["until"] = s.at(q.Until)
	}
	dir, cmp := "DESC", "<"
	if q.Ascending {
		dir, cmp = "ASC", ">"
	}
	if q.Cursor != "" {
		// A row comparison starts the index scan at the cursor.
		where = append(where, "(occurred_at, id) "+cmp+" (@cursor_at, @cursor_id)")
		args["cursor_at"], args["cursor_id"] = s.at(pos.OccurredAt), pos.ID
	}
	sql := `SELECT ` + eventColumns + ` FROM ` + s.events
	if len(where) > 0 {
		sql += ` WHERE ` + strings.Join(where, " AND ")
	}
	sql += ` ORDER BY occurred_at ` + dir + `, id ` + dir + ` LIMIT @limit`
	rows, err := s.db.List[eventRow](ctx, sql, args)
	if err != nil {
		return Page{}, err
	}
	events, err := decodeRows(rows)
	if err != nil {
		return Page{}, err
	}
	return q.Page(events), nil
}

// Chain returns events of stream in Seq order.
func (s *SQL) Chain(ctx context.Context, stream string, after, upTo int64, limit int) ([]Event, error) {
	rows, err := s.db.List[eventRow](ctx, `SELECT `+eventColumns+` FROM `+s.events+`
		WHERE stream = @stream AND seq > @after AND seq <= @up_to ORDER BY seq LIMIT @limit`,
		cask.Args{"stream": stream, "after": after, "up_to": upTo, "limit": limit})
	if err != nil {
		return nil, err
	}
	return decodeRows(rows)
}

// Head returns the head of stream's chain.
func (s *SQL) Head(ctx context.Context, stream string) (Head, error) {
	return s.head(ctx, stream, false)
}

// Purge removes the events of stream that occurred before before, in one
// transaction that holds the stream's head.
func (s *SQL) Purge(ctx context.Context, stream string, before time.Time) (int64, error) {
	var n int64
	err := s.db.Tx(ctx, func(ctx context.Context) error {
		var removedTotal int64
		args := cask.Args{"stream": stream, "before": s.at(before)}
		res, err := s.db.Exec(ctx, `DELETE FROM `+s.events+`
			WHERE stream = @stream AND seq = 0 AND occurred_at < @before`, args)
		if err != nil {
			return err
		}
		removedTotal, _ = res.RowsAffected()
		head, err := s.head(ctx, stream, true)
		if err != nil || head.Seq == head.PurgedSeq {
			if err == nil {
				n = removedTotal
			}
			return err
		}
		// The prefix ends before the first chained event that is kept.
		args["purged"] = head.PurgedSeq
		kept, err := s.db.Get[int64](ctx, `SELECT COALESCE(MIN(seq), 0) FROM `+s.events+`
			WHERE stream = @stream AND seq > @purged AND occurred_at >= @before`, args)
		if err != nil {
			return err
		}
		cut := head.Seq
		if kept > 0 {
			cut = kept - 1
		}
		if cut <= head.PurgedSeq {
			n = removedTotal
			return nil
		}
		args["cut"] = cut
		hash, err := s.db.Get[string](ctx, `SELECT hash FROM `+s.events+` WHERE stream = @stream AND seq = @cut`, args)
		if err != nil {
			return fmt.Errorf("wake: purge %q: anchor %d: %w", stream, cut, err)
		}
		res, err = s.db.Exec(ctx, `DELETE FROM `+s.events+`
			WHERE stream = @stream AND seq > 0 AND seq <= @cut`, args)
		if err != nil {
			return err
		}
		removed, _ := res.RowsAffected()
		removedTotal += removed
		args["hash"] = hash
		_, err = s.db.Exec(ctx, `UPDATE `+s.heads+` SET purged_seq = @cut, purged_hash = @hash
			WHERE stream = @stream`, args)
		if err == nil {
			n = removedTotal
		}
		return err
	})
	if err != nil {
		return 0, err
	}
	return n, err
}

// Streams lists the streams that hold events or have a head.
func (s *SQL) Streams(ctx context.Context) ([]string, error) {
	return s.db.List[string](ctx, `SELECT stream FROM `+s.events+`
		UNION SELECT stream FROM `+s.heads+` ORDER BY stream`)
}

var _ Store = (*SQL)(nil)
