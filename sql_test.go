package wake

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luminyra/cask"
	_ "modernc.org/sqlite"
)

func openSQLite(t *testing.T) *cask.DB {
	t.Helper()
	pool, err := sql.Open("sqlite", "file:"+filepath.Join(t.TempDir(), "wake.db")+"?_pragma=busy_timeout(5000)&_time_format=sqlite")
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(1)
	t.Cleanup(func() { pool.Close() })
	db, err := cask.New(pool, cask.Config{Dialect: cask.SQLite})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestSQLiteContract(t *testing.T) {
	runContract(t, func(t *testing.T) harness { return sqlHarness(t, openSQLite(t), "audit") })
}

func TestSQLAppendOnly(t *testing.T) {
	db := openSQLite(t)
	h := sqlHarness(t, db, "wake_events")
	r, _ := newRecorder(t, h, Options{})
	mustRecord(t, r, t.Context(), event("doc.edit", "d1"))
	_, err := db.Exec(t.Context(), "UPDATE wake_events SET reason = 'x'")
	if err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("update = %v", err)
	}
}

func TestSQLPurgeReturnsZeroWhenTransactionRollsBack(t *testing.T) {
	db := openSQLite(t)
	s, err := NewSQL(db, SQLConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateTables(t.Context()); err != nil {
		t.Fatal(err)
	}
	r, err := New(s, Options{Chain: true, Now: func() time.Time { return epoch }})
	if err != nil {
		t.Fatal(err)
	}
	mustRecord(t, r, t.Context(), Event{
		Stream: "rollback", Actor: UserActor("u1"), Action: "doc.edit",
		Resource: Resource{Type: "doc", ID: "chained"}, Outcome: Success,
		OccurredAt: epoch,
	})
	plain, err := New(s, Options{Now: func() time.Time { return epoch }})
	if err != nil {
		t.Fatal(err)
	}
	mustRecord(t, plain, t.Context(), Event{
		Stream: "rollback", Actor: UserActor("u1"), Action: "doc.edit",
		Resource: Resource{Type: "doc", ID: "plain"}, Outcome: Success,
		OccurredAt: epoch,
	})
	if _, err := db.Exec(t.Context(), `CREATE TRIGGER reject_purge BEFORE UPDATE ON wake_events_heads
		BEGIN SELECT RAISE(ABORT, 'reject purge'); END`); err != nil {
		t.Fatal(err)
	}
	n, err := s.Purge(t.Context(), "rollback", epoch.Add(time.Hour))
	if err == nil || n != 0 {
		t.Fatalf("purge = %d, %v", n, err)
	}
	p, err := s.Query(t.Context(), Query{Stream: "rollback", Ascending: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Events) != 2 {
		t.Fatalf("events after rollback = %d", len(p.Events))
	}
}

func TestNewSQLChecks(t *testing.T) {
	db := openSQLite(t)
	if _, err := NewSQL(nil, SQLConfig{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil db = %v", err)
	}
	for _, table := range []string{"bad-name", "1events", "app.events", strings.Repeat("a", 42)} {
		if _, err := NewSQL(db, SQLConfig{Table: table}); !errors.Is(err, ErrInvalid) {
			t.Errorf("table %q = %v", table, err)
		}
	}
	for _, table := range []string{"Audit_Events", strings.Repeat("a", 41)} {
		if _, err := NewSQL(db, SQLConfig{Table: table}); err != nil {
			t.Errorf("table %q = %v", table, err)
		}
	}
	my, err := cask.New(db.Pool(), cask.Config{Dialect: cask.MySQL(func(error) cask.Class { return cask.Other })})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSQL(my, SQLConfig{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("mysql = %v", err)
	}
	s, err := NewSQL(db, SQLConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(s.Schema(), "\n"); !strings.Contains(got, "wake_events_heads") || strings.Contains(got, "timestamptz") {
		t.Fatalf("sqlite schema = %s", got)
	}
	pg, err := cask.New(db.Pool(), cask.Config{Dialect: cask.Postgres})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := NewSQL(pg, SQLConfig{Table: "audit_log"})
	got := strings.Join(p.Schema(), "\n")
	if !strings.Contains(got, "CREATE TABLE IF NOT EXISTS audit_log_heads") || !strings.Contains(got, "audit_log_append_only") ||
		strings.Contains(got, "wake_events") || !strings.Contains(got, "timestamptz") {
		t.Fatalf("postgres schema = %s", got)
	}
	// CreateTables reports a failing statement.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.CreateTables(ctx); err == nil {
		t.Fatal("CreateTables on a cancelled context succeeded")
	}
}

// CreateTables joins the transaction in its context.
func testCreateTablesInTx(t *testing.T, db *cask.DB, table string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s, err := NewSQL(db, SQLConfig{Table: table})
	if err != nil {
		t.Fatal(err)
	}
	abort := errors.New("abort")
	err = db.Tx(ctx, func(ctx context.Context) error {
		if err := s.CreateTables(ctx); err != nil {
			return err
		}
		if _, err := s.Query(ctx, Query{}); err != nil {
			return err
		}
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatalf("create tables in a transaction: %v", err)
	}
	if _, err := s.Query(ctx, Query{}); err == nil {
		t.Fatal("the tables outlived the transaction that created them")
	}
}

func TestSQLiteCreateTablesInTx(t *testing.T) {
	testCreateTablesInTx(t, openSQLite(t), "wake_events")
}

func TestSQLScanners(t *testing.T) {
	var x text
	if err := x.Scan([16]byte{1}); err != nil || x != "01000000-0000-0000-0000-000000000000" {
		t.Fatalf("uuid = %q, %v", x, err)
	}
	if err := x.Scan(1); err == nil {
		t.Fatal("int scanned into text")
	}
	var m moment
	if err := m.Scan([]byte("2026-12-15T09:00:00.000001Z")); err != nil {
		t.Fatal(err)
	}
	if err := m.Scan("nope"); err == nil {
		t.Fatal("bad time scanned")
	}
	if err := m.Scan(1); err == nil {
		t.Fatal("int scanned into time")
	}
	row := eventRow{Attrs: "{"}
	if _, err := row.event(); err == nil {
		t.Fatal("bad attrs decoded")
	}
}

func TestSQLErrors(t *testing.T) {
	db := openSQLite(t)
	s, err := NewSQL(db, SQLConfig{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	// Without tables every statement fails.
	e := event("a", "1")
	e.Stream, e.ID = "s", "id"
	if err := s.Append(ctx, &e, false); err == nil {
		t.Fatal("unchained append without a table")
	}
	if err := s.Append(ctx, &e, true); err == nil {
		t.Fatal("chained append without a table")
	}
	if _, err := s.Query(ctx, Query{}); err == nil {
		t.Fatal("query without a table")
	}
	if _, err := s.Query(ctx, Query{Cursor: "x"}); !errors.Is(err, ErrBadCursor) {
		t.Fatal(err)
	}
	forged := Query{}
	forged.Cursor = forged.cursor(Position{OccurredAt: epoch, ID: "not-a-uuid"})
	if _, err := s.Query(ctx, forged); !errors.Is(err, ErrBadCursor) {
		t.Fatalf("forged cursor: %v", err)
	}
	if _, err := s.Chain(ctx, "s", 0, 1, 1); err == nil {
		t.Fatal("chain without a table")
	}
	if _, err := s.Purge(ctx, "s", epoch); err == nil {
		t.Fatal("purge without a table")
	}
	if err := s.CreateTables(ctx); err != nil {
		t.Fatal(err)
	}
	bad := e
	bad.Attrs = map[string]any{"c": make(chan int)}
	if err := s.Append(ctx, &bad, false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unencodable attrs = %v", err)
	}
	if err := s.Append(ctx, &bad, true); err == nil {
		t.Fatal("chained unencodable attrs")
	}
	// Rows that wake did not write fail to decode.
	if _, err := db.Pool().ExecContext(ctx, `INSERT INTO wake_events (id, stream, seq, occurred_at, recorded_at,
		actor_kind, actor_id, action, resource_type, outcome, attrs) VALUES
		('x', 's', 1, '2026-12-15T09:00:00.000000Z', '2026-12-15T09:00:00.000000Z', 'user', 'u', 'a', 't', 'success', '[')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Query(ctx, Query{}); err == nil {
		t.Fatal("bad attrs decoded")
	}
	if _, err := s.Chain(ctx, "s", 0, 1, 1); err == nil {
		t.Fatal("bad attrs decoded")
	}
	// The head says seq 1 is there to anchor on, but the row is gone.
	if _, err := db.Pool().ExecContext(ctx, `INSERT INTO wake_events_heads (stream, seq, hash) VALUES ('gone', 1, 'h')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Purge(ctx, "gone", epoch); err == nil || !strings.Contains(err.Error(), "anchor") {
		t.Fatalf("purge without anchor row = %v", err)
	}
	// PostgreSQL binds times as timestamps and locks heads.
	pg, _ := cask.New(db.Pool(), cask.Config{Dialect: cask.Postgres})
	p, _ := NewSQL(pg, SQLConfig{})
	if _, ok := p.at(epoch).(time.Time); !ok || p.forUpdate() != " FOR UPDATE" {
		t.Fatal("postgres binding")
	}
}
