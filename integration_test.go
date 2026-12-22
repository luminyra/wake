//go:build integration

package wake

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/luminyra/cask"
	"github.com/luminyra/dove/outbox"
)

func openPostgres(t *testing.T) *cask.DB {
	t.Helper()
	dsn := os.Getenv("POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set POSTGRES_DSN or run make integration")
	}
	pool, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	db, err := cask.New(pool, cask.Config{Dialect: cask.Postgres})
	if err != nil {
		t.Fatal(err)
	}
	return db
}

var tables atomic.Int64

func TestIntegrationPostgresContract(t *testing.T) {
	db := openPostgres(t)
	runContract(t, func(t *testing.T) harness {
		return sqlHarness(t, db, fmt.Sprintf("wake_contract_%d", tables.Add(1)))
	})
}

func TestIntegrationPostgresAppendOnly(t *testing.T) {
	db := openPostgres(t)
	table := fmt.Sprintf("wake_append_%d", tables.Add(1))
	h := sqlHarness(t, db, table)
	r, _ := newRecorder(t, h, Options{Chain: true})
	mustRecord(t, r, t.Context(), event("doc.edit", "d1"))
	_, err := db.Exec(t.Context(), "UPDATE "+table+" SET reason = 'x'")
	if err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("update = %v", err)
	}
}

func TestIntegrationPostgresCreateTablesInTx(t *testing.T) {
	testCreateTablesInTx(t, openPostgres(t), fmt.Sprintf("Wake_Tx_%d", tables.Add(1)))
}

func TestIntegrationOutboxExport(t *testing.T) {
	db := openPostgres(t)
	ctx := t.Context()
	prefix := fmt.Sprintf("wake_outbox_%d", tables.Add(1))
	o, err := outbox.New(db.Pool(), outbox.Config{Table: prefix, Dialect: outbox.Postgres})
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range o.Schema() {
		if _, err := db.Pool().ExecContext(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
	h := sqlHarness(t, db, fmt.Sprintf("wake_export_%d", tables.Add(1)))
	r, _ := newRecorder(t, h, Options{Chain: true, Export: o.TxPublisher(db.TxOf), ExportTopic: "audit"})
	staged := func() int {
		n, err := db.Get[int](ctx, "SELECT count(*) FROM "+prefix)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Standalone: Record opens its own transaction for the event and the
	// staged message.
	mustRecord(t, r, ctx, event("doc.create", "d1"))
	boom := errors.New("rolled back")
	err = db.Tx(ctx, func(ctx context.Context) error {
		mustRecord(t, r, ctx, event("doc.create", "d2"))
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if err := db.Tx(ctx, func(ctx context.Context) error {
		_, err := r.Record(ctx, event("doc.create", "d3"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n := staged(); n != 2 {
		t.Fatalf("staged %d messages, want 2", n)
	}
	p, _ := r.Query(ctx, Query{})
	if len(p.Events) != 2 {
		t.Fatalf("stored %d events, want 2", len(p.Events))
	}
	if _, err := r.Verify(ctx, DefaultStream); err != nil {
		t.Fatal(err)
	}
}
