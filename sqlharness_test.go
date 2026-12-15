package wake

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"

	"github.com/luminyra/cask"
)

// sqlHarness tests a SQL store in table of db, whose pool runs the raw SQL
// that bypasses wake.
func sqlHarness(t *testing.T, db *cask.DB, table string) harness {
	t.Helper()
	s, err := NewSQL(db, SQLConfig{Table: table})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateTables(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateTables(t.Context()); err != nil {
		t.Fatalf("schema is not idempotent: %v", err)
	}
	pool := db.Pool()
	exec := func(t *testing.T, q string, args ...any) {
		t.Helper()
		if _, err := pool.ExecContext(t.Context(), strings.ReplaceAll(q, "wake_events", table), args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	ph := func(n int) string {
		if s.pg {
			return fmt.Sprintf("$%d", n)
		}
		return "?"
	}
	return harness{
		store: s,
		tx:    db.Tx,
		raw: func(t *testing.T) string {
			rows, err := pool.QueryContext(t.Context(), "SELECT * FROM "+table)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			cols, _ := rows.Columns()
			var b strings.Builder
			for rows.Next() {
				vals := make([]sql.RawBytes, len(cols))
				ptrs := make([]any, len(cols))
				for i := range vals {
					ptrs[i] = &vals[i]
				}
				if err := rows.Scan(ptrs...); err != nil {
					t.Fatal(err)
				}
				for _, v := range vals {
					b.Write(v)
					b.WriteByte('|')
				}
				b.WriteByte('\n')
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			return b.String()
		},
		tamper: func(t *testing.T, change, stream string, seq int64) {
			// An attacker with database access drops the append-only trigger.
			drop := "DROP TRIGGER wake_events_append_only"
			if s.pg {
				drop += " ON wake_events"
			}
			exec(t, drop)
			where := " WHERE stream = " + ph(1) + " AND seq = " + ph(2)
			switch change {
			case "reason":
				exec(t, "UPDATE wake_events SET reason = 'edited'"+where, stream, seq)
			case "attrs":
				exec(t, `UPDATE wake_events SET attrs = '{"f":1.5e+300,"i":99}'`+where, stream, seq)
			case "outcome":
				exec(t, "UPDATE wake_events SET outcome = 'denied'"+where, stream, seq)
			default:
				exec(t, "DELETE FROM wake_events"+where, stream, seq)
			}
		},
	}
}
