package wake

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func memoryHarness(t *testing.T) harness {
	m := NewMemory()
	return harness{
		store: m,
		tx:    m.Atomic,
		raw: func(t *testing.T) string {
			m.mu.Lock()
			defer m.mu.Unlock()
			var b strings.Builder
			for _, e := range m.events {
				fmt.Fprintf(&b, "%+v %s\n", e.Event, e.attrs)
			}
			return b.String()
		},
		tamper: func(t *testing.T, change, stream string, seq int64) {
			m.mu.Lock()
			defer m.mu.Unlock()
			i := slices.IndexFunc(m.events, func(e stored) bool { return e.Stream == stream && e.Seq == seq })
			switch change {
			case "insert":
				e := m.events[slices.IndexFunc(m.events, func(e stored) bool { return e.Stream == stream })]
				e.ID, e.Seq, e.PrevHash, e.Hash = "forged", seq, "", ""
				m.events = append(m.events, e)
			case "delete-events":
				m.events = slices.DeleteFunc(m.events, func(e stored) bool { return e.Stream == stream })
			case "delete-head":
				delete(m.heads, stream)
			case "reason":
				m.events[i].Reason = "edited"
			case "attrs":
				m.events[i].attrs = []byte(`{"f":1.5e+300,"i":99}`)
			case "outcome":
				m.events[i].Outcome = Denied
			default:
				m.events = slices.Delete(m.events, i, i+1)
			}
		},
	}
}

func TestMemoryContract(t *testing.T) { runContract(t, memoryHarness) }

func TestMemoryAtomicRollsBackPurge(t *testing.T) {
	ctx := t.Context()
	m := NewMemory()
	for i := range 3 {
		e := event("a", fmt.Sprint(i))
		e.Stream, e.ID, e.OccurredAt = "s", fmt.Sprint(i), epoch.Add(time.Duration(i)*time.Hour)
		if err := m.Append(ctx, &e, true); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := m.Head(ctx, "s")
	fail := errors.New("fail")
	err := m.Atomic(ctx, func(ctx context.Context) error {
		if n, err := m.Purge(ctx, "s", epoch.Add(2*time.Hour)); err != nil || n != 2 {
			t.Fatalf("Purge = %d, %v", n, err)
		}
		e := event("a", "3")
		e.Stream, e.ID, e.OccurredAt = "s", "3", epoch.Add(3*time.Hour)
		if err := m.Append(ctx, &e, true); err != nil {
			t.Fatal(err)
		}
		return fail
	})
	if !errors.Is(err, fail) {
		t.Fatal(err)
	}
	if len(m.events) != 3 {
		t.Fatalf("%d events after rollback, want 3", len(m.events))
	}
	for i, e := range m.events {
		if e.ID != fmt.Sprint(i) || e.Seq != int64(i+1) {
			t.Fatalf("event %d = %s seq %d", i, e.ID, e.Seq)
		}
	}
	if head, _ := m.Head(ctx, "s"); head != before {
		t.Fatalf("head = %+v, want %+v", head, before)
	}
}
