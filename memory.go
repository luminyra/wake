package wake

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

// Memory is a Store in memory, for tests and examples. Its Atomic holds
// the store for the duration of fn and undoes fn's appends if fn fails, as
// a transaction would. It is safe for concurrent use.
type Memory struct {
	mu     sync.Mutex
	events []stored
	heads  map[string]Head
}

// stored keeps attributes as canonical JSON, so that events read back are
// independent copies, decoded as a database would return them.
type stored struct {
	Event
	attrs []byte
}

// NewMemory returns an empty Memory store.
func NewMemory() *Memory { return &Memory{heads: map[string]Head{}} }

type memTx struct{}

// lock locks m unless ctx is inside m's Atomic, which holds it already.
func (m *Memory) lock(ctx context.Context) func() {
	if tx, _ := ctx.Value(memTx{}).(*Memory); tx == m {
		return func() {}
	}
	m.mu.Lock()
	return m.mu.Unlock
}

// Atomic runs fn while holding m. If fn fails, the events it appended and
// the heads it moved are restored.
func (m *Memory) Atomic(ctx context.Context, fn func(context.Context) error) error {
	if tx, _ := ctx.Value(memTx{}).(*Memory); tx == m {
		return fn(ctx)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// Append only writes past the saved length and Purge builds a new
	// slice, so the saved slice still holds the events as they were.
	events, heads := m.events[:len(m.events):len(m.events)], maps.Clone(m.heads)
	if err := fn(context.WithValue(ctx, memTx{}, m)); err != nil {
		m.events, m.heads = events, heads
		return err
	}
	return nil
}

// Append stores e.
func (m *Memory) Append(ctx context.Context, e *Event, chain bool) error {
	defer m.lock(ctx)()
	if chain {
		head, err := Link(m.heads[e.Stream], e)
		if err != nil {
			return err
		}
		m.heads[e.Stream] = head
	}
	attrs, err := canonicalAttrs(e.Attrs)
	if err != nil {
		return invalidf("attributes do not encode: %v", err)
	}
	s := stored{Event: *e, attrs: attrs}
	s.Attrs = nil
	m.events = append(m.events, s)
	return nil
}

func (s *stored) event() Event {
	e := s.Event
	e.Attrs, _ = decodeAttrs(s.attrs)
	return e
}

// Query returns the page of events that q selects.
func (m *Memory) Query(ctx context.Context, q Query) (Page, error) {
	pos, err := q.Position()
	if err != nil {
		return Page{}, err
	}
	defer m.lock(ctx)()
	var out []Event
	for i := range m.events {
		e := &m.events[i].Event
		if q.match(e) && (q.Cursor == "" || q.after(e, pos)) {
			out = append(out, m.events[i].event())
		}
	}
	slices.SortFunc(out, func(a, b Event) int {
		c := a.OccurredAt.Compare(b.OccurredAt)
		if c == 0 {
			c = strings.Compare(a.ID, b.ID)
		}
		if !q.Ascending {
			c = -c
		}
		return c
	})
	return q.Page(out[:min(len(out), q.Size()+1)]), nil
}

// Chain returns events of stream in Seq order.
func (m *Memory) Chain(ctx context.Context, stream string, after, upTo int64, limit int) ([]Event, error) {
	defer m.lock(ctx)()
	var out []Event
	for i := range m.events {
		e := &m.events[i]
		if e.Stream == stream && e.Seq > after && e.Seq <= upTo {
			out = append(out, e.event())
		}
	}
	slices.SortFunc(out, func(a, b Event) int { return cmp.Compare(a.Seq, b.Seq) })
	return out[:min(len(out), limit)], nil
}

// Head returns the head of stream's chain.
func (m *Memory) Head(ctx context.Context, stream string) (Head, error) {
	defer m.lock(ctx)()
	return m.heads[stream], nil
}

// Purge removes the events of stream that occurred before before.
func (m *Memory) Purge(ctx context.Context, stream string, before time.Time) (int64, error) {
	defer m.lock(ctx)()
	head, chained := m.heads[stream]
	cut := head.PurgedSeq
	if chained {
		// The chain's prefix ends before its first event that is kept.
		cut = head.Seq
		for i := range m.events {
			e := &m.events[i]
			if e.Stream == stream && e.Seq > head.PurgedSeq && !e.OccurredAt.Before(before) {
				cut = min(cut, e.Seq-1)
			}
		}
	}
	var n int64
	kept := m.events[:0:0]
	for _, e := range m.events {
		if e.Stream == stream && ((e.Seq == 0 && e.OccurredAt.Before(before)) || (e.Seq > 0 && e.Seq <= cut)) {
			if e.Seq == cut && cut > head.PurgedSeq {
				head.PurgedSeq, head.PurgedHash = e.Seq, e.Hash
			}
			n++
			continue
		}
		kept = append(kept, e)
	}
	m.events = kept
	if chained {
		m.heads[stream] = head
	}
	return n, nil
}

// Streams lists the streams that hold events or have a head.
func (m *Memory) Streams(ctx context.Context) ([]string, error) {
	defer m.lock(ctx)()
	seen := map[string]bool{}
	for _, e := range m.events {
		seen[e.Stream] = true
	}
	for s := range m.heads {
		seen[s] = true
	}
	return slices.Sorted(maps.Keys(seen)), nil
}

var _ Store = (*Memory)(nil)
