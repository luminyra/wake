package wake

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luminyra/dove"
)

// harness adapts a store to the contract that every Store meets.
type harness struct {
	store Store
	// tx runs fn in a caller's transaction, as a service would.
	tx func(ctx context.Context, fn func(context.Context) error) error
	// raw returns the stored text of every column of every event, to check
	// that no secret reached storage.
	raw func(t *testing.T) string
	// tamper runs SQL that bypasses wake, or edits the memory store.
	tamper func(t *testing.T, change string, stream string, seq int64)
}

// clock is a controllable time source.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

var epoch = time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)

func newRecorder(t *testing.T, h harness, opts Options) (*Recorder, *clock) {
	t.Helper()
	c := &clock{t: epoch}
	if opts.Now == nil {
		opts.Now = c.now
	}
	r, err := New(h.store, opts)
	if err != nil {
		t.Fatal(err)
	}
	return r, c
}

func event(action, id string) Event {
	return Event{Actor: UserActor("u1"), Action: action, Resource: Resource{Type: "doc", ID: id}, Outcome: Success}
}

func mustRecord(t *testing.T, r *Recorder, ctx context.Context, e Event) Event {
	t.Helper()
	out, err := r.Record(ctx, e)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type capture struct {
	mu   sync.Mutex
	msgs []dove.Message
	err  error
}

func (c *capture) Publish(_ context.Context, msgs ...dove.Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	c.msgs = append(c.msgs, msgs...)
	return nil
}

func runContract(t *testing.T, newHarness func(t *testing.T) harness) {
	ctx := context.Background()

	t.Run("RecordFillsAndReadsBack", func(t *testing.T) {
		h := newHarness(t)
		r, _ := newRecorder(t, h, Options{})
		octx := WithOrigin(ctx, Origin{Actor: AgentActor("a1").For(Principal{Kind: User, ID: "u9"}),
			RequestID: "req-1", TraceID: "trace-1", Client: Client{IP: "203.0.113.5", UserAgent: "curl/8"}})
		e := mustRecord(t, r, octx, Event{
			Action: "doc.share", Resource: Resource{Type: "doc", ID: "d1", Parent: Ref{Type: "app", ID: "app1"}},
			Outcome: Pending, Reason: "awaiting approval",
			OccurredAt: epoch.Add(-time.Minute + 123456789*time.Nanosecond),
			Attrs:      map[string]any{"to": []string{"x", "y"}, "count": 3, "ratio": 0.25, "big": int64(1) << 60, "nested": map[string]any{"ok": true, "none": nil}},
		})
		if e.ID == "" || e.Stream != DefaultStream || !e.RecordedAt.Equal(epoch) || e.Seq != 0 || e.Hash != "" {
			t.Fatalf("stored = %+v", e)
		}
		if e.OccurredAt.Nanosecond()%1000 != 0 {
			t.Fatalf("occurred at %v not truncated to microseconds", e.OccurredAt)
		}
		p, err := r.Query(ctx, Query{RequestID: "req-1"})
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Events) != 1 || p.Next != "" {
			t.Fatalf("page = %+v", p)
		}
		got := p.Events[0]
		if fmt.Sprint(got) != fmt.Sprint(e) {
			t.Fatalf("read back\n%+v\nwant\n%+v", got, e)
		}
		if got.Actor.OnBehalfOf.ID != "u9" || got.Client.UserAgent != "curl/8" || got.TraceID != "trace-1" {
			t.Fatalf("origin not applied: %+v", got)
		}
		if fmt.Sprint(got.Attrs["big"]) != "1152921504606846976" {
			t.Fatalf("big number = %v", got.Attrs["big"])
		}
	})

	t.Run("CallerTransaction", func(t *testing.T) {
		h := newHarness(t)
		for _, chain := range []bool{false, true} {
			r, _ := newRecorder(t, h, Options{Chain: chain})
			stream := fmt.Sprint("tx-", chain)
			boom := errors.New("business change failed")
			err := h.tx(ctx, func(ctx context.Context) error {
				mustRecord(t, r, ctx, Event{Stream: stream, Actor: UserActor("u1"), Action: "doc.delete",
					Resource: Resource{Type: "doc", ID: "rolled-back"}, Outcome: Success})
				return boom
			})
			if !errors.Is(err, boom) {
				t.Fatalf("tx = %v", err)
			}
			if p, _ := r.Query(ctx, Query{Stream: stream}); len(p.Events) != 0 {
				t.Fatalf("rolled back event stored: %+v", p.Events)
			}
			if head, _ := h.store.Head(ctx, stream); head.Seq != 0 {
				t.Fatalf("head moved by a rolled back event: %+v", head)
			}
			if err := h.tx(ctx, func(ctx context.Context) error {
				_, err := r.Record(ctx, Event{Stream: stream, Actor: UserActor("u1"), Action: "doc.delete",
					Resource: Resource{Type: "doc", ID: "committed"}, Outcome: Success})
				return err
			}); err != nil {
				t.Fatal(err)
			}
			p, _ := r.Query(ctx, Query{Stream: stream})
			if len(p.Events) != 1 || p.Events[0].Resource.ID != "committed" {
				t.Fatalf("events = %+v", p.Events)
			}
			if chain {
				if p.Events[0].Seq != 1 {
					t.Fatalf("seq = %d, want 1 after a rollback", p.Events[0].Seq)
				}
				if _, err := r.Verify(ctx, stream); err != nil {
					t.Fatal(err)
				}
			}
		}
	})

	t.Run("ExportCommitsWithTheEvent", func(t *testing.T) {
		h := newHarness(t)
		pub := &capture{}
		r, _ := newRecorder(t, h, Options{Export: pub, Chain: true})
		e := mustRecord(t, r, ctx, Event{Stream: "exp", Actor: UserActor("u1"), Action: "doc.create",
			Resource: Resource{Type: "doc", ID: "d1"}, Outcome: Success, Attrs: map[string]any{"password": "hunter2"}})
		if len(pub.msgs) != 1 {
			t.Fatalf("published %d", len(pub.msgs))
		}
		m := pub.msgs[0]
		if m.ID != e.ID || m.Topic != DefaultTopic || m.Key != "exp" || strings.Contains(string(m.Payload), "hunter2") ||
			!strings.Contains(string(m.Payload), e.Hash) || m.Headers[dove.HeaderContentType] != "application/json" {
			t.Fatalf("message = %+v %s", m, m.Payload)
		}
		pub.err = errors.New("outbox down")
		if _, err := r.Record(ctx, Event{Stream: "exp", Actor: UserActor("u1"), Action: "doc.create",
			Resource: Resource{Type: "doc", ID: "d2"}, Outcome: Success}); !errors.Is(err, pub.err) {
			t.Fatalf("record = %v", err)
		}
		if p, _ := r.Query(ctx, Query{Stream: "exp"}); len(p.Events) != 1 {
			t.Fatalf("an event whose export failed was stored: %d", len(p.Events))
		}
		if _, err := r.Verify(ctx, "exp"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("Pagination", func(t *testing.T) {
		h := newHarness(t)
		r, _ := newRecorder(t, h, Options{})
		var stored []Event
		for i := range 11 {
			// Pairs share a time, so the ID breaks ties.
			e := mustRecord(t, r, ctx, Event{Stream: "pages", Actor: UserActor("u1"), Action: "doc.read",
				Resource: Resource{Type: "doc", ID: fmt.Sprint(i)}, Outcome: Success,
				OccurredAt: epoch.Add(time.Duration(i/2) * time.Second)})
			stored = append(stored, e)
		}
		slices.SortFunc(stored, func(a, b Event) int {
			if c := a.OccurredAt.Compare(b.OccurredAt); c != 0 {
				return c
			}
			return strings.Compare(a.ID, b.ID)
		})
		var want []string
		for _, e := range stored {
			want = append(want, e.ID)
		}
		mustRecord(t, r, ctx, Event{Stream: "other", Actor: UserActor("u1"), Action: "doc.read",
			Resource: Resource{Type: "doc", ID: "x"}, Outcome: Success})
		for _, asc := range []bool{true, false} {
			q := Query{Stream: "pages", Limit: 3, Ascending: asc}
			var got []string
			pages := 0
			for {
				p, err := r.Query(ctx, q)
				if err != nil {
					t.Fatal(err)
				}
				pages++
				for _, e := range p.Events {
					got = append(got, e.ID)
				}
				if p.Next == "" {
					break
				}
				q.Cursor = p.Next
			}
			exp := slices.Clone(want)
			if !asc {
				slices.Reverse(exp)
			}
			if !slices.Equal(got, exp) || pages != 4 {
				t.Fatalf("asc=%v pages=%d\n got %v\nwant %v", asc, pages, got, exp)
			}
		}
		p, _ := r.Query(ctx, Query{Stream: "pages", Limit: 2})
		if _, err := h.store.Query(ctx, Query{Stream: "other", Limit: 2, Cursor: p.Next}); !errors.Is(err, ErrBadCursor) {
			t.Fatalf("foreign cursor = %v", err)
		}
		all, _ := r.Query(ctx, Query{})
		if len(all.Events) != 12 {
			t.Fatalf("unfiltered = %d", len(all.Events))
		}
	})

	t.Run("Filters", func(t *testing.T) {
		h := newHarness(t)
		r, c := newRecorder(t, h, Options{})
		base := Event{Stream: "f", Actor: UserActor("u1"), Action: "doc.read", Resource: Resource{Type: "doc", ID: "d1"}, Outcome: Success}
		variants := []func(e *Event){
			func(e *Event) {},
			func(e *Event) { e.Actor = ServiceActor("svc").For(Principal{Kind: User, ID: "u2"}) },
			func(e *Event) { e.Resource = Resource{Type: "key", ID: "k1", Parent: Ref{Type: "app", ID: "a1"}} },
			func(e *Event) { e.Action = "doc.write"; e.Outcome = Denied },
			func(e *Event) { e.RequestID, e.TraceID = "r1", "t1" },
			func(e *Event) { e.Stream = "g"; e.Actor = SystemActor("retention") },
		}
		for _, v := range variants {
			e := base
			v(&e)
			mustRecord(t, r, ctx, e)
			c.add(time.Minute)
		}
		for _, tc := range []struct {
			q    Query
			want int
		}{
			{Query{}, 6},
			{Query{Stream: "f"}, 5},
			{Query{ActorKind: Service}, 1},
			{Query{ActorID: "u1"}, 4},
			{Query{OnBehalfOfID: "u2"}, 1},
			{Query{ResourceType: "doc", ResourceID: "d1"}, 5},
			{Query{ParentType: "app", ParentID: "a1"}, 1},
			{Query{Action: "doc.write"}, 1},
			{Query{Outcome: Denied}, 1},
			{Query{RequestID: "r1"}, 1},
			{Query{TraceID: "t1"}, 1},
			{Query{Since: epoch.Add(2 * time.Minute)}, 4},
			{Query{Until: epoch.Add(2 * time.Minute)}, 2},
			{Query{Since: epoch.Add(time.Minute), Until: epoch.Add(3 * time.Minute)}, 2},
			{Query{ActorID: "nobody"}, 0},
		} {
			p, err := r.Query(ctx, tc.q)
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Events) != tc.want || p.Events == nil {
				t.Errorf("%+v: %d events, want %d", tc.q, len(p.Events), tc.want)
			}
		}
	})

	t.Run("RedactionBeforeStorage", func(t *testing.T) {
		h := newHarness(t)
		r, _ := newRecorder(t, h, Options{Chain: true})
		secret := "sk-proj-abcdefghijklmnopqrstuvwx"
		mustRecord(t, r, ctx, Event{Stream: "red", Actor: UserActor("u1"), Action: "key.create",
			Resource: Resource{Type: "key", ID: "k1"}, Outcome: Failed,
			Reason: "upstream refused api_key=" + secret,
			Client: Client{UserAgent: "tool Bearer abcdefghijklmnop"},
			Attrs: map[string]any{"password": "hunter2", "headers": map[string]any{"Authorization": "Basic Zm9vOmJhcg=="},
				"note": "use " + secret, "token_count": 42, "dsn": "postgres://app:pa55word@db/app"}})
		raw := h.raw(t)
		for _, s := range []string{"hunter2", secret, "Zm9vOmJhcg", "pa55word", "abcdefghijklmnop"} {
			if strings.Contains(raw, s) {
				t.Fatalf("secret %q reached storage:\n%s", s, raw)
			}
		}
		if !strings.Contains(raw, "42") || !strings.Contains(raw, "postgres://app:[REDACTED]@db/app") {
			t.Fatalf("storage lost what is not secret:\n%s", raw)
		}
		if _, err := r.Verify(ctx, "red"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ChainVerifyAndTampering", func(t *testing.T) {
		for _, change := range []string{"reason", "attrs", "delete", "delete-last", "outcome"} {
			t.Run(change, func(t *testing.T) {
				h := newHarness(t)
				r, c := newRecorder(t, h, Options{Chain: true})
				for i := range 5 {
					mustRecord(t, r, ctx, Event{Stream: "chain", Actor: UserActor("u1"), Action: "doc.edit",
						Resource: Resource{Type: "doc", ID: fmt.Sprint(i)}, Outcome: Success,
						Attrs: map[string]any{"i": i, "f": 1.5e300}})
					c.add(time.Second)
				}
				mustRecord(t, r, ctx, Event{Stream: "plain", Actor: UserActor("u1"), Action: "doc.edit",
					Resource: Resource{Type: "doc"}, Outcome: Success})
				rep, err := r.Verify(ctx, "chain")
				if err != nil {
					t.Fatal(err)
				}
				if rep.Checked != 5 || rep.Head.Seq != 5 || len(rep.Head.Hash) != 64 {
					t.Fatalf("report = %+v", rep)
				}
				seq := int64(3)
				if change == "delete-last" {
					seq = 5
				}
				h.tamper(t, change, "chain", seq)
				_, err = r.Verify(ctx, "chain")
				var ce *ChainError
				if !errors.As(err, &ce) || !errors.Is(err, ErrTampered) || ce.Seq != seq || ce.Stream != "chain" {
					t.Fatalf("verify after %s = %v", change, err)
				}
			})
		}
	})

	t.Run("VerifyFindsWhatTheWalkDoesNotReach", func(t *testing.T) {
		for _, c := range []struct {
			change   string
			purge    int   // events purged before the change
			at, want int64 // the seq that change takes, and the one reported
			any      bool  // reported without ChainOnly
		}{
			{"insert", 0, 0, 0, false},
			{"insert", 2, 0, 0, false},
			{"insert", 2, 1, 1, true},
			{"insert", 0, 5, 5, true},
			{"delete-events", 0, 0, 1, true},
			{"delete-events", 2, 0, 3, true},
			{"delete-head", 0, 0, 1, true},
		} {
			t.Run(fmt.Sprintf("%s/%d/%d", c.change, c.purge, c.at), func(t *testing.T) {
				h := newHarness(t)
				r, clk := newRecorder(t, h, Options{Chain: true, ChainOnly: true})
				loose, _ := New(h.store, Options{Chain: true})
				for i := range 3 {
					e := event("doc.edit", fmt.Sprint(i))
					e.Stream = "chain"
					mustRecord(t, r, ctx, e)
					clk.add(time.Hour)
				}
				if n, err := r.Purge(ctx, "chain", epoch.Add(time.Duration(c.purge)*time.Hour)); err != nil || n != int64(c.purge) {
					t.Fatalf("purge = %d, %v", n, err)
				}
				if _, err := r.Verify(ctx, "chain"); err != nil {
					t.Fatal(err)
				}
				h.tamper(t, c.change, "chain", c.at)
				if streams, err := r.Streams(ctx); err != nil || !slices.Equal(streams, []string{"chain"}) {
					t.Fatalf("streams = %v, %v", streams, err)
				}
				_, err := r.Verify(ctx, "chain")
				var ce *ChainError
				if !errors.As(err, &ce) || ce.Seq != c.want || ce.Stream != "chain" {
					t.Fatalf("verify = %v", err)
				}
				if _, err := loose.Verify(ctx, "chain"); errors.Is(err, ErrTampered) != c.any {
					t.Fatalf("verify without ChainOnly = %v", err)
				}
			})
		}
	})

	t.Run("VerifyWhileAppending", func(t *testing.T) {
		h := newHarness(t)
		r, _ := newRecorder(t, h, Options{Chain: true, ChainOnly: true})
		mustRecord(t, r, ctx, event("doc.edit", "first"))
		var wg sync.WaitGroup
		defer wg.Wait()
		wg.Go(func() {
			for i := range 50 {
				if _, err := r.Record(ctx, event("doc.edit", fmt.Sprint(i))); err != nil {
					t.Error(err)
				}
			}
		})
		for range 20 {
			if _, err := r.Verify(ctx, DefaultStream); err != nil {
				t.Error(err)
			}
		}
	})

	t.Run("ConcurrentChainedAppends", func(t *testing.T) {
		h := newHarness(t)
		r, _ := newRecorder(t, h, Options{Chain: true})
		var wg sync.WaitGroup
		errs := make(chan error, 20)
		for i := range 20 {
			wg.Go(func() {
				_, err := r.Record(ctx, Event{Stream: "busy", Actor: UserActor("u1"), Action: "doc.edit",
					Resource: Resource{Type: "doc", ID: fmt.Sprint(i)}, Outcome: Success})
				errs <- err
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		rep, err := r.Verify(ctx, "busy")
		if err != nil || rep.Checked != 20 {
			t.Fatalf("verify = %+v, %v", rep, err)
		}
	})

	t.Run("PurgeKeepsTheChainVerifiable", func(t *testing.T) {
		h := newHarness(t)
		r, c := newRecorder(t, h, Options{Chain: true})
		// Seq 1-6 occur an hour apart, except seq 4, recorded late about
		// an old action.
		for i := range 6 {
			e := event("doc.edit", fmt.Sprint(i))
			e.Stream = "keep"
			if i == 3 {
				e.OccurredAt = epoch.Add(-time.Hour)
			}
			mustRecord(t, r, ctx, e)
			c.add(time.Hour)
		}
		plain, _ := New(h.store, Options{Now: c.now})
		for i := range 3 {
			e := event("doc.view", fmt.Sprint(i))
			e.Stream = "keep"
			e.OccurredAt = epoch.Add(time.Duration(i) * time.Hour)
			mustRecord(t, plain, ctx, e)
		}
		mustRecord(t, r, ctx, Event{Stream: "other", Actor: UserActor("u1"), Action: "doc.edit",
			Resource: Resource{Type: "doc"}, Outcome: Success, OccurredAt: epoch})

		// Before epoch+2h: chained seq 1-2 and plain 0-1. Seq 4 is older
		// but stays behind seq 3.
		n, err := r.Purge(ctx, "keep", epoch.Add(2*time.Hour))
		if err != nil || n != 4 {
			t.Fatalf("purge = %d, %v", n, err)
		}
		head, _ := h.store.Head(ctx, "keep")
		if head.PurgedSeq != 2 || head.Seq != 6 || len(head.PurgedHash) != 64 {
			t.Fatalf("head = %+v", head)
		}
		rep, err := r.Verify(ctx, "keep")
		if err != nil || rep.Checked != 4 {
			t.Fatalf("verify after purge = %+v, %v", rep, err)
		}
		if n, err := r.Purge(ctx, "keep", epoch.Add(2*time.Hour)); err != nil || n != 0 {
			t.Fatalf("second purge = %d, %v", n, err)
		}
		// Retain: keep "other" forever, and 1h30m of "keep" at epoch+6h,
		// leaving seq 6 (epoch+5h).
		n, err = r.Retain(ctx, func(s string) time.Duration {
			if s == "keep" {
				return 90 * time.Minute
			}
			return 0
		})
		if err != nil || n != 4 {
			t.Fatalf("retain = %d, %v", n, err)
		}
		p, _ := r.Query(ctx, Query{Stream: "keep"})
		if len(p.Events) != 1 || p.Events[0].Seq != 6 {
			t.Fatalf("left = %+v", p.Events)
		}
		if rep, err := r.Verify(ctx, "keep"); err != nil || rep.Checked != 1 {
			t.Fatalf("verify = %+v, %v", rep, err)
		}
		// Purging everything leaves an empty, verifiable chain that goes on.
		if n, err := r.Purge(ctx, "keep", epoch.Add(24*time.Hour)); err != nil || n != 1 {
			t.Fatalf("purge all = %d, %v", n, err)
		}
		if rep, err := r.Verify(ctx, "keep"); err != nil || rep.Checked != 0 {
			t.Fatalf("verify empty = %+v, %v", rep, err)
		}
		e := event("doc.edit", "after")
		e.Stream = "keep"
		if e = mustRecord(t, r, ctx, e); e.Seq != 7 {
			t.Fatalf("seq after purge = %d", e.Seq)
		}
		if _, err := r.Verify(ctx, "keep"); err != nil {
			t.Fatal(err)
		}
		streams, _ := r.Streams(ctx)
		if !slices.Equal(streams, []string{"keep", "other"}) {
			t.Fatalf("streams = %v", streams)
		}
	})
}
