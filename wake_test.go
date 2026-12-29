package wake

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/luminyra/veto"
)

func TestRedactorDefaults(t *testing.T) {
	r := DefaultRedactor()
	for key, secret := range map[string]bool{
		"password": true, "X-Api-Key": true, "refresh_token": true, "Set-Cookie": true, "client.secret": true,
		"token_count": false, "max_tokens": false, "user": false, "session": false,
	} {
		if r.SecretKey(key) != secret {
			t.Errorf("SecretKey(%q) = %v", key, !secret)
		}
	}
	for in, want := range map[string]string{
		"Authorization: Bearer abc.def-ghi_jkl":                                "Authorization: [REDACTED:credential]",
		"sent eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl here":                         "sent [REDACTED:jwt] here",
		"key ghp_abcdefghijklmnopqrstuvwxyz0123":                               "key [REDACTED:api_key]",
		"aws AKIAABCDEFGHIJKLMNOP":                                             "aws [REDACTED:api_key]",
		"https://u:p@example.com/x":                                            "https://u:[REDACTED]@example.com/x",
		"?a=1&access_token=xyz&b=2":                                            "?a=1&access_token=[REDACTED]&b=2",
		`{"password": "x"}`:                                                    `{"password":[REDACTED]"}`,
		"-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----": "[REDACTED:private_key]",
		"curl Basic Zm9vOmJhcg==":                                              "curl [REDACTED:credential]",
		"Authorization: Basic dXNlcjpwYXNz":                                    "Authorization: [REDACTED:credential]",
		"a basic understanding of Basic auth":                                  "a basic understanding of Basic auth",
		"plain text, ada@example.com":                                          "plain text, ada@example.com",
	} {
		if got := r.String(in); got != want {
			t.Errorf("String(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRedactorRules(t *testing.T) {
	r, err := NewRedactor(Rules{
		Keys:     []string{"ssn"},
		Paths:    []string{"req.headers.x-tenant", "items.*.price"},
		Allow:    []string{"next_page_token"},
		Patterns: []Pattern{Emails, {Name: "order", Re: regexp.MustCompile(`ORD-\d+`)}},
		MaxValue: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	got := r.Attrs(map[string]any{
		"user_ssn":        "123",
		"next_page_token": "abc",
		"req":             map[string]any{"headers": map[string]any{"x-tenant": "t", "x-other": "o"}},
		"items":           []any{map[string]any{"a": map[string]any{"price": "9"}}, map[string]any{"price": "1"}},
		"email":           "ada@example.com",
		"long":            "abcdefgh",
		"n":               1,
	})
	want := `map[email:a***… items:[map[a:map[price:[REDACTED]]] map[price:1]] long:abcd… n:1 next_page_token:abc req:map[headers:map[x-other:o x-tenant:[REDACTED]]] user_ssn:[REDACTED]]`
	if s := fmt.Sprint(got); s != want {
		t.Fatalf("attrs\n got %s\nwant %s", s, want)
	}
	if got := r.String("ORD-12"); got != "[RED…" {
		t.Fatalf("cut = %q", got)
	}
	one, _ := NewRedactor(Rules{MaxValue: 1, NoDefaults: true})
	if got := one.String("password=x"); got != "…" {
		t.Fatalf("one rune = %q", got)
	}
	none, _ := NewRedactor(Rules{NoDefaults: true, MaxValue: -1})
	if none.SecretKey("password") || none.String("password=x") != "password=x" {
		t.Fatal("NoDefaults kept defaults")
	}
	for _, bad := range []Rules{
		{Keys: []string{"--"}}, {Allow: []string{""}}, {Paths: []string{"a..b"}},
		{Patterns: []Pattern{{Name: "x"}}}, {Patterns: []Pattern{{Re: regexp.MustCompile("x")}}},
	} {
		if _, err := NewRedactor(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("NewRedactor(%+v) = %v", bad, err)
		}
	}
	defer func() {
		if recover() == nil {
			t.Fatal("mustRedactor did not panic")
		}
	}()
	mustRedactor(Rules{Keys: []string{""}})
}

func TestRecordValidates(t *testing.T) {
	r, err := New(NewMemory(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	for name, e := range map[string]Event{
		"no actor":      {Action: "a", Resource: Resource{Type: "t"}, Outcome: Success},
		"bad kind":      {Actor: Actor{Kind: "robot", ID: "r"}, Action: "a", Resource: Resource{Type: "t"}, Outcome: Success},
		"no action":     {Actor: UserActor("u"), Resource: Resource{Type: "t"}, Outcome: Success},
		"no outcome":    {Actor: UserActor("u"), Action: "a", Resource: Resource{Type: "t"}},
		"bad delegate":  {Actor: UserActor("u").For(Principal{ID: "x"}), Action: "a", Resource: Resource{Type: "t"}, Outcome: Success},
		"bad parent":    {Actor: UserActor("u"), Action: "a", Resource: Resource{Type: "t", Parent: Ref{ID: "x"}}, Outcome: Success},
		"long stream":   {Stream: strings.Repeat("s", MaxName+1), Actor: UserActor("u"), Action: "a", Resource: Resource{Type: "t"}, Outcome: Success},
		"control chars": {Actor: UserActor("u"), Action: "a\x00", Resource: Resource{Type: "t"}, Outcome: Success},
	} {
		_, err := r.Record(ctx, e)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
		if _, ok := errors.AsType[*veto.Error](err); ok {
			t.Errorf("%s: a veto error escaped Record, which trans would show to clients", name)
		}
	}
	if _, err := r.Record(ctx, Event{Actor: UserActor("u"), Action: "a", Resource: Resource{Type: "t"}, Outcome: Success,
		Attrs: map[string]any{"c": make(chan int)}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unencodable attrs = %v", err)
	}
	big, _ := NewRedactor(Rules{MaxAttrs: 20})
	rb, _ := New(NewMemory(), Options{Redactor: big})
	if _, err := rb.Record(ctx, Event{Actor: UserActor("u"), Action: "a", Resource: Resource{Type: "t"}, Outcome: Success,
		Attrs: map[string]any{"a": strings.Repeat("x", 30)}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("large attrs = %v", err)
	}
	if _, err := New(NewMemory(), Options{ChainOnly: true}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := New(nil, Options{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil store = %v", err)
	}
}

func TestRecordStreamAndOrigin(t *testing.T) {
	m := NewMemory()
	r, _ := New(m, Options{Stream: func(e *Event) string { return e.Resource.Parent.ID }})
	if r.Store() != m {
		t.Fatal("Store")
	}
	ctx := WithOrigin(t.Context(), Origin{Actor: SystemActor("cron"), RequestID: "r"})
	e, err := r.Record(ctx, Event{Action: "a", Resource: Resource{Type: "t", Parent: Ref{Type: "app", ID: "app7"}}, Outcome: Success,
		Attrs: map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	if e.Stream != "app7" || e.Actor != SystemActor("cron") || e.RequestID != "r" || e.Attrs != nil {
		t.Fatalf("event = %+v", e)
	}
	e, _ = r.Record(ctx, Event{Action: "a", Actor: UserActor("u"), RequestID: "own", Resource: Resource{Type: "t"}, Outcome: Success})
	if e.Stream != DefaultStream || e.Actor.ID != "u" || e.RequestID != "own" {
		t.Fatalf("event = %+v", e)
	}
	if OriginFrom(t.Context()) != (Origin{}) {
		t.Fatal("empty context has an origin")
	}
}

func TestKindsOutcomesAndLogs(t *testing.T) {
	for _, k := range []Kind{User, Agent, Service, System} {
		if !k.Valid() {
			t.Error(k)
		}
	}
	for _, o := range []Outcome{Success, Denied, Failed, Pending} {
		if !o.Valid() {
			t.Error(o)
		}
	}
	if Kind("x").Valid() || Outcome("x").Valid() {
		t.Fatal("invalid accepted")
	}
	a := AgentActor("bot").For(Principal{Kind: User, ID: "u1"})
	if a.Principal() != (Principal{Kind: Agent, ID: "bot"}) {
		t.Fatal(a.Principal())
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	e := Event{ID: "id1", Stream: "s", Seq: 3, Actor: a, Action: "doc.read", Resource: Resource{Type: "doc", ID: "d"},
		Outcome: Success, Reason: "password=hunter2", Attrs: map[string]any{"token": "t0ps3cret"}}
	log.Info("audit", "event", e)
	out := buf.String()
	for _, want := range []string{"event.id=id1", "event.actor=agent:bot", "event.on_behalf_of=user:u1", "event.seq=3", "event.outcome=success"} {
		if !strings.Contains(out, want) {
			t.Errorf("log %q lacks %q", out, want)
		}
	}
	if strings.Contains(out, "hunter2") || strings.Contains(out, "t0ps3cret") {
		t.Fatalf("log leaked a secret: %s", out)
	}
	buf.Reset()
	log.Info("audit", "event", Event{Action: "x"})
	if strings.Contains(buf.String(), "event.id") || strings.Contains(buf.String(), "seq") {
		t.Fatalf("log = %s", buf.String())
	}
}

func TestQueryValidateAndParse(t *testing.T) {
	q, err := ParseQuery(url.Values{
		"stream": {"app1"}, "actor_kind": {"agent"}, "actor": {"a"}, "on_behalf_of": {"u"}, "resource_type": {"doc"},
		"resource_id": {"d"}, "parent_type": {"app"}, "parent_id": {"p"}, "action": {"doc.read"}, "outcome": {"denied"},
		"request_id": {"r"}, "trace_id": {"t"}, "since": {"2026-12-01T00:00:00Z"}, "until": {"2026-12-02T00:00:00+08:00"},
		"limit": {"10"}, "order": {"ASC"},
	})
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseQuery(q.Values())
	if err != nil || back != q {
		t.Fatalf("round trip\n%+v\n%+v\n%v", back, q, err)
	}
	if v := (&Query{}).Values(); len(v) != 0 {
		t.Fatalf("empty query values = %v", v)
	}
	_, err = ParseQuery(url.Values{"since": {"yesterday"}, "until": {"x"}, "limit": {"ten"}, "order": {"up"}})
	ve, ok := errors.AsType[*veto.Error](err)
	if !ok || len(ve.Violations) != 4 {
		t.Fatalf("parse errors = %v", err)
	}
	for _, bad := range []Query{
		{ActorKind: "robot"}, {Outcome: "maybe"}, {Limit: MaxLimit + 1}, {Limit: -1},
		{Since: epoch, Until: epoch}, {Cursor: "!!"}, {ActorID: strings.Repeat("a", MaxID+1)},
	} {
		if _, ok := errors.AsType[*veto.Error](bad.Validate()); !ok {
			t.Errorf("%+v validated", bad)
		}
	}
	if _, err := New(NewMemory(), Options{}); err != nil {
		t.Fatal(err)
	}
	r, _ := New(NewMemory(), Options{})
	if _, err := r.Query(t.Context(), Query{Limit: -5}); err == nil {
		t.Fatal("invalid query ran")
	}
	if (&Query{Limit: 5000}).Size() != MaxLimit || (&Query{}).Size() != DefaultLimit {
		t.Fatal("Size")
	}
}

func TestCursor(t *testing.T) {
	q := Query{Stream: "s"}
	q.Cursor = q.cursor(Position{OccurredAt: epoch, ID: "id"})
	p, err := q.Position()
	if err != nil || !p.OccurredAt.Equal(epoch) || p.ID != "id" {
		t.Fatalf("position = %+v, %v", p, err)
	}
	for _, c := range []string{"short", "!!!", q.cursor(Position{OccurredAt: epoch})} {
		bad := Query{Stream: "s", Cursor: c}
		if _, err := bad.Position(); !errors.Is(err, ErrBadCursor) {
			t.Errorf("cursor %q = %v", c, err)
		}
	}
	other := Query{Stream: "t", Cursor: q.Cursor}
	if _, err := other.Position(); !errors.Is(err, ErrBadCursor) {
		t.Fatal("cursor of another query accepted")
	}
	if _, err := NewMemory().Query(t.Context(), other); !errors.Is(err, ErrBadCursor) {
		t.Fatal("memory accepted a foreign cursor")
	}
}

func TestQueryPage(t *testing.T) {
	q := Query{Stream: "s", Limit: 2}
	events := []Event{
		{ID: "c", OccurredAt: epoch.Add(2 * time.Second)},
		{ID: "b", OccurredAt: epoch.Add(time.Second)},
		{ID: "a", OccurredAt: epoch},
	}
	page := q.Page(events)
	if len(page.Events) != 2 || page.Next == "" {
		t.Fatalf("page = %+v", page)
	}
	q.Cursor = page.Next
	if err := q.Validate(); err != nil {
		t.Fatalf("cursor of Page rejected: %v", err)
	}
	if p, err := q.Position(); err != nil || p.ID != "b" || !p.OccurredAt.Equal(epoch.Add(time.Second)) {
		t.Fatalf("position = %+v, %v", p, err)
	}
	if last := q.Page(events[2:]); len(last.Events) != 1 || last.Next != "" {
		t.Fatalf("last page = %+v", last)
	}
}

func TestChainPrimitives(t *testing.T) {
	e := &Event{Stream: "s", Attrs: map[string]any{"c": make(chan int)}}
	if _, err := Hash("", e); !errors.Is(err, ErrInvalid) {
		t.Fatalf("hash = %v", err)
	}
	if _, err := Link(Head{}, e); err == nil {
		t.Fatal("link of unencodable attrs")
	}
	if err := NewMemory().Append(t.Context(), e, false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("memory append = %v", err)
	}
	if err := NewMemory().Append(t.Context(), e, true); err == nil {
		t.Fatal("memory chained append of unencodable attrs")
	}
	a := &Event{Stream: "s", Action: "x"}
	head, err := Link(Head{}, a)
	if err != nil || head.Seq != 1 || a.PrevHash != "" {
		t.Fatalf("link = %+v %v", head, err)
	}
	c := Checker{Stream: "s"}
	if err := c.End(head); err == nil || !strings.Contains(err.Error(), "missing event") {
		t.Fatalf("end before checking = %v", err)
	}
	bad := *a
	bad.PrevHash = "x"
	if err := c.Check(&bad); err == nil || !strings.Contains(err.Error(), "previous hash") {
		t.Fatalf("prev = %v", err)
	}
	if err := c.Check(a); err != nil {
		t.Fatal(err)
	}
	if err := c.End(Head{Seq: 1, Hash: "other"}); err == nil || !strings.Contains(err.Error(), "head mismatch") {
		t.Fatalf("end = %v", err)
	}
	if err := (&ChainError{Stream: "s", Seq: 2, Problem: "p"}).Error(); err != `wake: hash chain of stream "s" broken at seq 2: p` {
		t.Fatal(err)
	}
}

// failing is a store whose calls fail after some succeed.
type failing struct {
	*Memory
	head, chain, streams, purge error
	purgeN                      int64
	moveAnchor                  bool
}

func (f *failing) Head(ctx context.Context, s string) (Head, error) {
	if f.head != nil {
		return Head{}, f.head
	}
	h, err := f.Memory.Head(ctx, s)
	if f.moveAnchor {
		h.PurgedSeq++
	}
	return h, err
}

func (f *failing) Chain(ctx context.Context, s string, after, upTo int64, limit int) ([]Event, error) {
	if f.chain != nil {
		return nil, f.chain
	}
	return f.Memory.Chain(ctx, s, after, upTo, limit)
}

func (f *failing) Streams(ctx context.Context) ([]string, error) {
	if f.streams != nil {
		return nil, f.streams
	}
	return f.Memory.Streams(ctx)
}

func (f *failing) Purge(ctx context.Context, s string, before time.Time) (int64, error) {
	if f.purge != nil {
		return f.purgeN, f.purge
	}
	return f.Memory.Purge(ctx, s, before)
}

func TestStoreErrors(t *testing.T) {
	boom := errors.New("boom")
	ctx := t.Context()
	f := &failing{Memory: NewMemory()}
	r, _ := New(f, Options{Chain: true})
	mustRecord(t, r, ctx, event("a", "1"))
	f.head = boom
	if _, err := r.Verify(ctx, DefaultStream); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	f.head, f.chain = nil, boom
	if _, err := r.Verify(ctx, DefaultStream); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	f.chain, f.streams = nil, boom
	if _, err := r.Retain(ctx, func(string) time.Duration { return time.Hour }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	f.streams, f.purge = nil, boom
	if _, err := r.Retain(ctx, func(string) time.Duration { return time.Hour }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	// A moving anchor makes Verify retry, then report the break.
	f.purge, f.moveAnchor = nil, true
	if _, err := r.Verify(ctx, DefaultStream); !errors.Is(err, ErrTampered) {
		t.Fatal(err)
	}
}

func TestRetainDoesNotCountFailedPurge(t *testing.T) {
	boom := errors.New("boom")
	f := &failing{Memory: NewMemory(), purge: boom, purgeN: 7}
	r, err := New(f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	mustRecord(t, r, t.Context(), event("doc.edit", "d1"))
	n, err := r.Retain(t.Context(), func(string) time.Duration { return time.Hour })
	if !errors.Is(err, boom) || n != 0 {
		t.Fatalf("retain = %d, %v", n, err)
	}
}

func TestVerifyBatches(t *testing.T) {
	defer func(n int) { verifyBatch = n }(verifyBatch)
	verifyBatch = 2
	r, _ := New(NewMemory(), Options{Chain: true})
	for i := range 5 {
		mustRecord(t, r, t.Context(), event("a", string(rune('a'+i))))
	}
	if rep, err := r.Verify(t.Context(), DefaultStream); err != nil || rep.Checked != 5 {
		t.Fatalf("verify = %+v, %v", rep, err)
	}
}
