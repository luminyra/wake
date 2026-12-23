package wake

import (
	"context"
	"encoding/json"
	"math"
	"time"
	"uuid"

	"github.com/luminyra/dove"
)

// DefaultStream is the stream of events recorded without one when
// Options.Stream is nil.
const DefaultStream = "default"

// DefaultTopic is the topic of exported events when Options.ExportTopic is
// empty.
const DefaultTopic = "wake.events"

// Options configure a Recorder.
type Options struct {
	// Redactor removes secrets before events are stored and exported. Nil
	// uses DefaultRedactor, which cannot be turned off by leaving a field
	// empty: build a Redactor with Rules.NoDefaults for that.
	Redactor *Redactor
	// Chain links the events of each stream in a hash chain that Verify
	// checks. Appends to one stream then wait for each other until the
	// transaction that holds the stream's head ends.
	Chain bool
	// ChainOnly says that every event of the store is chained: Verify then
	// reports an unchained event as a break, since only a writer that
	// bypasses wake adds one. Leave it unset while a store holds events
	// from before Chain was set, or from a Recorder without it. It needs
	// Chain.
	ChainOnly bool
	// Stream names the stream of an event recorded without one, such as
	// from its resource's parent. Nil, or an empty result, uses
	// DefaultStream.
	Stream func(*Event) string
	// Export, when set, receives each recorded event in the same atomic
	// step as the store, as JSON under ExportTopic, keyed by stream, with
	// the event's ID as the message ID. Pass an outbox publisher that
	// stages in the store's transaction, such as
	// outbox.TxPublisher(db.TxOf) from github.com/luminyra/dove/outbox, so
	// that an event is exported if and only if it commits.
	Export dove.Publisher
	// ExportTopic defaults to DefaultTopic.
	ExportTopic string
	// Now returns the current time. Nil uses time.Now.
	Now func() time.Time
}

// Recorder validates, redacts and stores events, and reads, verifies and
// purges them. It is safe for concurrent use.
type Recorder struct {
	store Store
	opts  Options
}

// New returns a Recorder that keeps events in store.
func New(store Store, opts Options) (*Recorder, error) {
	if store == nil {
		return nil, invalidf("nil store")
	}
	if opts.ChainOnly && !opts.Chain {
		return nil, invalidf("ChainOnly without Chain")
	}
	if opts.Redactor == nil {
		opts.Redactor = defaultRedactor
	}
	if opts.ExportTopic == "" {
		opts.ExportTopic = DefaultTopic
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Recorder{store: store, opts: opts}, nil
}

// Store returns the recorder's store.
func (r *Recorder) Store() Store { return r.store }

// Record stores e and returns it as stored. It fills e's empty actor,
// request and trace IDs and client from the context's Origin, its stream
// and occurrence time, assigns its ID and recording time and, with
// Options.Chain, links it into its stream's chain. It then redacts the
// reason and attributes and stores the event, exporting it with
// Options.Export in the same atomic step.
//
// Inside a transaction in ctx, such as one from the store's cask.DB, the
// event commits or rolls back with the transaction. An invalid event fails
// with ErrInvalid; the message names the fields, never their values.
func (r *Recorder) Record(ctx context.Context, e Event) (Event, error) {
	OriginFrom(ctx).fill(&e)
	if e.Stream == "" && r.opts.Stream != nil {
		e.Stream = r.opts.Stream(&e)
	}
	if e.Stream == "" {
		e.Stream = DefaultStream
	}
	now := stamp(r.opts.Now())
	if e.OccurredAt.IsZero() {
		e.OccurredAt = now
	}
	e.OccurredAt, e.RecordedAt = stamp(e.OccurredAt), now
	e.ID = uuid.NewV7().String()
	e.Seq, e.PrevHash, e.Hash = 0, "", ""
	if err := e.Validate(); err != nil {
		return Event{}, invalidf("event: %v", err)
	}
	if err := r.redact(&e); err != nil {
		return Event{}, err
	}
	err := r.store.Atomic(ctx, func(ctx context.Context) error {
		if err := r.store.Append(ctx, &e, r.opts.Chain); err != nil {
			return err
		}
		if r.opts.Export == nil {
			return nil
		}
		payload, err := json.Marshal(e)
		if err != nil {
			return err
		}
		return r.opts.Export.Publish(ctx, dove.Message{
			ID: e.ID, Topic: r.opts.ExportTopic, Key: e.Stream, Payload: payload, Time: e.RecordedAt,
			Headers: map[string]string{dove.HeaderContentType: "application/json"},
		})
	})
	if err != nil {
		return Event{}, err
	}
	return e, nil
}

func (r *Recorder) redact(e *Event) error {
	red := r.opts.Redactor
	e.Reason = red.cut(red.scrub(e.Reason), MaxReason)
	e.Client.IP = red.cut(e.Client.IP, MaxClient)
	e.Client.UserAgent = red.cut(red.scrub(e.Client.UserAgent), MaxClient)
	if len(e.Attrs) == 0 {
		e.Attrs = nil
		return nil
	}
	raw, err := json.Marshal(e.Attrs)
	if err != nil {
		return invalidf("attributes do not encode as JSON: %v", err)
	}
	// A map encodes as an object, and the decoded tree of an object
	// encodes again, with sorted keys, as canonical JSON.
	attrs, _ := decodeAttrs(raw)
	b, _ := json.Marshal(red.Attrs(attrs))
	if red.maxAttrs >= 0 && len(b) > red.maxAttrs {
		return invalidf("attributes take %d bytes after redaction, more than %d", len(b), red.maxAttrs)
	}
	e.Attrs, _ = decodeAttrs(b)
	return nil
}

// Query returns the page of events that q selects. An invalid q fails
// with its *veto.Error.
func (r *Recorder) Query(ctx context.Context, q Query) (Page, error) {
	if err := q.Validate(); err != nil {
		return Page{}, err
	}
	p, err := r.store.Query(ctx, q)
	if p.Events == nil && err == nil {
		p.Events = []Event{}
	}
	return p, err
}

// Report is the result of a successful Verify.
type Report struct {
	Stream string
	// Checked is the number of events verified.
	Checked int64
	// Head is the head the events lead to. Keep a copy of it outside the
	// database, such as in another system or a signed log, to detect a
	// rewrite of the whole chain.
	Head Head
}

// verifyBatch is the number of events Verify reads at a time.
var verifyBatch = 500

// Verify checks the hash chain of stream from its anchor to its head: that
// no event is missing, and that every event's hash covers its fields and
// the previous hash, and that no event sits outside the two. Unchained
// events are ignored, or a break with Options.ChainOnly, and the hashes of
// events appended after Verify read the head are not checked. A break fails
// with a *ChainError, which wraps ErrTampered.
func (r *Recorder) Verify(ctx context.Context, stream string) (Report, error) {
	for attempt := 0; ; attempt++ {
		rep, retry, err := r.verify(ctx, stream)
		if !retry || attempt == 2 {
			return rep, err
		}
	}
}

func (r *Recorder) verify(ctx context.Context, stream string) (Report, bool, error) {
	head, err := r.store.Head(ctx, stream)
	if err != nil {
		return Report{}, false, err
	}
	c := Checker{Stream: stream, Seq: head.PurgedSeq, Hash: head.PurgedHash}
	var checked int64
	for {
		events, err := r.store.Chain(ctx, stream, c.Seq, head.Seq, verifyBatch)
		if err != nil {
			return Report{}, false, err
		}
		for i := range events {
			if err := c.Check(&events[i]); err != nil {
				// A concurrent Purge may have moved the anchor since Head.
				if checked == 0 {
					if now, herr := r.store.Head(ctx, stream); herr == nil && now.PurgedSeq != head.PurgedSeq {
						return Report{}, true, err
					}
				}
				return Report{}, false, err
			}
			checked++
		}
		if len(events) < verifyBatch {
			break
		}
	}
	if err := c.End(head); err != nil {
		return Report{}, false, err
	}
	if err := r.stray(ctx, stream, head); err != nil {
		return Report{}, false, err
	}
	return Report{Stream: stream, Checked: checked, Head: head}, false, nil
}

// stray looks for events of stream that the walk from head's anchor to head
// does not reach, but that a query returns all the same.
func (r *Recorder) stray(ctx context.Context, stream string, head Head) error {
	first := func(after, upTo int64) (*Event, error) {
		if after >= upTo {
			return nil, nil
		}
		events, err := r.store.Chain(ctx, stream, after, upTo, 1)
		if err != nil || len(events) == 0 {
			return nil, err
		}
		return &events[0], nil
	}
	if r.opts.ChainOnly {
		if e, err := first(math.MinInt64, 0); err != nil {
			return err
		} else if e != nil {
			return &ChainError{Stream: stream, Seq: e.Seq, Problem: "unchained event"}
		}
	}
	// Purge removes everything up to the anchor it sets.
	if e, err := first(0, head.PurgedSeq); err != nil {
		return err
	} else if e != nil {
		return &ChainError{Stream: stream, Seq: e.Seq, Problem: "event before the anchor"}
	}
	e, err := first(head.Seq, math.MaxInt64)
	if err != nil || e == nil {
		return err
	}
	// An event commits together with its head, so the head read after it
	// covers it, unless it was not appended.
	now, err := r.store.Head(ctx, stream)
	if err != nil {
		return err
	}
	if e.Seq > now.Seq {
		return &ChainError{Stream: stream, Seq: e.Seq, Problem: "event after the head"}
	}
	return nil
}

// Purge removes the events of stream that occurred before before and
// returns how many it removed. In a chained stream it removes only a
// prefix of the chain, so an event that occurred before before stays
// while an earlier event in the chain is kept, and the last event it
// removes becomes the anchor from which Verify starts.
func (r *Recorder) Purge(ctx context.Context, stream string, before time.Time) (int64, error) {
	return r.store.Purge(ctx, stream, stamp(before))
}

// Retain purges every stream of the events older than keep returns for
// it, and returns how many it removed. A zero or negative duration keeps
// the stream's events. Run it from a scheduled job, such as with
// github.com/luminyra/tick.
func (r *Recorder) Retain(ctx context.Context, keep func(stream string) time.Duration) (int64, error) {
	streams, err := r.store.Streams(ctx)
	if err != nil {
		return 0, err
	}
	now := r.opts.Now()
	var total int64
	for _, s := range streams {
		d := keep(s)
		if d <= 0 {
			continue
		}
		n, err := r.Purge(ctx, s, now.Add(-d))
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// Streams lists the streams that hold events or a chain, in order: also a
// chain whose events were all purged, or deleted by someone who bypassed
// wake, which Verify tells apart.
func (r *Recorder) Streams(ctx context.Context) ([]string, error) {
	return r.store.Streams(ctx)
}
