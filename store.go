package wake

import (
	"context"
	"time"
)

// Store keeps events. NewSQL and NewMemory return the two that wake
// provides. A Store is append-only: nothing changes an event once stored,
// and only Purge removes events.
//
// Recorder calls a Store with events it has validated, redacted and
// stamped, and with queries it has validated.
type Store interface {
	// Atomic runs fn so that what it appends, and what it stages for
	// export, commits together or not at all. Inside a transaction in ctx
	// it joins that transaction.
	Atomic(ctx context.Context, fn func(context.Context) error) error
	// Append stores e. With chain set it links e after its stream's head
	// with Link, holding the head until the transaction ends, and stores
	// the new head.
	Append(ctx context.Context, e *Event, chain bool) error
	// Query returns the page of events that q selects, in q's order.
	Query(ctx context.Context, q Query) (Page, error)
	// Chain returns up to limit events of stream with after < Seq <= upTo,
	// in Seq order. Unchained events have Seq 0: a range that includes 0
	// returns them.
	Chain(ctx context.Context, stream string, after, upTo int64, limit int) ([]Event, error)
	// Head returns the head of stream's chain, zero if it has none.
	Head(ctx context.Context, stream string) (Head, error)
	// Purge removes the events of stream that occurred before before: the
	// unchained ones, and the longest prefix of the chain whose events all
	// did, whose last event becomes the head's anchor. It returns how
	// many events it removed.
	Purge(ctx context.Context, stream string, before time.Time) (int64, error)
	// Streams lists the streams that hold events or have a head, in order.
	Streams(ctx context.Context) ([]string, error)
}
