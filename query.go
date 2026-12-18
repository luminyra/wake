package wake

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/luminyra/veto"
)

// Page sizes.
const (
	DefaultLimit = 50
	MaxLimit     = 1000
)

// Query selects events. Empty fields do not filter; set fields must all
// match. Results are ordered by OccurredAt, then ID, newest first unless
// Ascending is set, so the order is total and stable across pages.
//
// A service that exposes Query to its clients must set the fields that
// scope a caller, such as Stream to the caller's app, after decoding the
// request: wake does no authorization.
type Query struct {
	Stream       string
	ActorKind    Kind
	ActorID      string
	OnBehalfOfID string // the principal an actor served
	ResourceType string
	ResourceID   string
	ParentType   string
	ParentID     string
	Action       string
	Outcome      Outcome
	RequestID    string
	TraceID      string
	// Since is inclusive and Until exclusive; zero times do not filter.
	Since, Until time.Time
	// Limit is the page size: zero means DefaultLimit, at most MaxLimit.
	Limit int
	// Cursor continues from Page.Next of the same query. Empty starts at
	// the first page.
	Cursor    string
	Ascending bool
}

// Page is one page of events. Next is empty on the last page.
type Page struct {
	Events []Event `json:"events"`
	Next   string  `json:"next,omitempty"`
}

var cursorRule = veto.NewRule("INVALID_CURSOR", "must be a cursor of this query", func(q *Query) bool {
	_, err := q.Position()
	return err == nil
})

// Validate reports invalid fields as a *veto.Error, which
// github.com/luminyra/trans turns into a 400 response.
func (q *Query) Validate() error {
	return veto.All(
		veto.Field("stream", q.Stream, veto.MaxRunes(MaxName)),
		veto.When(q.ActorKind != "", veto.Field("actor_kind", q.ActorKind, kindRule)),
		veto.Field("actor", q.ActorID, veto.MaxRunes(MaxID)),
		veto.Field("on_behalf_of", q.OnBehalfOfID, veto.MaxRunes(MaxID)),
		veto.Field("resource_type", q.ResourceType, veto.MaxRunes(MaxName)),
		veto.Field("resource_id", q.ResourceID, veto.MaxRunes(MaxID)),
		veto.Field("parent_type", q.ParentType, veto.MaxRunes(MaxName)),
		veto.Field("parent_id", q.ParentID, veto.MaxRunes(MaxID)),
		veto.Field("action", q.Action, veto.MaxRunes(MaxName)),
		veto.When(q.Outcome != "", veto.Field("outcome", q.Outcome, outRule)),
		veto.Field("request_id", q.RequestID, veto.MaxRunes(MaxID)),
		veto.Field("trace_id", q.TraceID, veto.MaxRunes(MaxID)),
		veto.When(!q.Since.IsZero() && !q.Until.IsZero() && !q.Since.Before(q.Until),
			veto.Field("until", q.Until, veto.NewRule("OUT_OF_RANGE", "must be after since", func(time.Time) bool { return false }))),
		veto.Field("limit", q.Limit, veto.Between(0, MaxLimit)),
		veto.When(q.Cursor != "", veto.Field("cursor", q, cursorRule)),
	)
}

// Size returns the page size Limit asks for.
func (q *Query) Size() int {
	if q.Limit <= 0 {
		return DefaultLimit
	}
	return min(q.Limit, MaxLimit)
}

// Position is where a cursor continues: after the event with this time
// and ID, in the query's order.
type Position struct {
	OccurredAt time.Time
	ID         string
}

// fingerprint ties a cursor to the filters and order of its query.
func (q *Query) fingerprint() [8]byte {
	h := sha256.New()
	for _, s := range []string{
		q.Stream, string(q.ActorKind), q.ActorID, q.OnBehalfOfID, q.ResourceType, q.ResourceID,
		q.ParentType, q.ParentID, q.Action, string(q.Outcome), q.RequestID, q.TraceID,
		strconv.FormatInt(q.Since.UnixMicro(), 10), strconv.FormatInt(q.Until.UnixMicro(), 10),
		strconv.FormatBool(q.Ascending),
	} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return [8]byte(h.Sum(nil))
}

// Cursor returns the cursor of the page after the event at p.
func (q *Query) cursor(p Position) string {
	b := make([]byte, 0, 16+len(p.ID))
	fp := q.fingerprint()
	b = append(b, fp[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(stamp(p.OccurredAt).UnixMicro()))
	b = append(b, p.ID...)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Position decodes Cursor. It returns the zero Position for an empty
// cursor and wraps ErrBadCursor for one that does not decode or that
// another query issued.
func (q *Query) Position() (Position, error) {
	if q.Cursor == "" {
		return Position{}, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(q.Cursor)
	if err != nil || len(b) <= 16 || len(b) > 16+MaxID*4 {
		return Position{}, ErrBadCursor
	}
	if fp := q.fingerprint(); string(b[:8]) != string(fp[:]) {
		return Position{}, ErrBadCursor
	}
	micro := int64(binary.BigEndian.Uint64(b[8:16]))
	return Position{OccurredAt: time.UnixMicro(micro).UTC(), ID: string(b[16:])}, nil
}

// Page returns the page of q made of events: the events that match q,
// fetched in q's order from after q's Position, at most Size()+1 of them.
// When there are more than Size, the page keeps Size and its Next is the
// cursor after the last one kept. A Store outside this package calls Page
// to issue cursors that Validate and Position accept.
func (q *Query) Page(events []Event) Page {
	n := q.Size()
	if len(events) <= n {
		return Page{Events: events}
	}
	events = events[:n]
	last := events[n-1]
	return Page{Events: events, Next: q.cursor(Position{OccurredAt: last.OccurredAt, ID: last.ID})}
}

var timeRule veto.Rule[string] = veto.NewRule("INVALID_FORMAT", "must be an RFC 3339 time", func(s string) bool {
	_, err := time.Parse(time.RFC3339Nano, s)
	return err == nil
})

var limitRule veto.Rule[string] = veto.NewRule("INVALID_FORMAT", "must be a whole number", func(s string) bool {
	_, err := strconv.Atoi(s)
	return err == nil
})

var orderRule = veto.OneOf("", "asc", "desc")

// ParseQuery reads a Query from URL query parameters: stream, actor_kind,
// actor, on_behalf_of, resource_type, resource_id, parent_type, parent_id,
// action, outcome, request_id, trace_id, since and until (RFC 3339), limit,
// cursor and order ("asc" or "desc"). It validates the result and reports
// every problem as one *veto.Error. Unknown parameters are ignored.
func ParseQuery(v url.Values) (Query, error) {
	q := Query{
		Stream: v.Get("stream"), ActorKind: Kind(v.Get("actor_kind")), ActorID: v.Get("actor"),
		OnBehalfOfID: v.Get("on_behalf_of"), ResourceType: v.Get("resource_type"), ResourceID: v.Get("resource_id"),
		ParentType: v.Get("parent_type"), ParentID: v.Get("parent_id"), Action: v.Get("action"),
		Outcome: Outcome(v.Get("outcome")), RequestID: v.Get("request_id"), TraceID: v.Get("trace_id"),
		Cursor: v.Get("cursor"), Ascending: strings.EqualFold(v.Get("order"), "asc"),
	}
	since, until, limit, order := v.Get("since"), v.Get("until"), v.Get("limit"), strings.ToLower(v.Get("order"))
	if err := veto.All(
		veto.When(since != "", veto.Field("since", since, timeRule)),
		veto.When(until != "", veto.Field("until", until, timeRule)),
		veto.When(limit != "", veto.Field("limit", limit, limitRule)),
		veto.Field("order", order, orderRule),
	); err != nil {
		return Query{}, err
	}
	if since != "" {
		t, _ := time.Parse(time.RFC3339Nano, since)
		q.Since = t.UTC()
	}
	if until != "" {
		t, _ := time.Parse(time.RFC3339Nano, until)
		q.Until = t.UTC()
	}
	q.Limit, _ = strconv.Atoi(limit)
	return q, q.Validate()
}

// Values encodes q as URL query parameters that ParseQuery reads back,
// such as for a link to the next page.
func (q *Query) Values() url.Values {
	v := url.Values{}
	set := func(k, s string) {
		if s != "" {
			v.Set(k, s)
		}
	}
	set("stream", q.Stream)
	set("actor_kind", string(q.ActorKind))
	set("actor", q.ActorID)
	set("on_behalf_of", q.OnBehalfOfID)
	set("resource_type", q.ResourceType)
	set("resource_id", q.ResourceID)
	set("parent_type", q.ParentType)
	set("parent_id", q.ParentID)
	set("action", q.Action)
	set("outcome", string(q.Outcome))
	set("request_id", q.RequestID)
	set("trace_id", q.TraceID)
	if !q.Since.IsZero() {
		v.Set("since", q.Since.UTC().Format(time.RFC3339Nano))
	}
	if !q.Until.IsZero() {
		v.Set("until", q.Until.UTC().Format(time.RFC3339Nano))
	}
	if q.Limit != 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	set("cursor", q.Cursor)
	if q.Ascending {
		v.Set("order", "asc")
	}
	return v
}

// match reports whether e passes the filters of q, for stores that filter
// in Go.
func (q *Query) match(e *Event) bool {
	eq := func(want, got string) bool { return want == "" || want == got }
	return eq(q.Stream, e.Stream) && eq(string(q.ActorKind), string(e.Actor.Kind)) && eq(q.ActorID, e.Actor.ID) &&
		eq(q.OnBehalfOfID, e.Actor.OnBehalfOf.ID) && eq(q.ResourceType, e.Resource.Type) &&
		eq(q.ResourceID, e.Resource.ID) && eq(q.ParentType, e.Resource.Parent.Type) &&
		eq(q.ParentID, e.Resource.Parent.ID) && eq(q.Action, e.Action) && eq(string(q.Outcome), string(e.Outcome)) &&
		eq(q.RequestID, e.RequestID) && eq(q.TraceID, e.TraceID) &&
		(q.Since.IsZero() || !e.OccurredAt.Before(q.Since)) && (q.Until.IsZero() || e.OccurredAt.Before(q.Until))
}

// after reports whether e comes after p in q's order.
func (q *Query) after(e *Event, p Position) bool {
	c := e.OccurredAt.Compare(p.OccurredAt)
	if c == 0 {
		c = strings.Compare(e.ID, p.ID)
	}
	if q.Ascending {
		return c > 0
	}
	return c < 0
}
