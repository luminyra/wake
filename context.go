package wake

import "context"

// Origin is what a request's middleware knows about every event the
// request records: who is calling, the request and trace IDs, and the
// client. Record fills an event's empty fields from the Origin in its
// context.
type Origin struct {
	Actor     Actor
	RequestID string
	TraceID   string
	Client    Client
}

type originKey struct{}

// WithOrigin returns a context that carries o.
func WithOrigin(ctx context.Context, o Origin) context.Context {
	return context.WithValue(ctx, originKey{}, o)
}

// OriginFrom returns the Origin in ctx, or the zero Origin.
func OriginFrom(ctx context.Context) Origin {
	o, _ := ctx.Value(originKey{}).(Origin)
	return o
}

func (o Origin) fill(e *Event) {
	if e.Actor.Kind == "" && e.Actor.ID == "" {
		e.Actor = o.Actor
	}
	if e.RequestID == "" {
		e.RequestID = o.RequestID
	}
	if e.TraceID == "" {
		e.TraceID = o.TraceID
	}
	if e.Client == (Client{}) {
		e.Client = o.Client
	}
}
