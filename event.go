package wake

import (
	"log/slog"
	"time"

	"github.com/luminyra/veto"
)

// Kind says what sort of principal acted.
type Kind string

const (
	// User is a person signed in to an application.
	User Kind = "user"
	// Agent is an automated actor working for a person or an organization,
	// such as an AI agent. Set Actor.OnBehalfOf to the principal it serves.
	Agent Kind = "agent"
	// Service is another program calling with its own credentials, such as
	// a backend with an API key.
	Service Kind = "service"
	// System is the application itself, such as a scheduled cleanup or a
	// reaction to an event.
	System Kind = "system"
)

// Valid reports whether k is one of the four kinds.
func (k Kind) Valid() bool {
	switch k {
	case User, Agent, Service, System:
		return true
	}
	return false
}

// Principal names who acted or on whose behalf.
type Principal struct {
	Kind Kind   `json:"kind"`
	ID   string `json:"id"`
}

// Actor is the principal that performed an action, and, for delegation, the
// principal it acted for: an agent working for a user, or an operator
// impersonating one.
type Actor struct {
	Kind Kind   `json:"kind"`
	ID   string `json:"id"`
	// OnBehalfOf is the principal the actor served; zero when it acted for
	// itself.
	OnBehalfOf Principal `json:"on_behalf_of,omitzero"`
}

// UserActor returns the actor of user id.
func UserActor(id string) Actor { return Actor{Kind: User, ID: id} }

// AgentActor returns the actor of agent id.
func AgentActor(id string) Actor { return Actor{Kind: Agent, ID: id} }

// ServiceActor returns the actor of service id.
func ServiceActor(id string) Actor { return Actor{Kind: Service, ID: id} }

// SystemActor returns the actor of a part of the application, such as
// "retention" or "billing-sync".
func SystemActor(id string) Actor { return Actor{Kind: System, ID: id} }

// For returns a copy of a that acts on behalf of p.
func (a Actor) For(p Principal) Actor {
	a.OnBehalfOf = p
	return a
}

// Principal returns the actor without its delegation.
func (a Actor) Principal() Principal { return Principal{Kind: a.Kind, ID: a.ID} }

// Ref names a resource by type and ID.
type Ref struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// Resource is what an action touched.
type Resource struct {
	// Type is the resource's type, such as "user", "api_key" or "workflow".
	Type string `json:"type"`
	// ID identifies the resource within its type. It may be empty for an
	// action on a collection or on the type itself, such as a failed sign-in
	// for an unknown email.
	ID string `json:"id,omitempty"`
	// Parent optionally names the resource that holds it, such as the app
	// of a user or the project of a key.
	Parent Ref `json:"parent,omitzero"`
}

// Outcome is how an action ended.
type Outcome string

const (
	// Success means the action took effect.
	Success Outcome = "success"
	// Denied means authorization or policy refused the action.
	Denied Outcome = "denied"
	// Failed means the action was attempted and did not take effect.
	Failed Outcome = "failed"
	// Pending means the action awaits a decision, such as an approval, or
	// an asynchronous result. Record another event when it ends.
	Pending Outcome = "pending"
)

// Valid reports whether o is one of the four outcomes.
func (o Outcome) Valid() bool {
	switch o {
	case Success, Denied, Failed, Pending:
		return true
	}
	return false
}

// Client is the end user's client, as the service saw it.
type Client struct {
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
}

// Event is one audit record: who did what to which resource, when, how it
// ended and why.
//
// The caller fills the fields from OccurredAt to Attrs. Record assigns ID
// and RecordedAt, and, when the stream is chained, Seq, PrevHash and Hash;
// it ignores what the caller put in them.
type Event struct {
	// ID is a UUIDv7 assigned by Record.
	ID string `json:"id"`
	// Stream partitions events for hash chains, retention and listing,
	// usually by tenant: an app ID or an organization ID. Record fills an
	// empty Stream with Options.Stream.
	Stream string `json:"stream"`
	// Seq is the event's position in its stream's chain, from 1, or 0 when
	// the event is not chained.
	Seq int64 `json:"seq,omitempty"`
	// OccurredAt is when the action happened. Record fills a zero value
	// with the current time. It is kept to the microsecond, in UTC.
	OccurredAt time.Time `json:"occurred_at"`
	// RecordedAt is when Record stored the event, to the microsecond.
	RecordedAt time.Time `json:"recorded_at"`
	// Actor is who acted. Record takes it from the context's Origin when
	// its Kind is empty.
	Actor Actor `json:"actor"`
	// Action is the verb, such as "user.disable" or "key.create". Keep the
	// set of actions small and stable: services filter by them.
	Action string `json:"action"`
	// Resource is what the action touched.
	Resource Resource `json:"resource"`
	// Outcome is required: an event never claims success by default.
	Outcome Outcome `json:"outcome"`
	// Reason optionally explains the outcome, such as the policy that denied
	// it. It is redacted like attribute values.
	Reason string `json:"reason,omitempty"`
	// RequestID and TraceID tie the event to the request that caused it.
	// Record takes empty ones from the context's Origin.
	RequestID string `json:"request_id,omitempty"`
	TraceID   string `json:"trace_id,omitempty"`
	// Client is optional. Record takes an empty one from the context's
	// Origin.
	Client Client `json:"client,omitzero"`
	// Attrs holds structured details, such as the fields a change set.
	// Values must encode as JSON. Record redacts them and stores their
	// canonical JSON; events read back hold maps, slices, strings, bools,
	// nil and json.Number values.
	Attrs map[string]any `json:"attrs,omitempty"`
	// PrevHash and Hash link chained events: Hash is the hex SHA-256 of
	// PrevHash and the event's canonical form. Both are empty when the
	// event is not chained.
	PrevHash string `json:"prev_hash,omitempty"`
	Hash     string `json:"hash,omitempty"`
}

// Limits on event fields, in Unicode code points.
const (
	MaxName   = 128  // Stream, Action, kinds and Resource.Type
	MaxID     = 256  // actor, resource, request and trace IDs
	MaxClient = 512  // Client.IP and Client.UserAgent; longer ones are cut
	MaxReason = 2048 // Reason after redaction; longer ones are cut
)

var (
	nameRules = []veto.Rule[string]{veto.Required[string], veto.MaxRunes(MaxName), veto.Printable}
	idRules   = []veto.Rule[string]{veto.MaxRunes(MaxID), veto.Printable}
	kindRule  = veto.OneOf(User, Agent, Service, System)
	outRule   = veto.OneOf(Success, Denied, Failed, Pending)
)

// Validate reports the fields an event may not be recorded with, as a
// *veto.Error. Record calls it after filling defaults, so Stream and
// OccurredAt may still be empty here.
func (e *Event) Validate() error {
	return veto.All(
		veto.Field("stream", e.Stream, veto.MaxRunes(MaxName), veto.Printable),
		veto.Field("actor.kind", e.Actor.Kind, kindRule),
		veto.Field("actor.id", e.Actor.ID, append([]veto.Rule[string]{veto.Required[string]}, idRules...)...),
		veto.When(e.Actor.OnBehalfOf != Principal{}, veto.All(
			veto.Field("actor.on_behalf_of.kind", e.Actor.OnBehalfOf.Kind, kindRule),
			veto.Field("actor.on_behalf_of.id", e.Actor.OnBehalfOf.ID, append([]veto.Rule[string]{veto.Required[string]}, idRules...)...),
		)),
		veto.Field("action", e.Action, nameRules...),
		veto.Field("resource.type", e.Resource.Type, nameRules...),
		veto.Field("resource.id", e.Resource.ID, idRules...),
		veto.When(e.Resource.Parent != Ref{}, veto.All(
			veto.Field("resource.parent.type", e.Resource.Parent.Type, nameRules...),
			veto.Field("resource.parent.id", e.Resource.Parent.ID, idRules...),
		)),
		veto.Field("outcome", e.Outcome, outRule),
		veto.Field("request_id", e.RequestID, idRules...),
		veto.Field("trace_id", e.TraceID, idRules...),
	)
}

// LogValue logs the event's identity, actor, action, resource and outcome,
// never its reason, client or attributes, so that an event handed to a
// logger before Record redacted it cannot leak a secret.
func (e Event) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.String("stream", e.Stream),
		slog.String("action", e.Action),
		slog.String("actor", string(e.Actor.Kind)+":"+e.Actor.ID),
		slog.String("resource", e.Resource.Type+":"+e.Resource.ID),
		slog.String("outcome", string(e.Outcome)),
	}
	if e.ID != "" {
		attrs = append([]slog.Attr{slog.String("id", e.ID)}, attrs...)
	}
	if e.Actor.OnBehalfOf != (Principal{}) {
		attrs = append(attrs, slog.String("on_behalf_of", string(e.Actor.OnBehalfOf.Kind)+":"+e.Actor.OnBehalfOf.ID))
	}
	if e.Seq > 0 {
		attrs = append(attrs, slog.Int64("seq", e.Seq))
	}
	return slog.GroupValue(attrs...)
}
