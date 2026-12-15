package wake_test

import (
	"context"
	"fmt"
	"net/url"
	"regexp"

	"github.com/luminyra/wake"
)

func Example() {
	ctx := context.Background()
	audit, err := wake.New(wake.NewMemory(), wake.Options{Chain: true})
	if err != nil {
		panic(err)
	}

	// Middleware puts who is calling into the request's context once.
	ctx = wake.WithOrigin(ctx, wake.Origin{
		Actor:     wake.AgentActor("assistant").For(wake.Principal{Kind: wake.User, ID: "u-42"}),
		RequestID: "req-7",
	})

	// A handler records what it did, in the transaction of the change.
	_, err = audit.Record(ctx, wake.Event{
		Stream:   "app-1",
		Action:   "key.create",
		Resource: wake.Resource{Type: "api_key", ID: "k-9", Parent: wake.Ref{Type: "app", ID: "app-1"}},
		Outcome:  wake.Success,
		Attrs:    map[string]any{"name": "ci", "secret": "sk-live-0123456789abcdefghij", "scopes": []string{"read"}},
	})
	if err != nil {
		panic(err)
	}

	page, err := audit.Query(ctx, wake.Query{Stream: "app-1", OnBehalfOfID: "u-42"})
	if err != nil {
		panic(err)
	}
	for _, e := range page.Events {
		fmt.Println(e.Seq, e.Actor.ID, "for", e.Actor.OnBehalfOf.ID, e.Action, e.Resource.ID, e.Outcome, e.RequestID)
		fmt.Println(e.Attrs)
	}
	report, err := audit.Verify(ctx, "app-1")
	fmt.Println("verified", report.Checked, err)
	// Output:
	// 1 assistant for u-42 key.create k-9 success req-7
	// map[name:ci scopes:[read] secret:[REDACTED]]
	// verified 1 <nil>
}

func ExampleRedactor() {
	red, err := wake.NewRedactor(wake.Rules{
		Keys:     []string{"ssn"},
		Paths:    []string{"card.number"},
		Patterns: []wake.Pattern{wake.Emails, {Name: "iban", Re: regexp.MustCompile(`\bDE\d{20}\b`)}},
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(red.String("mail ada@example.com, pay DE89370400440532013000, password=hunter2"))
	fmt.Println(red.Attrs(map[string]any{"user_ssn": "078-05-1120", "card": map[string]any{"number": "4111", "brand": "visa"}}))
	// Output:
	// mail a***@example.com, pay [REDACTED:iban], password=[REDACTED]
	// map[card:map[brand:visa number:[REDACTED]] user_ssn:[REDACTED]]
}

func ExampleParseQuery() {
	// In an HTTP handler: decode the client's filters, then scope them.
	q, err := wake.ParseQuery(url.Values{"actor": {"u-42"}, "since": {"2026-12-01T00:00:00Z"}, "limit": {"20"}})
	if err != nil {
		panic(err) // a *veto.Error: trans answers 400
	}
	q.Stream = "app-1" // the caller's app, never the client's choice
	fmt.Println(q.Values().Encode())

	_, err = wake.ParseQuery(url.Values{"outcome": {"maybe"}, "limit": {"5000"}})
	fmt.Println(err)
	// Output:
	// actor=u-42&limit=20&since=2026-12-01T00%3A00%3A00Z&stream=app-1
	// outcome must be one of success, denied, failed, pending; limit must be between 0 and 1000
}
