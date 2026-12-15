// Package wake records audit trails: who did what to which resource, when,
// how it ended and why.
//
// A [Recorder] validates each [Event], fills it from the request's
// [Origin], removes secrets with a [Redactor] whose zero rules are already
// safe, and appends it to a [Store]. [NewSQL] stores events with
// github.com/luminyra/cask on PostgreSQL or SQLite, inside the caller's
// transaction so that the audit row commits with the change it describes;
// [NewMemory] stores them in memory for tests.
//
// With Options.Chain each stream's events form a SHA-256 hash chain that
// [Recorder.Verify] checks, so that an edited, removed or inserted event is
// detected. [Recorder.Purge] and [Recorder.Retain] remove old events
// without breaking verification, [Recorder.Query] pages through events by
// actor, resource, action, request or time, and Options.Export stages each
// event for streaming, such as in a github.com/luminyra/dove/outbox.
package wake
