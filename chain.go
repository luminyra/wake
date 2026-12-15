package wake

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// timeLayout is the fixed-width form of times in the canonical encoding
// and in SQLite columns, so that they sort as text.
const timeLayout = "2006-01-02T15:04:05.000000Z"

// stamp returns t in UTC, to the microsecond, as PostgreSQL keeps it.
func stamp(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

// canonicalAttrs returns the canonical JSON of attrs: an object with sorted
// keys, numbers as their shortest literal and no insignificant space.
// Encoding the decoded result again gives the same bytes, so a stored
// event's attributes verify after a round trip through its store.
func canonicalAttrs(attrs map[string]any) ([]byte, error) {
	if len(attrs) == 0 {
		return []byte("{}"), nil
	}
	b, err := json.Marshal(attrs)
	if err != nil {
		return nil, err
	}
	v, _ := decodeAttrs(b) // the encoding of a map decodes
	return json.Marshal(v)
}

// decodeAttrs decodes stored attributes, keeping numbers as json.Number.
func decodeAttrs(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v map[string]any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if len(v) == 0 {
		return nil, nil
	}
	return v, nil
}

// canonical returns the bytes that Hash digests: a JSON array of the
// event's fields in a fixed order, starting with a version tag.
func canonical(e *Event) ([]byte, error) {
	attrs, err := canonicalAttrs(e.Attrs)
	if err != nil {
		return nil, err
	}
	// The array holds strings, numbers and valid JSON only.
	return json.Marshal([]any{
		"wake/1", e.Stream, e.Seq, e.ID,
		stamp(e.OccurredAt).Format(timeLayout), stamp(e.RecordedAt).Format(timeLayout),
		e.Actor.Kind, e.Actor.ID, e.Actor.OnBehalfOf.Kind, e.Actor.OnBehalfOf.ID,
		e.Action, e.Resource.Type, e.Resource.ID, e.Resource.Parent.Type, e.Resource.Parent.ID,
		e.Outcome, e.Reason, e.RequestID, e.TraceID, e.Client.IP, e.Client.UserAgent,
		json.RawMessage(attrs),
	})
}

// Hash returns the chain hash of e after the event whose hash is prev: the
// hex SHA-256 of prev, a newline and e's canonical form, which covers every
// field but PrevHash and Hash. The first event of a stream has an empty
// prev. Stores call it to link the events they append, and a system that
// receives exported events can call it to check them.
func Hash(prev string, e *Event) (string, error) {
	b, err := canonical(e)
	if err != nil {
		return "", invalidf("attributes do not encode: %v", err)
	}
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write([]byte{'\n'})
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Head is the state of a stream's chain.
type Head struct {
	// Seq and Hash are those of the stream's last chained event; zero and
	// empty before the first.
	Seq  int64
	Hash string
	// PurgedSeq and PurgedHash are those of the last event that Purge
	// removed, the anchor from which Verify starts; zero and empty when
	// none was.
	PurgedSeq  int64
	PurgedHash string
}

// Link chains e after head: it sets e.Seq, e.PrevHash and e.Hash, and
// returns the new head. Stores call it while they hold the stream's head.
func Link(head Head, e *Event) (Head, error) {
	e.Seq, e.PrevHash = head.Seq+1, head.Hash
	h, err := Hash(e.PrevHash, e)
	if err != nil {
		return head, err
	}
	e.Hash = h
	head.Seq, head.Hash = e.Seq, h
	return head, nil
}

// Checker verifies a chain one event at a time, starting from an anchor:
// the zero values for a stream that was never purged, or Head.PurgedSeq
// and Head.PurgedHash.
type Checker struct {
	Stream string
	Seq    int64
	Hash   string
}

// Check verifies that e follows the last event checked and that its hash
// is right. It returns a *ChainError for the first break.
func (c *Checker) Check(e *Event) error {
	switch {
	case e.Seq != c.Seq+1:
		return &ChainError{Stream: c.Stream, Seq: c.Seq + 1, Problem: "missing event"}
	case e.PrevHash != c.Hash:
		return &ChainError{Stream: c.Stream, Seq: e.Seq, Problem: "previous hash mismatch"}
	}
	h, err := Hash(c.Hash, e)
	if err != nil || h != e.Hash {
		return &ChainError{Stream: c.Stream, Seq: e.Seq, Problem: "hash mismatch"}
	}
	c.Seq, c.Hash = e.Seq, e.Hash
	return nil
}

// End verifies that the last event checked is the head.
func (c *Checker) End(head Head) error {
	switch {
	case c.Seq < head.Seq:
		return &ChainError{Stream: c.Stream, Seq: c.Seq + 1, Problem: "missing event"}
	case c.Seq > head.Seq || c.Hash != head.Hash:
		return &ChainError{Stream: c.Stream, Seq: c.Seq, Problem: "head mismatch"}
	}
	return nil
}
