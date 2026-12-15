package wake

import (
	"fmt"

	"github.com/luminyra/errs"
)

var (
	// ErrInvalid reports an event, option or argument that wake refuses,
	// such as an event without an action. It is a programming error, not a
	// client's: Record wraps the violations into its message but does not
	// expose them as a veto error.
	ErrInvalid = errs.Sentinel("wake: invalid input", errs.Code.Attr("WAKE_INVALID"))
	// ErrBadCursor reports a page cursor that does not decode or that was
	// issued for another query.
	ErrBadCursor = errs.Sentinel("wake: invalid page cursor", errs.Code.Attr("WAKE_BAD_CURSOR"))
	// ErrTampered reports a hash chain that does not verify: an event was
	// changed, removed or inserted outside wake. Verify returns a
	// *ChainError that wraps it.
	ErrTampered = errs.Sentinel("wake: hash chain broken", errs.Code.Attr("WAKE_TAMPERED"))
)

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, args...)...)
}

// ChainError locates the first break that Verify finds in a stream's chain.
type ChainError struct {
	// Stream is the stream verified.
	Stream string
	// Seq is the sequence number of the first event that does not verify,
	// or the one that is missing.
	Seq int64
	// Problem says what is wrong, such as "missing event" or "hash mismatch".
	Problem string
}

func (e *ChainError) Error() string {
	return fmt.Sprintf("wake: hash chain of stream %q broken at seq %d: %s", e.Stream, e.Seq, e.Problem)
}

// Unwrap returns ErrTampered.
func (e *ChainError) Unwrap() error { return ErrTampered }
