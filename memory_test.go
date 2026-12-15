package wake

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func memoryHarness(t *testing.T) harness {
	m := NewMemory()
	return harness{
		store: m,
		tx:    m.Atomic,
		raw: func(t *testing.T) string {
			m.mu.Lock()
			defer m.mu.Unlock()
			var b strings.Builder
			for _, e := range m.events {
				fmt.Fprintf(&b, "%+v %s\n", e.Event, e.attrs)
			}
			return b.String()
		},
		tamper: func(t *testing.T, change, stream string, seq int64) {
			m.mu.Lock()
			defer m.mu.Unlock()
			i := slices.IndexFunc(m.events, func(e stored) bool { return e.Stream == stream && e.Seq == seq })
			switch change {
			case "reason":
				m.events[i].Reason = "edited"
			case "attrs":
				m.events[i].attrs = []byte(`{"f":1.5e+300,"i":99}`)
			case "outcome":
				m.events[i].Outcome = Denied
			default:
				m.events = slices.Delete(m.events, i, i+1)
			}
		},
	}
}

func TestMemoryContract(t *testing.T) { runContract(t, memoryHarness) }
