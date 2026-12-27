package squawk

import (
	"net/http"
	"strings"
	"testing"
)

// The bounds on what squawk reads: an answer's body and headers and the
// projected token's file, 64 KiB each. Each case has a control under the bound.
func TestBoundsOnWhatIsRead(t *testing.T) {
	const under, over = 16 << 10, 65 << 10
	// one runs a loop to its first attempt.
	one := func(t *testing.T, h *harness) map[string]any {
		t.Helper()
		h.start(testPolicy())
		a := h.waitAttempts(1)[0]
		h.stop()
		return a
	}
	padded := func(h *harness, header, body int) http.HandlerFunc {
		ok := h.success(300)
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Padding", strings.Repeat("x", header))
			ok(w, r)
			_, _ = w.Write([]byte(strings.Repeat(" ", body)))
		}
	}
	for _, tc := range []struct {
		name                string
		header, body, claim int
		class               string // "": a success
	}{
		{"under every bound", under, under, under, ""},
		{"body", 0, over, 0, "bad_response"},
		{"headers", over, 0, 0, "connect"},
		{"token file", 0, 0, over, "token_unreadable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.setHandler(padded(h, tc.header, tc.body))
			c := h.goodClaims()
			c["padding"] = strings.Repeat("x", tc.claim)
			h.writeAssertion(c)
			a := one(t, h)
			got, _ := a["failure_class"].(string)
			want(t, "failure_class", got, tc.class)
		})
	}

	// A longer body is not read to its end: the endpoint cannot write it all.
	t.Run("a body is not read past its bound", func(t *testing.T) {
		h := newHarness(t)
		const chunk, chunks = 1 << 20, 64
		written := make(chan int, 100)
		h.setHandler(func(w http.ResponseWriter, r *http.Request) {
			n := 0
			for ; n < chunks; n++ {
				if _, err := w.Write(make([]byte, chunk)); err != nil {
					break
				}
			}
			written <- n
		})
		want(t, "failure_class", one(t, h)["failure_class"], "bad_response")
		if n := <-written; n > chunks/2 {
			t.Errorf("the endpoint wrote %d MiB of %d: the body was read on", n, chunks)
		}
	})
}
