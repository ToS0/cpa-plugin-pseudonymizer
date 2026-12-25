package main

import (
	"strings"
	"testing"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
)

// A tool input is streamed as JSON text, so the line breaks of a file the
// model writes arrive as a backslash and the letter n. A pseudonym at the
// beginning of a line, or behind a tab, has to come back like any other,
// wherever the upstream cuts the fragments, and a token without a table row
// in the same place has to be counted. Before, the letter of the escape
// glued the pseudonym to a word: it stayed in the file, and the counter,
// which read the same way, did not see the token either.
func TestStream_ToolInputRestoresAndCountsAtLineStart(t *testing.T) {
	p, table := pseudonymizedPlugin(t, "req-line-start")
	host := table.Lookup(detect.KindHost, "athene.lan")
	stray := "d-" + strings.Repeat("ab", 6)
	bs := `\`
	whole := `{"file_path":"/tmp/x.txt","content":"` + host + bs + "n" + host + bs + "n" + bs + "t" + host + ":" +
		bs + "n" + stray + bs + "n" + `"}`
	want := strings.ReplaceAll(whole, host, "athene.lan")

	for _, cut := range runeSplits(whole) {
		r := newStreamRun(t, p, "req-line-start")
		r.feed([]byte(evMessageStart))
		r.feed(evStart(0, "tool_use"))
		r.feed(evJSONDelta(0, whole[:cut]))
		r.feed(evJSONDelta(0, whole[cut:]))
		r.feed(evStop(0))
		r.feed(evMessageStop())
		_, partials, _ := r.delivered()
		if partials[0] != want {
			t.Fatalf("cut at %d: delivered %q, want %q", cut, partials[0], want)
		}
		st := p.streams.get("req-line-start")
		if st == nil {
			t.Fatal("no stream state")
		}
		// Wherever the cut falls, inside the token or inside the escape in
		// front of it: the count reads across the fragments.
		if st.unknown[stray] != 1 || len(st.unknown) != 1 {
			t.Fatalf("cut at %d: unknown = %v, want %s once", cut, st.unknown, stray)
		}
	}
}
