package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ToS0/cpa-plugin-pseudonymizer/internal/fixtures"
)

// The hook after authentication walks the output of the first pass over the
// table the first pass bound, and by contract that output stays byte for
// byte. The first pass changes the shape of a token where it replaces a term
// in the first segment: a bare path whose first segment carries a dot is a
// host or a module path to bareShape and no path, the term inside that
// segment is replaced, and the pseudonym has no dot. Read as any other text,
// the same token is a bare path with a file extension, and the segments the
// first pass left would be replaced, on every request of the conversation
// anew. The second pass therefore finds no path in a bare token whose first
// segment holds a pseudonym of the table, see detect.Composite.Settled.
func TestSecondPass_FindsNoPathTheFirstPassLeft(t *testing.T) {
	host := "athene" + ".lan"
	for i, text := range []string{host + "/dir/sub/file.txt", "backup-" + host + "/x/y.tar"} {
		p := newPseudoPlugin(t, nil)
		req := fixtures.Request(fixtures.SessionA)
		req["system"] = []any{map[string]any{"type": "text", "text": text}}
		req["messages"] = []any{map[string]any{"role": "user", "content": "hallo"}}
		delete(req, "tools")
		body, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		id := fmt.Sprintf("req-second-shape-%d", i)
		first := beforeAuth(t, p, id, body).Body
		if first == nil {
			t.Fatalf("%q: the first pass replaced nothing", text)
		}
		if second := afterAuth(t, p, id, first).Body; second != nil && !bytes.Equal(second, first) {
			t.Errorf("%q: the second pass changed the output of the first\n first  %s\n second %s",
				text, systemText(first), systemText(second))
		}
	}
}

// The rule belongs to the second pass alone. A first pass meets a pseudonym
// of the table in front of a directory where a file or a quote carries it,
// and the directory behind it is one nobody has seen: the net of the path
// layer holds there as in any other bare path. The second pass of that
// request then leaves the output as it is.
func TestFirstPass_ReplacesTheDirectoryBehindAPseudonym(t *testing.T) {
	p := newPseudoPlugin(t, nil)
	host := "athene" + ".lan"
	first := beforeAuth(t, p, "req-head-1", systemBody(t, host+"/notiz.txt")).Body
	if first == nil {
		t.Fatal("the first request: nothing replaced")
	}
	head, rest, ok := strings.Cut(systemText(first), "/")
	if !ok || head == host || rest != "notiz.txt" || strings.Contains(head, ".") {
		t.Fatalf("the first request: system text %q, want a pseudonym without a dot in front of the file name", systemText(first))
	}

	const dir = "ablage"
	out := beforeAuth(t, p, "req-head-2", systemBody(t, head+"/"+dir+"/notiz.txt")).Body
	if out == nil {
		t.Fatalf("the first pass left the directory behind the pseudonym %q standing", head)
	}
	got := systemText(out)
	if strings.Contains(got, dir) || !strings.HasPrefix(got, head+"/") {
		t.Fatalf("the first pass over %q: system text %q, want the pseudonym kept and the directory replaced", head+"/"+dir+"/notiz.txt", got)
	}
	if again := afterAuth(t, p, "req-head-2", out).Body; again != nil && !bytes.Equal(again, out) {
		t.Errorf("the second pass changed the output of the first\n first  %s\n second %s", got, systemText(again))
	}
}

// systemBody returns a request of session A with text as its only system
// block and one user message.
func systemBody(t *testing.T, text string) []byte {
	t.Helper()
	req := fixtures.Request(fixtures.SessionA)
	req["system"] = []any{map[string]any{"type": "text", "text": text}}
	req["messages"] = []any{map[string]any{"role": "user", "content": "hallo"}}
	delete(req, "tools")
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// systemText returns the text of the first system block of body.
func systemText(body []byte) string {
	var m struct {
		System []struct {
			Text string `json:"text"`
		} `json:"system"`
	}
	if json.Unmarshal(body, &m) != nil || len(m.System) == 0 {
		return "?"
	}
	return m.System[0].Text
}
