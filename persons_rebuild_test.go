package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
	"github.com/ToS0/cpa-plugin-pseudonymizer/pseudo"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

// rebuildSession is the conversation of the tests below; it reaches the
// plugin as the Claude Code session header, so every plugin instance
// derives the same salt for it.
const rebuildSession = "sess-person-rebuild"

func rebuildHeaders() http.Header {
	h := http.Header{}
	h.Set(pseudo.SessionHeader, rebuildSession)
	return h
}

// rebuildKey is the table key the forward pass derives for rebuildSession:
// the header, no caller scope.
func rebuildKey() string {
	s := pseudo.IdentifySession(rebuildHeaders(), nil)
	s.Caller = pseudo.CallerScope(nil)
	return s.Key()
}

// personCandidates returns invented user names, none of them an entry of
// the built-in name list.
func personCandidates() []string {
	var out []string
	for _, head := range []string{"ku", "ra", "to", "mi", "fe", "lo", "zu", "pe"} {
		for _, tail := range []string{"brak", "nolt", "zirm", "wesk", "dulp", "harm", "pist", "golv"} {
			if v := head + tail; !pseudo.IsName(v) {
				out = append(out, v)
			}
		}
	}
	return out
}

// collidingPair returns the first two candidates that draw the same name on
// attempt 0 under the salt of rebuildSession. With 72 names and 64
// candidates such a pair exists; the search keeps the test free of values
// that only hold for one secret.
func collidingPair(t *testing.T, p *pseudonymizerPlugin) (string, string) {
	t.Helper()
	gen, err := p.generator(rebuildKey())
	if err != nil {
		t.Fatalf("generator: %v", err)
	}
	first := map[string]string{}
	for _, v := range personCandidates() {
		name := strings.ToLower(gen.Pseudonym(detect.KindPerson, v, 0))
		if other, ok := first[name]; ok {
			return other, v
		}
		first[name] = v
	}
	t.Fatal("no two candidates draw the same name")
	return "", ""
}

// sendPersons sends "Konten: <text>." as the user turn of rebuildSession
// and returns the comma-separated list as it left the plugin.
func sendPersons(t *testing.T, p *pseudonymizerPlugin, requestID string, values ...string) []string {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"model":      "claude-fable-5-1",
		"max_tokens": 1024,
		"messages": []any{map[string]any{
			"role":    "user",
			"content": []any{map[string]any{"type": "text", "text": "Konten: " + strings.Join(values, ", ") + "."}},
		}},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	resp, err := p.InterceptRequestBeforeAuth(context.Background(), pluginapi.RequestInterceptRequest{
		RequestID:    requestID,
		SourceFormat: "claude",
		Model:        "claude-fable-5-1",
		Headers:      rebuildHeaders(),
		Body:         body,
	})
	if err != nil {
		t.Fatalf("InterceptRequestBeforeAuth: %v", err)
	}
	if resp.Terminate || len(resp.Body) == 0 {
		t.Fatalf("request not rewritten: terminate=%v body=%d bytes", resp.Terminate, len(resp.Body))
	}
	var out struct {
		Messages []struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(resp.Body, &out); err != nil || len(out.Messages) == 0 || len(out.Messages[0].Content) == 0 {
		t.Fatalf("rewritten body unreadable: %v", err)
	}
	text := out.Messages[0].Content[0].Text
	list := strings.TrimSuffix(strings.TrimPrefix(text, "Konten: "), ".")
	names := strings.Split(list, ", ")
	if len(names) != len(values) {
		t.Fatalf("got %d names back, want %d", len(names), len(values))
	}
	for i, n := range names {
		if n == values[i] {
			t.Fatalf("value %d left the plugin unreplaced", i)
		}
	}
	return names
}

// TestPersons_TableRebuildKeepsTheNames: a conversation pauses, its table
// expires after the 30-minute TTL, and the first request after the pause built it again in
// the order of its own text. Two users whose names drew the same pseudonym
// traded names in the middle of the conversation, the prefix broke at the
// message that named them, and the thinking of earlier turns, which the
// plugin never rewrites, went on calling the one by the other's name.
//
// A plugin instance of its own has a store of its own, so the second
// instance below meets the conversation without a table, as after the TTL,
// a restart or an eviction. Its request names the two in the other order.
func TestPersons_TableRebuildKeepsTheNames(t *testing.T) {
	a, b := collidingPair(t, newPseudoPlugin(t, nil))
	terms := append([]any{
		map[string]any{"kind": "person", "value": a},
		map[string]any{"kind": "person", "value": b},
	}, fixtureTermsDoc()...)

	first := newPseudoPlugin(t, map[string]any{"terms": terms})
	before := sendPersons(t, first, "req-1", a, b)

	second := newPseudoPlugin(t, map[string]any{"terms": terms})
	after := sendPersons(t, second, "req-2", b, a)

	if before[0] != after[1] || before[1] != after[0] {
		t.Fatalf("the rebuilt table renamed the persons: first build %q/%q, second %q/%q (a/b)",
			before[0], before[1], after[1], after[0])
	}
	if strings.EqualFold(before[0], before[1]) {
		t.Fatalf("both persons carry %q", before[0])
	}
	gen, err := first.generator(rebuildKey())
	if err != nil {
		t.Fatalf("generator: %v", err)
	}
	if want := gen.Pseudonym(detect.KindPerson, a, 0); before[0] != want {
		t.Fatalf("the first person of the list lost attempt 0: got %q, want %q", before[0], want)
	}

	// The control: without the reservation the rebuilt table gives the
	// name to whoever comes first, which is the trade the viewer showed.
	third := newPseudoPlugin(t, map[string]any{"terms": terms})
	third.persons = nil
	old := sendPersons(t, third, "req-3", b, a)
	if old[0] != before[0] {
		t.Fatalf("control: without the reservation b should take a's name %q, got %q", before[0], old[0])
	}
}
