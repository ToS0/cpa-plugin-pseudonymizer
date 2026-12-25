package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ToS0/cpa-plugin-pseudonymizer/pseudo"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

// quotedSession is the conversation of the tests below; it reaches the
// plugin as the Claude Code session header, so every plugin instance
// derives the same salt for it.
const quotedSession = "sess-quoted-rebuild"

// quotedPlugin builds the plugin with the default path setting:
// unknown directories replaced, file names only where a term hits.
func quotedPlugin(t *testing.T) *pseudonymizerPlugin {
	t.Helper()
	return newPseudoPlugin(t, map[string]any{
		"path": map[string]any{"enabled": true, "replace_unknown": true, "filenames": "terms"},
	})
}

// sendQuoted sends text as the only user turn of quotedSession and returns
// the text as it left the plugin.
func sendQuoted(t *testing.T, p *pseudonymizerPlugin, requestID, text string) string {
	t.Helper()
	h := http.Header{}
	h.Set(pseudo.SessionHeader, quotedSession)
	body, err := json.Marshal(map[string]any{
		"model":      "claude-fable-5-1",
		"max_tokens": 1024,
		"messages": []any{map[string]any{
			"role":    "user",
			"content": []any{map[string]any{"type": "text", "text": text}},
		}},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	resp, err := p.InterceptRequestBeforeAuth(context.Background(), pluginapi.RequestInterceptRequest{
		RequestID:    requestID,
		SourceFormat: "claude",
		Model:        "claude-fable-5-1",
		Headers:      h,
		Body:         body,
	})
	if err != nil {
		t.Fatalf("InterceptRequestBeforeAuth: %v", err)
	}
	if resp.Terminate {
		t.Fatalf("request blocked: %s", resp.Body)
	}
	if len(resp.Body) == 0 {
		return text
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
	return out.Messages[0].Content[0].Text
}

// imagePath is the path of a pasted image, two directories nobody listed
// and a file name without a term.
const imagePath = "/tmp/kafrum/zelbor/2.png"

// firstBuild sends the image path to a plugin of its own and returns the
// path as it left, with the pseudonym of the inner directory.
func firstBuild(t *testing.T) (out, inner string) {
	t.Helper()
	out = strings.TrimPrefix(sendQuoted(t, quotedPlugin(t), "req-first", "Bild: "+imagePath), "Bild: ")
	segs := strings.Split(out, "/")
	if len(segs) != 5 || segs[4] != "2.png" || strings.Contains(out, "kafrum") || strings.Contains(out, "zelbor") {
		t.Fatalf("first build: %q, want both directories replaced and the file name kept", out)
	}
	inner = segs[3]
	if got := pseudo.ShapedTokens(inner); len(got) != 1 || got[0] != inner {
		t.Fatalf("first build: inner directory %q is no hex pseudonym", inner)
	}
	return out, inner
}

// TestQuoted_RebuiltTableLeavesAQuotedPseudonym: a conversation read the capture of its own traffic, which
// carries the pseudonym of a directory, and the tool result quoted it. The
// conversation paused, its table expired, and the
// first request after the pause built it again; the original of the
// directory no longer stood in the history. The new table did not know the
// quote, the path layer took it for an unknown directory and gave it a
// pseudonym of its own, and the prefix broke at the quote.
//
// A plugin instance of its own has a store of its own, so the second
// instance meets the conversation without a table, as after the TTL, a
// restart or an eviction.
func TestQuoted_RebuiltTableLeavesAQuotedPseudonym(t *testing.T) {
	before, inner := firstBuild(t)
	quote := "/tmp/kafrum/" + inner + "/2.png"
	got := sendQuoted(t, quotedPlugin(t), "req-rebuilt", "Mitschnitt: "+quote)
	if want := "Mitschnitt: " + before; got != want {
		t.Fatalf("the rebuilt table rewrote the quoted pseudonym %q:\n got  %q\n want %q", inner, got, want)
	}
}

// The other order of the same pause: the quote stands in front of its
// original in the text the new table is built from. Before the shape rule
// the quote became an original of the table, and the original drew the
// next attempt because its first pseudonym equalled that original; the
// thinking of earlier turns went on naming the directory by the old one.
func TestQuoted_RebuiltTableKeepsThePseudonymOfTheOriginal(t *testing.T) {
	before, inner := firstBuild(t)
	quote := "/tmp/kafrum/" + inner + "/2.png"
	got := sendQuoted(t, quotedPlugin(t), "req-rebuilt", "Mitschnitt: "+quote+"\nBild: "+imagePath)
	if want := "Mitschnitt: " + before + "\nBild: " + before; got != want {
		t.Fatalf("the rebuilt table moved the pseudonym of the original:\n got  %q\n want %q", got, want)
	}
}

// The shape rule goes by the shape of a pseudonym, a prefix and twelve
// lower-case hex digits on token boundaries, and nothing else: a directory
// with one more digit, with a letter glued to it or in upper case is a name
// like any other and is replaced.
func TestQuoted_OnlyTheExactShapeStands(t *testing.T) {
	p := quotedPlugin(t)
	for i, dir := range []string{
		"d-" + "5a1f0c3e9b27" + "4",
		"d-" + "5a1f0c3e9b27" + "x",
		"D-" + "5A1F0C3E9B27",
	} {
		text := "Pfad: /tmp/" + dir + "/2.png"
		if got := sendQuoted(t, p, "req-shape-"+string(rune('a'+i)), text); strings.Contains(got, dir) {
			t.Errorf("%q left the plugin unreplaced: %q", dir, got)
		}
	}
}
