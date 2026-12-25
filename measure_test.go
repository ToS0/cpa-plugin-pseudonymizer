package main

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
	"github.com/ToS0/cpa-plugin-pseudonymizer/mapping"
	"github.com/ToS0/cpa-plugin-pseudonymizer/payload"
	"github.com/ToS0/cpa-plugin-pseudonymizer/pseudo"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

// shaped builds a token in the plugin's shape from a prefix and one hex
// digit, so no test file carries a token literally.
func shaped(prefix string, digit string) string {
	return prefix + strings.Repeat(digit, pseudo.HexShort)
}

// The memory of issued pseudonyms answers by token: an e-mail pseudonym is
// remembered as its two parts, a name is not remembered at all, and a token
// lives for between one and two periods.
func TestIssuedLog_RemembersWhoWasHandedWhat(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	l := newIssuedLog()
	l.now = func() time.Time { return now }

	user, domain := shaped("u-", "1"), shaped("d-", "2")
	l.note("0000abcd", user+"@"+domain+".invalid")
	l.note("0000abcd", "Tim")
	l.note("-", shaped("h-", "3"))
	for _, tok := range []string{user, domain} {
		if who, ok := l.who(tok); !ok || who != "0000abcd" {
			t.Fatalf("who(%s) = %q, %v", tok, who, ok)
		}
	}
	for _, tok := range []string{"Tim", shaped("h-", "3"), shaped("d-", "4")} {
		if who, ok := l.who(tok); ok {
			t.Fatalf("who(%s) = %q, want it unknown", tok, who)
		}
	}

	// One period later a new generation begins; the old one still answers.
	now = now.Add(issuedPeriod)
	l.note("0000beef", shaped("f-", "5"))
	if who, ok := l.who(user); !ok || who != "0000abcd" {
		t.Fatalf("after one period: who = %q, %v", who, ok)
	}
	// After another it is dropped.
	now = now.Add(issuedPeriod)
	l.note("0000beef", shaped("f-", "6"))
	if _, ok := l.who(user); ok {
		t.Fatal("after two periods the token must be forgotten")
	}
	if who, ok := l.who(shaped("f-", "5")); !ok || who != "0000beef" {
		t.Fatalf("the later token: who = %q, %v", who, ok)
	}
}

// Every pseudonym a conversation is handed reaches the memory under the
// label of the conversation, and the label is the hash of the identifier the
// client sent.
func TestForward_NamesTheTableAndRecordsWhatItHandsOut(t *testing.T) {
	p, table := pseudonymizedPlugin(t, "req-named")
	label := table.Label()
	if len(label) != 8 || label == "-" {
		t.Fatalf("label = %q", label)
	}
	seen := 0
	for _, e := range table.Entries() {
		for _, s := range pseudo.ShapedSpans(e.Pseudonym, false) {
			seen++
			if who, ok := p.rt.issued.who(e.Pseudonym[s[0]:s[1]]); !ok || who != label {
				t.Fatalf("%s row: who = %q, %v; want %q", e.Kind, who, ok, label)
			}
		}
	}
	if seen == 0 {
		t.Fatal("the fixture produced no shaped pseudonym")
	}
}

// A token without a table row is sorted by what the plugin knows about it.
func TestDescribeUnknown_SortsByWhatIsKnown(t *testing.T) {
	p, table := pseudonymizedPlugin(t, "req-describe")
	var address string
	for _, e := range table.Entries() {
		if e.Kind == detect.KindEmail {
			address = e.Pseudonym
		}
	}
	at := strings.IndexByte(address, '@')
	if at <= 0 {
		t.Fatalf("the fixture has no e-mail row: %q", address)
	}
	part := address[:at]
	domain := strings.TrimSuffix(address[at+1:], ".invalid")
	self, other, fresh := shaped("d-", "7"), shaped("h-", "8"), shaped("f-", "9")
	p.rt.issued.note(table.Label(), self)
	p.rt.issued.note("0badf00d", other)

	d := describeUnknown(map[string]int{part: 1, domain: 2, self: 1, other: 3, fresh: 1}, table, p.rt.issued)
	if d.parts != 2 || d.self != 1 || d.other != 1 || d.fresh != 1 {
		t.Fatalf("parts %d, self %d, other %d, new %d; want 2, 1, 1, 1", d.parts, d.self, d.other, d.fresh)
	}
	if len(d.from) != 1 || d.from[0] != "0badf00d" {
		t.Fatalf("from = %v", d.from)
	}
	if len(d.ids) != 5 || !strings.Contains(strings.Join(d.ids, ","), tokenLabel(fresh)) {
		t.Fatalf("ids = %v", d.ids)
	}

	// Without a memory everything that is no part is new.
	d = describeUnknown(map[string]int{part: 1, self: 1}, table, nil)
	if d.parts != 1 || d.fresh != 1 {
		t.Fatalf("without a memory: %+v", d)
	}
	// More tokens than a line shows end in a count.
	many := map[string]int{}
	for _, digit := range "0123456789ab" {
		many[shaped("d-", string(digit))] = 1
	}
	if d = describeUnknown(many, table, nil); len(d.ids) != idsShown+1 || d.ids[idsShown] != "+4" {
		t.Fatalf("ids of twelve tokens = %v", d.ids)
	}
}

// entry returns the first log entry with the message, or fails.
func entry(t *testing.T, hook *logtest.Hook, message string) *logrus.Entry {
	t.Helper()
	for _, e := range hook.AllEntries() {
		if e.Message == message {
			return e
		}
	}
	t.Fatalf("no log line %q", message)
	return nil
}

// The line of the way out and the line of the way back carry the label of
// the conversation and of the request, and the line of the stream says
// where its unknown tokens stood, what is known about them, and what the
// boundary rule left alone.
func TestLogLines_CarryLabelsPlacesAndWhatIsKnown(t *testing.T) {
	hook := logtest.NewGlobal()
	defer logrus.StandardLogger().ReplaceHooks(make(logrus.LevelHooks))

	p, table := pseudonymizedPlugin(t, "req-lines")
	host := table.Lookup(detect.KindHost, "athene.lan")
	stray := shaped("d-", "c")

	out := entry(t, hook, "pseudonymizer: request pseudonymized")
	if out.Data["session"] != table.Label() || out.Data["req"] != requestLabel("req-lines") {
		t.Fatalf("way out: session %v, req %v", out.Data["session"], out.Data["req"])
	}

	r := newStreamRun(t, p, "req-lines")
	r.feed([]byte(evMessageStart))
	r.feed(evStart(0, "text"))
	r.feed(evTextDelta(0, "see "+host+" and "+stray+" and "+host+"2 "))
	r.feed(evStop(0))
	r.feed(evStart(1, "tool_use"))
	r.feed(evJSONDelta(1, `{"command":"ls `+stray+`"}`))
	r.feed(evStop(1))
	r.feed(evMessageStop())
	if err := p.HandleRequestComplete(context.Background(), pluginapi.RequestCompletion{
		RequestID: "req-lines", Outcome: pluginapi.RequestCompletionSucceeded, Stream: true,
	}); err != nil {
		t.Fatal(err)
	}

	back := entry(t, hook, "pseudonymizer: stream restored")
	want := map[string]any{
		"session": table.Label(), "req": requestLabel("req-lines"),
		"unknown": 1, "unknown_hits": 2, "unknown_new": 1, "unknown_self": 0, "unknown_other": 0, "unknown_parts": 0,
		"unknown_ids": tokenLabel(stray), "unknown_at": "text=1 tool:Bash=1",
		"glued_left": uint64(0), "glued_right": uint64(1),
	}
	for k, v := range want {
		if back.Data[k] != v {
			t.Errorf("way back: %s = %v (%T), want %v", k, back.Data[k], back.Data[k], v)
		}
	}
	if _, ok := back.Data["unknown_from"]; ok {
		t.Errorf("unknown_from = %v, want none", back.Data["unknown_from"])
	}
}

// The place of a replacement is built from the path: the top-level key, and
// for a message its role and whether it opens or ends the conversation.
func TestForwardPlace(t *testing.T) {
	roles := []string{"user", "assistant", "user", "", "user"}
	cases := []struct {
		path payload.Path
		want string
	}{
		{payload.Path{"system", "0", "text"}, "system"},
		{payload.Path{"system"}, "system"},
		{payload.Path{"tools", "3", "description"}, "tools"},
		{payload.Path{"messages", "0", "content"}, "user.first"},
		{payload.Path{"messages", "1", "content", "0", "input", "command"}, "assistant"},
		{payload.Path{"messages", "2", "content", "0", "content"}, "user"},
		{payload.Path{"messages", "3", "content"}, "message"},
		{payload.Path{"messages", "4", "content", "1", "text"}, "user.last"},
		{payload.Path{"messages", "9", "content"}, "message"},
		{payload.Path{"messages", "x"}, "message"},
		{payload.Path{"messages"}, "message"},
		{payload.Path{"metadata", "user_id"}, "other"},
		{nil, "other"},
	}
	for _, c := range cases {
		if got := forwardPlace(c.path, roles); got != c.want {
			t.Errorf("forwardPlace(%v) = %q, want %q", c.path, got, c.want)
		}
	}
	if got := forwardPlace(payload.Path{"messages", "0", "content"}, []string{"user"}); got != "user.last" {
		t.Errorf("the only message: %q", got)
	}
}

// The line of the way out says where its replacements stood, and the places
// add up to the replacements.
func TestForwardLine_SaysWhereItReplaced(t *testing.T) {
	hook := logtest.NewGlobal()
	defer logrus.StandardLogger().ReplaceHooks(make(logrus.LevelHooks))
	pseudonymizedPlugin(t, "req-places")

	out := entry(t, hook, "pseudonymizer: request pseudonymized")
	at, _ := out.Data["replaced_at"].(string)
	kinds, _ := out.Data["replacements"].(string)
	sum := func(s string) int {
		total := 0
		for _, part := range strings.Fields(s) {
			_, n, ok := strings.Cut(part, "=")
			if !ok {
				t.Fatalf("field part %q", part)
			}
			v, err := strconv.Atoi(n)
			if err != nil {
				t.Fatalf("field part %q", part)
			}
			total += v
		}
		return total
	}
	if at == "" || sum(at) == 0 || sum(at) != sum(kinds) {
		t.Fatalf("replaced_at = %q adds up to %d, replacements = %q to %d", at, sum(at), kinds, sum(kinds))
	}
	for _, part := range strings.Fields(at) {
		name, _, _ := strings.Cut(part, "=")
		switch strings.TrimSuffix(strings.TrimSuffix(name, ".last"), ".first") {
		case "system", "tools", "user", "assistant", "message", "other":
		default:
			t.Errorf("place %q", name)
		}
	}
}

// A table built outside the forward pass has no label; the line says "-".
func TestTableLabel_UnnamedTable(t *testing.T) {
	if got := tableLabel(nil); got != "-" {
		t.Fatalf("nil table: %q", got)
	}
	if got := tableLabel(mapping.NewTable(nil)); got != "-" {
		t.Fatalf("unnamed table: %q", got)
	}
	if sessionLabel("") != "-" || len(sessionLabel("abc")) != 8 || requestLabel("") != "-" {
		t.Fatal("labels of empty identifiers")
	}
}
