package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
	"github.com/ToS0/cpa-plugin-pseudonymizer/mapping"
	"github.com/ToS0/cpa-plugin-pseudonymizer/payload"
	"github.com/ToS0/cpa-plugin-pseudonymizer/pseudo"
	log "github.com/sirupsen/logrus"
)

// This file holds what the log lines say beyond their counts, so that a
// fault seen at a client can be traced: which conversation a line belongs
// to, which request, and what the plugin knows about a token in its own
// shape that no table row explains. Nothing here writes a value. A
// conversation and a request appear as the first digits of a hash over
// their identifiers, a token as the first digits of a hash over itself. The
// same hashes can be computed over a client's transcript, which is how a
// line of the log finds its place there.

// shortHash returns the first n hex digits of the SHA-256 of s.
func shortHash(s string, n int) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:n]
}

// sessionLabel names a conversation in the log: eight hex digits of the hash
// over the identifier the client sent. For Claude Code that identifier is the
// session id, which is also the name of the transcript file, so the label
// can be computed from the file name. "-" when there is no identifier.
func sessionLabel(id string) string {
	if id == "" {
		return "-"
	}
	return shortHash(id, 8)
}

// requestLabel names a request in the log by the host's request id. The line
// of the way out and the line of the way back carry the same label.
func requestLabel(requestID string) string {
	if requestID == "" {
		return "-"
	}
	return shortHash(requestID, 8)
}

// tokenLabel names a token in the plugin's shape: six hex digits of its hash.
func tokenLabel(token string) string {
	return shortHash(token, 6)
}

// issuedLog remembers which conversation was handed which pseudonym, for
// the pseudonyms in the hex shapes pseudo.ShapedSpans finds, and nothing
// else: the key is a checksum of the token, the value the label of the
// conversation. The return path asks it about a token no table row
// explains. A token it knows was handed out, to this conversation, whose
// table has since been rebuilt without the value, or to another one, from
// which it came by way of a file or a pasted text; a token it does not know
// was never handed out by this process, which is an invented name or one
// recalled with slipped digits.
//
// The memory is two generations. A generation is closed after issuedPeriod,
// or earlier when it holds issuedLimit tokens, and the one before it is
// dropped, so a token is remembered for between one and two periods and the
// memory is bounded without a sweep. It lives in the runtimeState and does
// not outlive the process: after a restart every token is unknown to it
// until its conversation sends the next request.
type issuedLog struct {
	mu     sync.Mutex
	cur    map[uint64]uint32
	old    map[uint64]uint32
	turned time.Time
	now    func() time.Time
}

const (
	issuedPeriod = 84 * time.Hour
	issuedLimit  = 400000
)

func newIssuedLog() *issuedLog {
	return &issuedLog{cur: make(map[uint64]uint32), now: time.Now}
}

// turnLocked closes the current generation when it is old or full.
func (l *issuedLog) turnLocked() {
	now := l.now()
	if l.turned.IsZero() {
		l.turned = now
		return
	}
	if now.Sub(l.turned) < issuedPeriod && len(l.cur) < issuedLimit {
		return
	}
	l.old, l.cur, l.turned = l.cur, make(map[uint64]uint32), now
}

// note records the shaped tokens of a pseudonym as handed to the
// conversation label. An e-mail pseudonym is two tokens, its address part
// and its domain part.
func (l *issuedLog) note(label, pseudonym string) {
	if l == nil {
		return
	}
	spans := pseudo.ShapedSpans(pseudonym, false)
	if len(spans) == 0 {
		return
	}
	bits, err := strconv.ParseUint(label, 16, 32)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.turnLocked()
	for _, s := range spans {
		l.cur[tokenSum(pseudonym[s[0]:s[1]])] = uint32(bits)
	}
}

// who returns the label of the conversation token was handed to, and false
// when the memory does not hold it.
func (l *issuedLog) who(token string) (string, bool) {
	if l == nil {
		return "", false
	}
	sum := tokenSum(token)
	l.mu.Lock()
	defer l.mu.Unlock()
	bits, ok := l.cur[sum]
	if !ok {
		bits, ok = l.old[sum]
	}
	if !ok {
		return "", false
	}
	return fmt.Sprintf("%08x", bits), true
}

func tokenSum(token string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(token))
	return h.Sum64()
}

// unknownDetail sorts the tokens a response carried in the plugin's shape
// without a table row by what the plugin knows about them. Each token is
// counted once, whatever its number of occurrences.
type unknownDetail struct {
	// parts: the address part or the domain part of an e-mail pseudonym of
	// this conversation, written alone. The table has a row for the whole
	// address only.
	parts int
	// self: handed to this conversation, and the table has no row for it
	// now. The table was dropped after its TTL and rebuilt from a body that
	// no longer holds the value, while the model still has the pseudonym.
	self int
	// other: handed to another conversation, named in from. The token came
	// in with a file or a text that conversation left behind.
	other int
	// fresh: never handed out as far as the memory reaches. An invented
	// name, or a pseudonym recalled with slipped digits.
	fresh int
	ids   []string
	from  []string
}

// idsShown and fromShown bound the lists in a log line.
const (
	idsShown  = 8
	fromShown = 4
)

func describeUnknown(unknown map[string]int, table *mapping.Table, issued *issuedLog) unknownDetail {
	var d unknownDetail
	if len(unknown) == 0 {
		return d
	}
	own := ""
	var emails []string
	if table != nil {
		own = table.Label()
		for _, e := range table.Entries() {
			if e.Kind == detect.KindEmail {
				emails = append(emails, e.Pseudonym)
			}
		}
	}
	from := map[string]bool{}
	for tok := range unknown {
		d.ids = append(d.ids, tokenLabel(tok))
		who, known := issued.who(tok)
		switch {
		case partOfAddress(emails, tok):
			d.parts++
		case known && who == own:
			d.self++
		case known:
			d.other++
			from[who] = true
		default:
			d.fresh++
		}
	}
	sort.Strings(d.ids)
	if len(d.ids) > idsShown {
		d.ids = append(d.ids[:idsShown], "+"+strconv.Itoa(len(d.ids)-idsShown))
	}
	for label := range from {
		d.from = append(d.from, label)
	}
	sort.Strings(d.from)
	if len(d.from) > fromShown {
		d.from = append(d.from[:fromShown], "+"+strconv.Itoa(len(d.from)-fromShown))
	}
	return d
}

// partOfAddress reports whether tok is the address part or the domain part
// of one of the e-mail pseudonyms, "u-…" or "d-…" of "u-…@d-….invalid".
func partOfAddress(emails []string, tok string) bool {
	for _, p := range emails {
		if strings.HasPrefix(p, tok+"@") || strings.Contains(p, "@"+tok+".") || strings.HasSuffix(p, "@"+tok) {
			return true
		}
	}
	return false
}

// add writes the detail into the fields of a log line.
func (d unknownDetail) add(fields log.Fields) {
	fields["unknown_parts"] = d.parts
	fields["unknown_self"] = d.self
	fields["unknown_other"] = d.other
	fields["unknown_new"] = d.fresh
	fields["unknown_ids"] = strings.Join(d.ids, ",")
	if len(d.from) > 0 {
		fields["unknown_from"] = strings.Join(d.from, ",")
	}
}

// forwardPlace names where in a request body a replacement happened, for the
// field replaced_at of the forward lines: "system" and "tools" for the two
// parts every turn repeats, and for a message the role of its author,
// "user" or "assistant", with ".last" for the newest message and ".first"
// for the one the conversation opens with. Everything else is "other". The
// name is built from the path alone, protocol keys and positions, never
// from a value. The line of the second pass says with it where the text
// stood that came in between the two hooks.
func forwardPlace(path payload.Path, roles []string) string {
	if len(path) == 0 {
		return "other"
	}
	switch path[0] {
	case "system", "tools":
		return path[0]
	case "messages":
		if len(path) < 2 {
			return "message"
		}
		i, err := strconv.Atoi(path[1])
		if err != nil || i < 0 || i >= len(roles) {
			return "message"
		}
		role := roles[i]
		if role != "user" && role != "assistant" {
			role = "message"
		}
		switch i {
		case len(roles) - 1:
			return role + ".last"
		case 0:
			return role + ".first"
		}
		return role
	}
	return "other"
}

// formatPlaces renders a count by place, "text=1 tool:Bash=2", in a stable
// order.
func formatPlaces(places map[string]int) string {
	keys := make([]string, 0, len(places))
	for k := range places {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+strconv.Itoa(places[k]))
	}
	return strings.Join(parts, " ")
}

// placeName keeps a tool name fit for a log field: letters, digits and the
// few signs tool names are built with, and not longer than a line can bear.
func placeName(name string) string {
	var b strings.Builder
	for i := 0; i < len(name) && b.Len() < 48; i++ {
		c := name[i]
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '-' || c == '.' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// nameTable gives the table of a conversation its label for the log and
// makes it report what it hands out to the memory of issued pseudonyms.
func (p *pseudonymizerPlugin) nameTable(table *mapping.Table, session pseudo.Session) {
	label := sessionLabel(session.ID)
	table.SetLabel(label)
	if p.rt == nil || p.rt.issued == nil {
		return
	}
	issued := p.rt.issued
	table.SetIssued(func(pseudonym string) { issued.note(label, pseudonym) })
}

// tableLabel is the label of a table for a log line, "-" for a table that
// was never named, which is one built outside the forward pass.
func tableLabel(table *mapping.Table) string {
	if table == nil {
		return "-"
	}
	if label := table.Label(); label != "" {
		return label
	}
	return "-"
}
