package mapping

// The tests of this file hold what the table does with the tagged address
// pseudonyms of address_tags: the tagged spelling comes back, in upper case
// as well, in one piece or cut by fragment boundaries; the address part
// alone stays and is counted. The addresses are composed from numbers.

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
)

// tagGen hands out fixed pseudonyms per value.
type tagGen map[string]string

func (g tagGen) Pseudonym(_ detect.Kind, value string, _ int) string { return g[value] }

func taggedTable(t *testing.T) (table *Table, v4, p4, a4, v6, a6 string) {
	t.Helper()
	v4 = netip.AddrFrom4([4]byte{192, 168, 77, 11}).String()
	a4 = netip.AddrFrom4([4]byte{100, 70, 3, 33}).String()
	p4 = a4 + string(rune(detect.AddressTagSep)) + "ab12"
	v6 = netip.AddrFrom16([16]byte{0x2a, 0x0f, 15: 0x17}).String()
	a6 = netip.AddrFrom16([16]byte{0xfd, 0xff, 0x50, 0x46, 0x53, 0x46, 0x12, 0x34, 15: 0x09}).String()
	table = NewTable(tagGen{v4: p4, v6: a6 + string(rune(detect.AddressTagSep)) + "cd34"})
	table.Lookup(detect.KindIPv4, v4)
	table.Lookup(detect.KindIPv6, v6)
	return table, v4, p4, a4, v6, a6
}

func TestUntagged_Count(t *testing.T) {
	table, v4, p4, a4, v6, a6 := taggedTable(t)
	upper := a4 + string(rune(detect.AddressTagSep)) + "AB12"
	for _, c := range []struct {
		name, text, want string
		untagged         uint64
	}{
		{"tagged", "ziel " + p4 + " ende", "ziel " + v4 + " ende", 0},
		{"tagged in upper case", "ziel " + upper + " ende", "ziel " + v4 + " ende", 0},
		{"alone", "ziel " + a4 + " ende", "", 1},
		{"with a port", "ziel " + a4 + ":22 ende", "", 1},
		{"end of a sentence", "ziel " + a4 + ". Ende", "", 1},
		{"whole text", a4, "", 1},
		{"IPv6 in brackets", "[" + a6 + "]:22", "", 1},
		{"longer address", "ziel " + a4 + ".5 ende", "", 0},
		{"longer IPv6 address", "ziel " + a6 + ":5 ende", "", 0},
		{"glued right", "ziel " + a4 + "5 ende", "", 0},
		{"glued left", "ziel x" + a4 + " ende", "", 0},
	} {
		before := table.Untagged()
		out, changed := table.Restorer().Restore(c.text, false)
		if c.want == "" {
			if changed {
				t.Errorf("%s: restored", c.name)
			}
		} else if out != c.want {
			t.Errorf("%s: not restored", c.name)
		}
		if got := table.Untagged() - before; got != c.untagged {
			t.Errorf("%s: untagged %d, want %d", c.name, got, c.untagged)
		}
	}
	if !table.Knows(upper) {
		t.Errorf("Knows does not take the tag in upper case")
	}
	_ = v6
}

// A fragment boundary anywhere in a tagged pseudonym, in its address part,
// in front of the separator or inside the tag, holds the piece back until
// the next fragment decides; an address part that turns out to stand alone
// goes out unrestored and counted.
func TestUntagged_Holdback(t *testing.T) {
	table, v4, p4, a4, _, _ := taggedTable(t)
	cuts := []int{3, len(a4) - 1, len(a4), len(a4) + 1, len(a4) + 3, len(p4) - 1}
	for _, cut := range cuts {
		text := "ziel " + p4 + " ende"
		at := len("ziel ") + cut
		tail := NewTail(table.Restorer())
		first, _ := tail.Push(text[:at], false)
		second, _ := tail.Push(text[at:], false)
		rest, _ := tail.Flush(false)
		if got := first + second + rest; got != "ziel "+v4+" ende" {
			t.Errorf("cut after %d bytes of the pseudonym: not restored", cut)
		}
	}
	before := table.Untagged()
	tail := NewTail(table.Restorer())
	first, _ := tail.Push("ziel "+a4, false)
	second, _ := tail.Push(" ende", false)
	rest, _ := tail.Flush(false)
	if got := first + second + rest; got != "ziel "+a4+" ende" || strings.Contains(first, a4) {
		t.Errorf("the address part alone was changed or not held back")
	}
	if table.Untagged()-before != 1 {
		t.Errorf("the address part alone was counted %d times, want once", table.Untagged()-before)
	}
}
