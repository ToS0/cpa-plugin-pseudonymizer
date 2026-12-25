package mapping_test

import (
	"strings"
	"testing"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
	"github.com/ToS0/cpa-plugin-pseudonymizer/mapping"
)

// escapedTable is a table with a directory, a host and a person row. The
// person pseudonym is "tim" on purpose: behind a backslash its first letter
// is the tab escape.
func escapedTable(t *testing.T) (tb *mapping.Table, dir, host, person string) {
	t.Helper()
	tb = mapping.NewTable(genFunc(func(_ detect.Kind, value string, _ int) string {
		return map[string]string{
			"kunden":     "d-" + strings.Repeat("a", 12),
			"athene.lan": "h-" + strings.Repeat("b", 12),
			"markus":     "tim",
		}[value]
	}))
	dir = tb.Lookup(detect.KindPathSegment, "kunden")
	host = tb.Lookup(detect.KindHost, "athene.lan")
	person = tb.Lookup(detect.KindPerson, "markus")
	return tb, dir, host, person
}

// A tool input reaches the return path in JSON string encoding, where a
// line break is a backslash and the letter n. The boundary rule has to read
// the line break, not the letter: this is the regression test for a
// fault in which every pseudonym at the beginning of a
// line of a written file, of a heredoc or behind a tab stayed a pseudonym on
// the disk, and no counter saw it.
func TestRestorer_EscapedTextReadsEscapes(t *testing.T) {
	tb, dir, host, person := escapedTable(t)
	r := tb.Restorer()
	bs := `\`
	cases := []struct{ name, in, want string }{
		{"line feed in front", "a" + bs + "n" + dir + "/akte.txt", "a" + bs + "nkunden/akte.txt"},
		{"tab in front", "a" + bs + "t" + host + ":", "a" + bs + "tathene.lan:"},
		{"carriage return in front", "a" + bs + "r" + bs + "n" + host, "a" + bs + "r" + bs + "nathene.lan"},
		{"person at the line start", "a" + bs + "n" + person + " schreibt", "a" + bs + "nmarkus schreibt"},
		{"two lines", bs + "n" + dir + bs + "n" + dir + bs + "n", bs + "nkunden" + bs + "nkunden" + bs + "n"},
		{"quote in front", "x " + bs + `"` + dir + bs + `"`, "x " + bs + `"kunden` + bs + `"`},
		{"line feed as unicode escape", "a" + bs + "u000a" + dir, "a" + bs + "u000akunden"},
		{"escaped backslash, then a line feed", "a" + bs + bs + bs + "n" + dir, "a" + bs + bs + bs + "nkunden"},
		// What still continues a word stays as it is.
		{"escaped backslash, then the letter n", "a" + bs + bs + "n" + dir, "a" + bs + bs + "n" + dir},
		{"letter as unicode escape", "a" + bs + "u00e4" + dir, "a" + bs + "u00e4" + dir},
		{"letter in front", "xn" + dir, "xn" + dir},
		// The t of the tab escape begins no name: a tab in front of "im".
		{"escape letter is not a pseudonym", "a" + bs + "tim Haus", "a" + bs + "tim Haus"},
		{"a name behind the tab", "a" + bs + "ttim da", "a" + bs + "tmarkus da"},
	}
	for _, c := range cases {
		got, _ := r.Restore(c.in, true)
		if got != c.want {
			t.Errorf("%s: Restore(%q, escaped) = %q, want %q", c.name, c.in, got, c.want)
		}
	}

	// The same bytes as plain text are a backslash and a letter, and the
	// letter continues a word as it always did.
	plain := "a" + bs + "n" + dir
	if got, changed := r.Restore(plain, false); changed || got != plain {
		t.Errorf("Restore(%q, plain) = %q, changed %v; want it untouched", plain, got, changed)
	}
	if got, _ := r.Restore("a\n"+dir, false); got != "a\nkunden" {
		t.Errorf("a real line break in plain text: got %q", got)
	}
}

// The stream cuts a tool input anywhere. However the fragments fall, the
// tail must deliver what the whole text restores to: the holdback has to
// read the escapes the way the restore does, and the edge has to carry an
// escape across the cut.
func TestTail_EscapedFragmentsMatchWholeText(t *testing.T) {
	tb, dir, host, person := escapedTable(t)
	bs := `\`
	whole := `{"content":"` + person + bs + "n" + dir + "/a.txt" + bs + "n" + bs + "t" + host + " x" +
		bs + bs + bs + "n" + dir + bs + "u000a" + dir + bs + bs + "n" + dir + bs + "tim Haus" + `"}`
	want, _ := tb.Restorer().Restore(whole, true)
	if !strings.Contains(want, bs+"nkunden/a.txt") || !strings.Contains(want, bs+"tathene.lan x") ||
		!strings.Contains(want, bs+bs+"n"+dir) || !strings.Contains(want, bs+"tim Haus") {
		t.Fatalf("whole text restored to %q", want)
	}
	for i := 1; i < len(whole); i++ {
		for j := i; j < len(whole); j++ {
			tail := mapping.NewTail(tb.Restorer())
			var got strings.Builder
			for _, piece := range []string{whole[:i], whole[i:j], whole[j:]} {
				if piece == "" {
					continue
				}
				out, _ := tail.Push(piece, true)
				got.WriteString(out)
			}
			out, _ := tail.Flush(true)
			got.WriteString(out)
			if got.String() != want {
				t.Fatalf("cut at %d and %d: got %q, want %q", i, j, got.String(), want)
			}
		}
	}
}

// Glued counts the pseudonyms in a hex shape the boundary rule left alone,
// by side. A person pseudonym inside a longer word is that word and is not
// counted.
func TestTable_GluedCountsShapedPseudonymsLeftAlone(t *testing.T) {
	tb, dir, host, person := escapedTable(t)
	r := tb.Restorer()
	for _, text := range []string{
		"x" + dir + " ",         // glued in front
		host + "2 ",             // glued behind
		"op" + person + "al ",   // a word
		person + "mer ",         // a word
		"see " + dir + " alone", // restored
	} {
		r.Restore(text, false)
	}
	if left, right := tb.Glued(); left != 1 || right != 1 {
		t.Fatalf("Glued() = %d, %d; want 1, 1", left, right)
	}
}
