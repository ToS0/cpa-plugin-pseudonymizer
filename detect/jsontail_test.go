package detect_test

import (
	"testing"
	"unicode/utf8"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
)

// JSONTail reads the end of JSON string content the way a decoder does: an
// escape sequence is one character, and a position inside one is no
// position at all. The cases are written as the bytes on the wire, so a
// backslash in a case is one backslash of the text.
func TestJSONTail(t *testing.T) {
	bs := `\`
	cases := []struct {
		text   string
		last   rune
		inside bool
		open   bool
	}{
		{"", 0, false, true},
		{"xyz", 'z', false, false},
		// Three hex digits and nothing in front: a "\u0" may precede them.
		{"abc", 'c', false, true},
		{"x ä", 'ä', false, false},
		{"a" + bs + "n", '\n', false, false},
		{"a" + bs + "t", '\t', false, false},
		{"a" + bs + "r", '\r', false, false},
		// b and f are hex digits as well as escape letters.
		{"a" + bs + "b", '\b', false, false},
		{"a" + bs + "f", '\f', false, false},
		{"a" + bs + `"`, '"', false, false},
		{"a" + bs + "/", '/', false, false},
		// An escaped backslash in front of a letter leaves the letter.
		{"a" + bs + bs + "n", 'n', false, false},
		{"a" + bs + bs + bs + "n", '\n', false, false},
		// A lone backslash is the beginning of an escape.
		{"a" + bs, 0, true, false},
		{"a" + bs + bs, '\\', false, false},
		{"a" + bs + bs + bs, 0, true, false},
		// The unicode escape, complete and cut short.
		{"x" + bs + "u000a", '\n', false, false},
		{"x" + bs + "u00e4", 'ä', false, false},
		{"x" + bs + "u00E4", 'ä', false, false},
		{"x" + bs + "u", 0, true, false},
		{"x" + bs + "u0", 0, true, false},
		{"x" + bs + "u00e", 0, true, false},
		{"x" + bs + "ud83d", utf8.RuneError, false, false},
		// Literal text that only looks like one.
		{"x" + bs + bs + "u00e4", '4', false, false},
		{"x" + bs + "u00e4b", 'b', false, false},
		{"xu00e4", '4', false, false},
		// What stands in front decides, and s does not hold it.
		{bs + "n", '\n', false, true},
		{"n", 'n', false, true},
		{bs, 0, true, true},
		{bs + bs, '\\', false, true},
		{"00e4", '4', false, true},
		{"u00e4", '4', false, true},
	}
	for _, c := range cases {
		last, inside, open := detect.JSONTail(c.text)
		if last != c.last || inside != c.inside || open != c.open {
			t.Errorf("JSONTail(%q) = %q, inside %v, open %v; want %q, %v, %v",
				c.text, last, inside, open, c.last, c.inside, c.open)
		}
	}
}
