package pseudo_test

import (
	"strings"
	"testing"

	"github.com/ToS0/cpa-plugin-pseudonymizer/pseudo"
)

// In a fragment of a tool input the character in front of a token is what
// the escape sequence stands for. A token at the beginning of a line stands
// behind a backslash and the letter n, and it is a token; the same bytes as
// plain text are a word that goes on.
func TestShapedSpans_EscapedReadsEscapes(t *testing.T) {
	tok := "d-" + strings.Repeat("ab", 6)
	bs := `\`
	cases := []struct {
		name          string
		text          string
		escaped, want int
	}{
		{"line feed in front", "a" + bs + "n" + tok, 1, 0},
		{"tab in front, line feed behind", "a" + bs + "t" + tok + bs + "n", 1, 0},
		{"line feed as unicode escape", "a" + bs + "u000a" + tok, 1, 0},
		{"escaped backslash, then a line feed", "a" + bs + bs + bs + "n" + tok, 1, 0},
		{"escaped backslash, then the letter n", "a" + bs + bs + "n" + tok, 0, 0},
		{"letter as unicode escape", "a" + bs + "u00e4" + tok, 0, 0},
		{"letter in front", "xn" + tok, 0, 0},
		{"quote in front", `x "` + tok + `"`, 1, 1},
		{"at the beginning", tok + " x", 1, 1},
	}
	for _, c := range cases {
		if got := len(pseudo.ShapedSpans(c.text, true)); got != c.escaped {
			t.Errorf("%s: escaped: %d tokens in %q, want %d", c.name, got, c.text, c.escaped)
		}
		if got := len(pseudo.ShapedSpans(c.text, false)); got != c.want {
			t.Errorf("%s: plain: %d tokens in %q, want %d", c.name, got, c.text, c.want)
		}
	}
	text := "see " + tok + " and " + tok
	spans := pseudo.ShapedSpans(text, false)
	if len(spans) != 2 || text[spans[0][0]:spans[0][1]] != tok || text[spans[1][0]:spans[1][1]] != tok {
		t.Fatalf("spans = %v", spans)
	}
	if got := pseudo.ShapedTokens(text); len(got) != 2 || got[0] != tok {
		t.Fatalf("ShapedTokens = %v", got)
	}
}

// ShapedTail is the end of a text that more text may still turn into a
// token: the beginning of one, or a complete one the next byte could glue
// to a word. Everything else is decided.
func TestShapedTail(t *testing.T) {
	tok := "d-" + strings.Repeat("ab", 6)
	secret := pseudo.PrefixSecret + strings.Repeat("0", pseudo.HexSecret)
	bs := `\`
	cases := []struct {
		text    string
		escaped bool
		want    int
	}{
		{"", false, 0},
		{"abc ", false, 0},
		{"abc d", false, 1},
		{"and", false, 0},
		{"abc d-", false, 2},
		{"abc d-01", false, 4},
		{"abc d-0g", false, 0},
		{"abc d_", false, 0},
		{"abc " + tok, false, len(tok)},
		{"abc " + tok + " ", false, 0},
		{"abc " + tok + "0", false, 0},
		{"abc x" + tok[:5], false, 0},
		{"abc P", false, 1},
		{"abc " + secret[:5], false, 5},
		{"abc " + secret, false, len(secret)},
		{"abc " + secret + "/", false, 0},
		{tok[:3], false, 3},
		{"a" + bs + "n" + tok[:4], true, 4},
		{"a" + bs + "n" + tok[:4], false, 0},
		{"a" + bs + bs + "n" + tok[:4], true, 0},
	}
	for _, c := range cases {
		if got := pseudo.ShapedTail(c.text, c.escaped); got != c.want {
			t.Errorf("ShapedTail(%q, %v) = %d, want %d", c.text, c.escaped, got, c.want)
		}
	}
}
