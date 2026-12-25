package pseudo

import (
	"sort"
	"strings"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
)

// ShapedTokens returns every token of text that has the shape of a short
// hex pseudonym: one of the prefixes h-, d-, f-, u- and PF_ followed by
// twelve lower-case hex digits, standing on token boundaries, so that a
// letter or digit on either side makes it part of a longer word, unless
// the digit in front ends a percent-escape, "%20d-…", which delimits as it
// does for the restorer. The return path runs it over restored text:
// whatever still has this shape after the restore is a token the model
// wrote in the plugin's shape without a table row behind it, an invented
// name, a pseudonym recalled with slipped digits, or one of another
// conversation quoted from a file. A tagged address pseudonym counts as
// well, an address of the marker ranges with the tag of WithAddressTags
// behind it, a shape no real value has. The bare address shapes are left
// out, because real Tailscale and Docker values share them and would only
// add noise. The result keeps duplicates; the caller counts.
func ShapedTokens(text string) []string {
	spans := ShapedSpans(text, false)
	if len(spans) == 0 {
		return nil
	}
	out := make([]string, 0, len(spans))
	for _, s := range spans {
		out = append(out, text[s[0]:s[1]])
	}
	return out
}

// ShapedSpans returns the byte spans of the tokens ShapedTokens names, in
// order. escaped says text is the content of a JSON string as it stands on
// the wire, a fragment of a tool input: there the character in front of a
// token is what the escape sequence in front stands for, so a token at the
// beginning of a line, behind the two bytes of "\n", is a token. Read byte
// by byte, as before, the letter n hid every such token from the count,
// which is why the lines of a written file never showed in it.
func ShapedSpans(text string, escaped bool) [][2]int {
	out := hexSpans(text, escaped)
	if strings.IndexByte(text, detect.AddressTagSep) < 0 {
		return out
	}
	tagged := taggedSpans(text, escaped)
	if len(tagged) == 0 {
		return out
	}
	out = append(out, tagged...)
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

// hexSpans is ShapedSpans for the tokens with a prefix and hex digits.
func hexSpans(text string, escaped bool) [][2]int {
	var out [][2]int
	for i := 0; i < len(text); i++ {
		if !shapedBoundary(text, i, escaped) {
			continue
		}
		var n, width int
		switch {
		case i+1 < len(text) && text[i+1] == '-' && strings.IndexByte("hdfu", text[i]) >= 0:
			n, width = 2, HexShort
		case strings.HasPrefix(text[i:], PrefixSecret):
			n, width = len(PrefixSecret), HexSecret
		default:
			continue
		}
		end := i + n + width
		if end > len(text) || !isLowerHex(text[i+n:end]) {
			continue
		}
		if end < len(text) && continuesWord(text[end]) {
			continue
		}
		out = append(out, [2]int{i, end})
		i = end - 1
	}
	return out
}

// ShapedTail returns the length of the end of text that may still become a
// shaped token once more text follows: the beginning of one, "d-01", or a
// complete one that ends with the text, because the next byte may glue it
// to a word. It is 0 when the end of text is decided. The stream keeps that
// much of what it delivered, so that a token a fragment boundary cut in two
// is counted when its second half arrives.
func ShapedTail(text string, escaped bool) int {
	n := hexTail(text, escaped)
	if t := taggedTail(text, escaped); t > n {
		n = t
	}
	return n
}

// hexTail is ShapedTail for the tokens with a prefix and hex digits.
func hexTail(text string, escaped bool) int {
	longest := len(PrefixSecret) + HexSecret
	if n := 2 + HexShort; n > longest {
		longest = n
	}
	start := len(text) - longest
	if start < 0 {
		start = 0
	}
	for i := start; i < len(text); i++ {
		if shapedBoundary(text, i, escaped) && shapedPrefix(text[i:]) {
			return len(text) - i
		}
	}
	return 0
}

// shapedPrefix reports whether s is a shaped token or the beginning of one.
func shapedPrefix(s string) bool {
	if s == "" {
		return false
	}
	if strings.IndexByte("hdfu", s[0]) >= 0 {
		if len(s) == 1 {
			return true
		}
		if s[1] != '-' || len(s)-2 > HexShort {
			return false
		}
		return len(s) == 2 || isLowerHex(s[2:])
	}
	if len(s) <= len(PrefixSecret) {
		return strings.HasPrefix(PrefixSecret, s)
	}
	return strings.HasPrefix(s, PrefixSecret) && len(s)-len(PrefixSecret) <= HexSecret && isLowerHex(s[len(PrefixSecret):])
}

// shapedBoundary reports whether a token may begin at text[i]: nothing in
// front, or a character that does not continue a word.
func shapedBoundary(text string, i int, escaped bool) bool {
	if i == 0 {
		return true
	}
	if !continuesWord(text[i-1]) {
		return true
	}
	if detect.PercentEscapeEnds(text[:i]) {
		return true
	}
	if !escaped {
		return false
	}
	last, inside, _ := detect.JSONTail(text[:i])
	if inside {
		return false
	}
	return !(last >= 0x80 || last >= '0' && last <= '9' || last >= 'a' && last <= 'z' || last >= 'A' && last <= 'Z')
}

// continuesWord reports whether the byte c binds to a neighbouring token:
// an ASCII letter or digit, or a byte of a multi-byte rune, which is a
// letter in every script the model writes. It is the boundary rule of the
// restorer, so a token the restorer would not have touched is not counted
// either.
func continuesWord(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}
