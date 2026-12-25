package detect

import "unicode/utf8"

// JSONTail looks at the end of s, a piece of the content of a JSON string as
// it stands on the wire, and reports what a JSON decoder has read when it
// arrives there. The return path needs it for the fragments of a tool input,
// which reach the plugin in JSON string encoding: there a line break is the
// two bytes of "\n", and a boundary rule that reads the byte in front of a
// token would take the letter n for the end of a word.
//
//   - inside: s ends within an escape sequence, a lone backslash, "\u" or
//     "\u" with fewer than four hex digits behind it. The next byte belongs
//     to the escape and begins nothing of its own.
//   - otherwise last is the character the decoder read last: the literal
//     rune, or the character an escape stands for, the line feed of "\n" and
//     the letter of "ä". A surrogate half comes back as utf8.RuneError,
//     which is no letter.
//
// open is true when the answer rests on bytes in front of s: s is empty, or
// a run of backslashes or the hex digits of a possible "\u" reach its
// beginning, so whether a backslash escapes or is escaped cannot be told
// from s alone. A caller that holds the text in front retries with it; one
// that holds none takes the answer as it is, which reads s as the beginning
// of the string.
func JSONTail(s string) (last rune, inside, open bool) {
	n := len(s)
	if n == 0 {
		return 0, false, true
	}
	if k := backslashesBefore(s, n); k > 0 {
		// An odd run leaves one backslash that begins an escape; an even
		// run is that many halves of escaped backslashes.
		if k%2 == 1 {
			return 0, true, k == n
		}
		return '\\', false, k == n
	}

	// "\u" with up to four hex digits behind it. Five or more hex digits
	// in a row end in a literal one whatever stands in front of them.
	h := 0
	for h < 5 && h < n && isHexByte(s[n-1-h]) {
		h++
	}
	if h <= 4 {
		u := n - 1 - h
		switch {
		case u < 0:
			open = true
		case s[u] == 'u':
			k := backslashesBefore(s, u)
			if k == u {
				open = true
			}
			if k%2 == 1 {
				if h < 4 {
					return 0, true, open
				}
				return hexRune(s[n-4:]), false, open
			}
		}
	}

	k := backslashesBefore(s, n-1)
	if k == n-1 {
		open = true
	}
	if k%2 == 1 {
		switch s[n-1] {
		case 'n':
			return '\n', false, open
		case 't':
			return '\t', false, open
		case 'r':
			return '\r', false, open
		case 'b':
			return '\b', false, open
		case 'f':
			return '\f', false, open
		}
		// The quote, the slash, and whatever an encoder should not have
		// escaped: the character itself.
		return rune(s[n-1]), false, open
	}
	last, _ = utf8.DecodeLastRuneInString(s)
	return last, false, open
}

// backslashesBefore counts the backslashes that stand in a row directly in
// front of s[end].
func backslashesBefore(s string, end int) int {
	k := 0
	for end-1-k >= 0 && s[end-1-k] == '\\' {
		k++
	}
	return k
}

// hexRune reads four hex digits as the code unit of a "\u" escape.
func hexRune(s string) rune {
	var r rune
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			r = r<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		default:
			r = r<<4 | rune(c-'A'+10)
		}
	}
	if r >= 0xD800 && r <= 0xDFFF {
		return utf8.RuneError
	}
	return r
}
