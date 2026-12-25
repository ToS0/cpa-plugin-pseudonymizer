package detect_test

import (
	"strings"
	"testing"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
)

// spansOf returns the span of every occurrence of tok in text, the way the
// mapping table reports where its pseudonyms stand.
func spansOf(text, tok string) [][2]int {
	var out [][2]int
	for i := 0; ; {
		j := strings.Index(text[i:], tok)
		if j < 0 {
			return out
		}
		out = append(out, [2]int{i + j, i + j + len(tok)})
		i += j + len(tok)
	}
}

// A bare token is a path by its shape, and the first pass of a request
// changes the shape where it replaces a term in the first segment: the host
// in front of a slash becomes a pseudonym without a dot, and what bareShape
// took for a host path is a bare path with a file extension to a second
// look. The second pass of the same request, Settled, must find nothing in
// such a token, or it replaces what the first pass left and the output of
// the first pass does not stay byte for byte. A first pass over the same
// text finds the directories: there the pseudonym comes from a file or a
// quote, and the directory behind it is one nobody has seen.
func TestComposite_SettledLeavesBareTokenBehindPseudonym(t *testing.T) {
	paths := newPaths(t, detect.PathsConfig{ReplaceUnknown: true})
	const tok = "PSEUDONYM"
	cases := []struct {
		name, text, first, second string
	}{
		{"the pseudonym is the first segment",
			tok + "/kunde/ablage/notiz.txt", "path_segment:kunde path_segment:ablage", ""},
		{"the pseudonym stands behind a prefix in the first segment",
			"backup-" + tok + "/kunde/x.tar", "path_segment:kunde", ""},
		{"a directory, slash at the end",
			tok + "/kunde/", "path_segment:kunde", ""},
		{"an anchored path is not judged by its shape",
			"/home/" + tok + "/kunde/notiz.txt", "path_segment:kunde", "path_segment:kunde"},
		{"nor is a path under the home directory",
			"~/" + tok + "/kunde/notiz.txt", "path_segment:kunde", "path_segment:kunde"},
		{"the pseudonym in a later segment leaves the first to the rules",
			"kunde/" + tok + "/notiz.txt", "path_segment:kunde", "path_segment:kunde"},
		{"the path behind a settled one is scanned",
			tok + "/kunde/a.txt und ablage/akten/b.txt",
			"path_segment:kunde path_segment:ablage path_segment:akten", "path_segment:ablage path_segment:akten"},
		{"no pseudonym in the text",
			"kunde/ablage/notiz.txt", "path_segment:kunde path_segment:ablage", "path_segment:kunde path_segment:ablage"},
	}
	for _, c := range cases {
		for _, settled := range []bool{false, true} {
			det := &detect.Composite{
				Layers:  []detect.Detector{paths},
				Inert:   func(text string) [][2]int { return spansOf(text, tok) },
				Settled: settled,
			}
			want := c.first
			if settled {
				want = c.second
			}
			got := det.Scan(c.text)
			assertDisjointSorted(t, c.text, got)
			if values(got) != want {
				t.Errorf("%s, settled=%v: Scan(%q) = %q, want %q", c.name, settled, c.text, values(got), want)
			}
		}
	}
}

// Without spans there is nothing an earlier pass rewrote, and Settled
// changes nothing: the text between the two hooks that the first pass never
// saw is scanned like any other.
func TestComposite_SettledWithoutPseudonymsScansAsEver(t *testing.T) {
	paths := newPaths(t, detect.PathsConfig{ReplaceUnknown: true})
	det := &detect.Composite{Layers: []detect.Detector{paths}, Settled: true}
	const text = "kunde/ablage/notiz.txt"
	if got, want := values(det.Scan(text)), "path_segment:kunde path_segment:ablage"; got != want {
		t.Fatalf("Scan(%q) = %q, want %q", text, got, want)
	}
}
