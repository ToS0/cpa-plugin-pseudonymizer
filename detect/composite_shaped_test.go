package detect_test

import (
	"testing"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
)

// The hex shape of a pseudonym is the plugin's own, so a token of that shape
// stands whichever table issued it, see Composite.Shaped. Its span keeps
// every match off as an Inert span does, in the first pass and in the
// second, but the second pass does not judge a bare token by it: the
// directory behind a foreign pseudonym is found as in the first pass, as
// the decision behind Settled demands. Only a pseudonym of the table, an
// Inert span, settles the token.
func TestComposite_ShapedSpansExcludeButDoNotSettle(t *testing.T) {
	paths := newPaths(t, detect.PathsConfig{ReplaceUnknown: true})
	foreign := "d-" + "5a1f0c3e9b27"
	text := foreign + "/ablage/notiz.txt"
	shaped := func(s string) [][2]int { return spansOf(s, foreign) }

	plain := &detect.Composite{Layers: []detect.Detector{paths}}
	if got, want := values(plain.Scan(text)), "path_segment:"+foreign+" path_segment:ablage"; got != want {
		t.Fatalf("without Shaped: Scan(%q) = %q, want %q", text, got, want)
	}

	for _, settled := range []bool{false, true} {
		det := &detect.Composite{Layers: []detect.Detector{paths}, Shaped: shaped, Settled: settled}
		if got, want := values(det.Scan(text)), "path_segment:ablage"; got != want {
			t.Errorf("settled=%v: Scan(%q) = %q, want %q", settled, text, got, want)
		}
	}

	det := &detect.Composite{Layers: []detect.Detector{paths}, Inert: shaped, Shaped: shaped, Settled: true}
	if got := values(det.Scan(text)); got != "" {
		t.Errorf("settled over a pseudonym of the table: Scan(%q) = %q, want nothing", text, got)
	}
}

// Shaped and Inert spans overlap, because a pseudonym of the table has the
// hex shape itself, and touch where pseudonyms stand in a run. The union
// keeps every match off that overlaps either list, and none that only
// borders one.
func TestComposite_ShapedAndInertSpansJoin(t *testing.T) {
	paths := newPaths(t, detect.PathsConfig{ReplaceUnknown: true})
	own := "d-" + "0b7e44c1a9d2"
	foreign := "d-" + "5a1f0c3e9b27"
	text := own + "/" + foreign + "/ablage/" + foreign + "/notiz.txt"
	det := &detect.Composite{
		Layers: []detect.Detector{paths},
		Inert:  func(s string) [][2]int { return spansOf(s, own) },
		Shaped: func(s string) [][2]int { return append(spansOf(s, own), spansOf(s, foreign)...) },
	}
	if got, want := values(det.Scan(text)), "path_segment:ablage"; got != want {
		t.Fatalf("Scan(%q) = %q, want %q", text, got, want)
	}
}
