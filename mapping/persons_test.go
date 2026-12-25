package mapping_test

import (
	"strconv"
	"strings"
	"testing"
	"unicode"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
	"github.com/ToS0/cpa-plugin-pseudonymizer/mapping"
)

// personGen renders persons the way the real person renderer does in the
// respects that matter here: the value is lower-cased before it selects a
// name, and the case of the value carries over to the name. names lists,
// per lower-cased value, the name of each attempt; a value without a list
// gets "namex" plus the attempt. Every other kind renders kind:value:attempt.
type personGen map[string][]string

func (g personGen) Pseudonym(kind detect.Kind, value string, attempt int) string {
	if kind != detect.KindPerson {
		return string(kind) + ":" + value + ":" + strconv.Itoa(attempt)
	}
	name := "namex" + strconv.Itoa(attempt)
	if list := g[strings.ToLower(value)]; attempt < len(list) {
		name = list[attempt]
	}
	return carry(name, value)
}

func carry(name, value string) string {
	r := []rune(value)
	switch {
	case value == strings.ToUpper(value):
		return strings.ToUpper(name)
	case unicode.IsUpper(r[0]):
		return strings.ToUpper(name[:1]) + name[1:]
	}
	return name
}

// collidingPersons is a generator under which the persons "persona" and
// "personb" both draw "nameone" on attempt 0 and part on attempt 1.
var collidingPersons = personGen{
	"persona": {"nameone", "nametwo", "namefour"},
	"personb": {"nameone", "namethree", "namefive"},
	"personc": {"nameone", "namesix", "nameseven"},
}

// TestPersons_ReservationIgnoresInsertOrder:
// a table built again after its TTL took the order of the first request
// after the gap, and two persons that draw the same name traded names in
// the middle of the conversation. With the reservation both builds agree.
func TestPersons_ReservationIgnoresInsertOrder(t *testing.T) {
	list := mapping.NewPersons([]string{"persona", "personb"})

	before := mapping.NewTable(collidingPersons)
	before.SetPersons(list)
	a1 := before.Lookup(detect.KindPerson, "persona")
	b1 := before.Lookup(detect.KindPerson, "personb")

	after := mapping.NewTable(collidingPersons)
	after.SetPersons(list)
	b2 := after.Lookup(detect.KindPerson, "personb")
	a2 := after.Lookup(detect.KindPerson, "persona")

	if a1 != a2 || b1 != b2 {
		t.Fatalf("names depend on the order: first build persona=%q personb=%q, second persona=%q personb=%q", a1, b1, a2, b2)
	}
	if a1 != "nameone" || b1 != "namethree" {
		t.Fatalf("persona=%q personb=%q, want nameone and namethree: the earlier person of the list keeps attempt 0", a1, b1)
	}

	// The control: without the list the table keeps the old rule, and the
	// person named first takes the name. The generator above really
	// collides, so the assertions above are not vacuous.
	old := mapping.NewTable(collidingPersons)
	if b := old.Lookup(detect.KindPerson, "personb"); b != "nameone" {
		t.Fatalf("without a reservation personb = %q, want nameone", b)
	}
}

// TestPersons_CaseVariantOfAnotherPersonIsACollision: carryCase gives a
// capitalized original a capitalized name, and the table compared names
// byte for byte. Two persons could hold "nameone" and "Nameone", which the
// model reads as one person; on the way back the case it wrote decided
// which of the two the text named.
func TestPersons_CaseVariantOfAnotherPersonIsACollision(t *testing.T) {
	tb := mapping.NewTable(collidingPersons)
	a := tb.Lookup(detect.KindPerson, "persona")
	b := tb.Lookup(detect.KindPerson, "Personb")
	if strings.EqualFold(a, b) {
		t.Fatalf("two persons share a name up to case: %q and %q", a, b)
	}
	if b != "Namethree" {
		t.Fatalf("Personb = %q, want Namethree", b)
	}
	// The same person in another case keeps its name in that case.
	if up := tb.Lookup(detect.KindPerson, "PERSONA"); up != "NAMEONE" {
		t.Fatalf("PERSONA = %q, want NAMEONE", up)
	}
}

// TestPersons_UnlistedPersonLeavesReservedNamesAlone: a person that no
// literal of the list names, a hit of a regex term, must not take a name
// reserved for a listed person, or the listed one would move as soon as the
// unlisted one came first.
func TestPersons_UnlistedPersonLeavesReservedNamesAlone(t *testing.T) {
	tb := mapping.NewTable(collidingPersons)
	tb.SetPersons(mapping.NewPersons([]string{"persona"}))
	c := tb.Lookup(detect.KindPerson, "personc")
	a := tb.Lookup(detect.KindPerson, "persona")
	if a != "nameone" {
		t.Fatalf("persona = %q, want its reserved nameone", a)
	}
	if c != "namesix" {
		t.Fatalf("personc = %q, want namesix", c)
	}
}

// TestPersons_ListOrderIsThePriority: a person appended to the list moves
// no name the list already gave out, and the first of two colliding
// persons keeps attempt 0.
func TestPersons_ListOrderIsThePriority(t *testing.T) {
	name := func(list []string, value string) string {
		tb := mapping.NewTable(collidingPersons)
		tb.SetPersons(mapping.NewPersons(list))
		return tb.Lookup(detect.KindPerson, value)
	}
	if got := name([]string{"persona"}, "persona"); got != "nameone" {
		t.Fatalf("alone: persona = %q", got)
	}
	if got := name([]string{"persona", "personb"}, "persona"); got != "nameone" {
		t.Fatalf("appending personb moved persona to %q", got)
	}
	if got := name([]string{"personb", "persona"}, "persona"); got != "nametwo" {
		t.Fatalf("personb first: persona = %q, want nametwo", got)
	}
	// Case and duplicates in the list do not count.
	if got := name([]string{"PersonB", "personb", "persona"}, "personb"); got != "nameone" {
		t.Fatalf("PersonB first: personb = %q, want nameone", got)
	}
}

// TestPersons_ListChangeDropsTheReservation: a reload with another list
// reaches the rows added after it; the rows that exist keep their names.
func TestPersons_ListChangeDropsTheReservation(t *testing.T) {
	tb := mapping.NewTable(collidingPersons)
	tb.SetPersons(mapping.NewPersons([]string{"personb", "persona", "personc"}))
	c := tb.Lookup(detect.KindPerson, "personc")
	tb.SetPersons(mapping.NewPersons([]string{"persona", "personb"}))
	a := tb.Lookup(detect.KindPerson, "persona")
	if a != "nameone" {
		t.Fatalf("after the change persona = %q, want nameone", a)
	}
	if again := tb.Lookup(detect.KindPerson, "personc"); again != c {
		t.Fatalf("personc changed from %q to %q", c, again)
	}
}

// TestPersons_MorePersonsThanNamesEnds: the reservation runs over the whole
// list, and a list longer than the name list must still end, with a name
// for everybody and no name twice.
func TestPersons_MorePersonsThanNamesEnds(t *testing.T) {
	two := mapping.Generator(genFunc(func(kind detect.Kind, value string, attempt int) string {
		if attempt%2 == 0 {
			return "nameone"
		}
		return "nametwo"
	}))
	values := []string{"persona", "personb", "personc"}
	tb := mapping.NewTable(two)
	tb.SetPersons(mapping.NewPersons(values))
	seen := map[string]string{}
	for _, v := range values {
		p := tb.Lookup(detect.KindPerson, v)
		if other, ok := seen[strings.ToLower(p)]; ok {
			t.Fatalf("%s and %s share %q", other, v, p)
		}
		seen[strings.ToLower(p)] = v
	}
}

// TestPersons_NilListKeepsTheOldRule: without SetPersons, and after
// SetPersons(nil), the first person keeps the name.
func TestPersons_NilListKeepsTheOldRule(t *testing.T) {
	if mapping.NewPersons(nil) != nil || mapping.NewPersons([]string{""}) != nil {
		t.Fatal("an empty list must be nil")
	}
	tb := mapping.NewTable(collidingPersons)
	tb.SetPersons(mapping.NewPersons([]string{"persona"}))
	tb.SetPersons(nil)
	if b := tb.Lookup(detect.KindPerson, "personb"); b != "nameone" {
		t.Fatalf("personb = %q, want nameone", b)
	}
}
