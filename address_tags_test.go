package main

// The tests of this file hold the address rule of address_tags (see
// pseudo.Generator.WithAddressTags) against the findings it answers: hosts
// of a configured network that changed their pseudonyms with the order of
// a rebuilt table, two configured networks in one pseudonym network, an
// address the model computed that came back as another host, the old
// pseudonyms of a running conversation after the switch, and an address
// quoted from an earlier build. Addresses are composed from numbers and
// never logged.

import (
	"math/rand"
	"net/netip"
	"strings"
	"testing"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
	"github.com/ToS0/cpa-plugin-pseudonymizer/mapping"
	"github.com/ToS0/cpa-plugin-pseudonymizer/pseudo"
)

var (
	tagsSecret = []byte("address-tags-plugin-secret-0123456789abcdef")
	tagsSalt   = []byte("sess-address-tags-plugin")
)

func tagsGen(tags bool, nets ...netip.Prefix) *pseudo.Generator {
	return pseudo.NewGenerator(tagsSecret, tagsSalt, nil).WithNetworks(nets).WithAddressTags(tags)
}

func tagsV4(a, b, c, d byte) netip.Addr { return netip.AddrFrom4([4]byte{a, b, c, d}) }

// tagsLAN returns a /24 home network and n of its hosts, .10 upward.
func tagsLAN(n int) (netip.Prefix, []string) {
	hosts := make([]string, n)
	for i := range hosts {
		hosts[i] = tagsV4(192, 168, 77, byte(10+i)).String()
	}
	return netip.PrefixFrom(tagsV4(192, 168, 77, 0), 24), hosts
}

// tagsSplit returns the address part of a pseudonym and its tag with the
// separator; the tag is "" for an untagged pseudonym. A prefix length is
// dropped.
func tagsSplit(pseudonym string) (addr, tag string) {
	if i := strings.IndexByte(pseudonym, '/'); i >= 0 {
		pseudonym = pseudonym[:i]
	}
	if i := strings.IndexByte(pseudonym, detect.AddressTagSep); i >= 0 {
		return pseudonym[:i], pseudonym[i:]
	}
	return pseudonym, ""
}

// tagsOutcome sorts what the return path made of an address the model
// wrote: not restored, restored to the address meant, or restored to
// another real address.
type tagsOutcome struct{ stays, right, wrong int }

func (o *tagsOutcome) judge(r mapping.Restorer, written, meant string) {
	out, changed := r.Restore("ziel "+written+" ende", false)
	got := strings.TrimSuffix(strings.TrimPrefix(out, "ziel "), " ende")
	switch {
	case !changed:
		o.stays++
	case got == meant:
		o.right++
	default:
		o.wrong++
	}
}

// Forty hosts of one configured /24, thirty orders, a fresh table each:
// every host keeps its pseudonym, every host has an address part of its
// own, and all lie in one pseudonym network. Under the rule without tags
// the same scenario moves hosts, which is the finding.
func TestAddressTags_RebuildOrder(t *testing.T) {
	lan, hosts := tagsLAN(40)
	for _, tags := range []bool{false, true} {
		gen := tagsGen(tags, lan)
		ref := make(map[string]string, len(hosts))
		first := mapping.NewTable(gen)
		parts := map[string]bool{}
		nets := map[netip.Prefix]bool{}
		for _, h := range hosts {
			ref[h] = first.Lookup(detect.KindIPv4, h)
			addr, _ := tagsSplit(ref[h])
			parts[addr] = true
			n, _ := netip.MustParseAddr(addr).Prefix(24)
			nets[n] = true
		}
		moved := map[string]bool{}
		rng := rand.New(rand.NewSource(1))
		for round := 0; round < 30; round++ {
			order := append([]string(nil), hosts...)
			rng.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
			table := mapping.NewTable(gen)
			for _, h := range order {
				if table.Lookup(detect.KindIPv4, h) != ref[h] {
					moved[h] = true
				}
			}
		}
		t.Logf("tags=%-5v hosts that changed their pseudonym over 30 rebuilds: %2d of %d, distinct address parts: %d, pseudonym networks: %d",
			tags, len(moved), len(hosts), len(parts), len(nets))
		if len(nets) != 1 {
			t.Errorf("tags=%v: the hosts of one /24 lie in %d pseudonym networks", tags, len(nets))
		}
		if !tags && len(moved) == 0 {
			t.Errorf("without tags no host moved; the scenario does not reproduce the finding")
		}
		if tags && (len(moved) > 0 || len(parts) != len(hosts)) {
			t.Errorf("with tags %d hosts moved and %d of %d address parts are distinct", len(moved), len(parts), len(hosts))
		}
	}
}

// Twenty-four configured /16 networks have 64 places in the marker range;
// without tags some pairs share one. With tags every network has a
// pseudonym network of its own, and a pair looked up in both orders keeps
// its pseudonyms.
func TestAddressTags_NetworkCollision(t *testing.T) {
	nets := make([]netip.Prefix, 24)
	for i := range nets {
		nets[i] = netip.PrefixFrom(tagsV4(10, byte(i+1), 0, 0), 16)
	}
	for _, tags := range []bool{false, true} {
		gen := tagsGen(tags, nets...)
		distinct := map[string]bool{}
		for _, n := range nets {
			addr, _ := tagsSplit(gen.Pseudonym(detect.KindCIDR, n.String(), 0))
			distinct[addr] = true
		}
		first := mapping.NewTable(gen)
		for _, n := range nets {
			first.Lookup(detect.KindCIDR, n.String())
		}
		second := mapping.NewTable(gen)
		for i := len(nets) - 1; i >= 0; i-- {
			second.Lookup(detect.KindCIDR, nets[i].String())
		}
		swapped := 0
		for _, n := range nets {
			if first.Lookup(detect.KindCIDR, n.String()) != second.Lookup(detect.KindCIDR, n.String()) {
				swapped++
			}
		}
		t.Logf("tags=%-5v distinct pseudonym networks: %d of %d, networks that changed with the order: %d", tags, len(distinct), len(nets), swapped)
		if !tags && len(distinct) == len(nets) {
			t.Errorf("without tags every network has its own pseudonym network; the scenario does not reproduce the finding")
		}
		if tags && (len(distinct) != len(nets) || swapped > 0) {
			t.Errorf("with tags %d of %d pseudonym networks are distinct and %d changed with the order", len(distinct), len(nets), swapped)
		}
	}
}

// The model computes with the addresses it reads: twenty hosts of a /24,
// each address part shifted by one to ten, written without a tag and with
// the tag of the host it was computed from. Without tags some of them come
// back as another real host; with tags none comes back at all.
func TestAddressTags_ComputedAddress(t *testing.T) {
	lan, hosts := tagsLAN(20)
	for _, tags := range []bool{false, true} {
		table := mapping.NewTable(tagsGen(tags, lan))
		pseudonyms := make(map[string]string, len(hosts))
		for _, h := range hosts {
			pseudonyms[h] = table.Lookup(detect.KindIPv4, h)
		}
		r := table.Restorer()
		var bare, copied tagsOutcome
		for _, h := range hosts {
			real := netip.MustParseAddr(h)
			addr, tag := tagsSplit(pseudonyms[h])
			base := netip.MustParseAddr(addr)
			for k := 1; k <= 10; k++ {
				meant, computed := real, base
				for i := 0; i < k; i++ {
					meant, computed = meant.Next(), computed.Next()
				}
				bare.judge(r, computed.String(), meant.String())
				if tag != "" {
					copied.judge(r, computed.String()+tag, meant.String())
				}
			}
		}
		t.Logf("tags=%-5v without a tag: wrong host %2d, right %2d, not back %3d; with the copied tag: wrong host %2d, right %2d, not back %3d",
			tags, bare.wrong, bare.right, bare.stays, copied.wrong, copied.right, copied.stays)
		if tags && bare.wrong+copied.wrong+bare.right+copied.right > 0 {
			t.Errorf("with tags %d computed addresses came back", bare.wrong+copied.wrong+bare.right+copied.right)
		}
	}
}

// The switch in a running conversation: its thinking keeps the pseudonyms
// of the rule without tags, the history it sends is rewritten with tags.
// An old pseudonym the model takes from its thinking comes back as no
// host, never as another one.
func TestAddressTags_SwitchedOn(t *testing.T) {
	lan, hosts := tagsLAN(40)
	old := mapping.NewTable(tagsGen(false, lan))
	before := make(map[string]string, len(hosts))
	for _, h := range hosts {
		before[h] = old.Lookup(detect.KindIPv4, h)
	}
	table := mapping.NewTable(tagsGen(true, lan))
	for _, h := range hosts {
		table.Lookup(detect.KindIPv4, h)
	}
	var o tagsOutcome
	for _, h := range hosts {
		o.judge(table.Restorer(), before[h], h)
	}
	if o.wrong+o.right > 0 {
		t.Errorf("%d old pseudonyms came back, %d of them as another host", o.wrong+o.right, o.wrong)
	}
}

// tagsPlugin is quotedPlugin with address_tags.
func tagsPlugin(t *testing.T) *pseudonymizerPlugin {
	t.Helper()
	return newPseudoPlugin(t, map[string]any{
		"address_tags": true,
		"path":         map[string]any{"enabled": true, "replace_unknown": true, "filenames": "terms"},
	})
}

// A quote after a rebuild, with an address: a conversation quotes the
// pseudonym of an address, and a rebuilt table meets the quote, alone and
// in front of its original. Through the whole forward pass.
func TestAddressTags_QuotedAfterRebuild(t *testing.T) {
	real := tagsV4(192, 168, 77, 11).String()
	out := sendQuoted(t, tagsPlugin(t), "req-first", "Ziel: "+real)
	p := strings.TrimPrefix(out, "Ziel: ")
	if strings.Contains(out, real) || p == out {
		t.Fatalf("the first build left the address")
	}
	if _, tag := tagsSplit(p); tag == "" {
		t.Fatalf("address_tags: the pseudonym carries no tag")
	}
	if got := sendQuoted(t, tagsPlugin(t), "req-rebuilt", "Mitschnitt: "+p); got != "Mitschnitt: "+p {
		t.Errorf("the quote alone was replaced")
	}
	if got := sendQuoted(t, tagsPlugin(t), "req-rebuilt", "Mitschnitt: "+p+"\nZiel: "+real); got != "Mitschnitt: "+p+"\nZiel: "+p {
		t.Errorf("the quote in front of its original: quote and pseudonym differ")
	}
}

// The model drops the tag: the address part reaches the client
// unrestored, and the client sends it back in the history. The forward pass
// leaves it as the model wrote it, because the model had it first, so the
// prefix the provider caches stays the same and the model reads its own
// words.
func TestAddressTags_UntaggedFromTheModelStays(t *testing.T) {
	p := tagsPlugin(t)
	real := tagsV4(192, 168, 77, 11).String()
	const session = "sess-address-tags-untagged"
	first := conversation(t, session, "Hilf beim Netz.", userText("Ziel: "+real))
	outgoing(t, p, "req-1", first)
	var pseudonym string
	for _, e := range p.tableOf(t, "req-1").Entries() {
		if e.Original == real {
			pseudonym = e.Pseudonym
		}
	}
	addr, tag := tagsSplit(pseudonym)
	if tag == "" {
		t.Fatalf("address_tags: the pseudonym carries no tag")
	}
	second := conversation(t, session, "Hilf beim Netz.",
		userText("Ziel: "+real),
		assistantBlocks(map[string]any{"type": "text", "text": "Ich nehme " + addr}),
		userText("ok"))
	out := outgoing(t, p, "req-2", second)
	if !strings.Contains(out, "Ich nehme "+addr+`"`) {
		t.Errorf("the address part the model wrote was replaced")
	}
	if !strings.Contains(out, "Ziel: "+pseudonym) {
		t.Errorf("the original is no longer replaced by its tagged pseudonym")
	}
}
