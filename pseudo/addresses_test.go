package pseudo

// The tests of this file hold the address rule of WithAddressTags. Every
// address is composed from numbers; no address of a marker range is
// written out, because a session that works on this file runs through the
// plugin itself.

import (
	"net/netip"
	"strconv"
	"strings"
	"testing"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
)

var (
	tagSecret = []byte("address-tags-test-secret-0123456789abcdef")
	tagSalt   = []byte("sess-address-tags")
)

func tagGen(nets ...netip.Prefix) *Generator {
	return NewGenerator(tagSecret, tagSalt, nil).WithNetworks(nets).WithAddressTags(true)
}

func v4(a, b, c, d byte) netip.Addr { return netip.AddrFrom4([4]byte{a, b, c, d}) }

func net4(a, b, c, d byte, bits int) netip.Prefix { return netip.PrefixFrom(v4(a, b, c, d), bits) }

// splitTag returns the address part, the tag with its separator and the
// rest of a tagged pseudonym, or fails.
func splitTag(t *testing.T, p string) (addr, tag, rest string) {
	t.Helper()
	i := strings.IndexByte(p, detect.AddressTagSep)
	if i < 0 || i+tagLen > len(p) || !isLowerHex(p[i+1:i+tagLen]) {
		t.Fatalf("pseudonym without a tag: %q", p)
	}
	return p[:i], p[i : i+tagLen], p[i+tagLen:]
}

func pseudoNet(t *testing.T, g *Generator, n netip.Prefix) netip.Prefix {
	t.Helper()
	addr, _, rest := splitTag(t, g.Pseudonym(detect.KindCIDR, n.String(), 0))
	if rest != "/"+strconv.Itoa(n.Bits()) {
		t.Fatalf("network pseudonym ends in %q, want the prefix length", rest)
	}
	return netip.PrefixFrom(netip.MustParseAddr(addr), n.Bits())
}

// An address pseudonym is the address, the separator and four hex digits;
// a network carries the tag in front of its prefix length; a wildcard
// network carries none. Without tags the generator renders exactly as one
// that never heard of them.
func TestAddressTags_Shape(t *testing.T) {
	lan := net4(192, 168, 77, 0, 24)
	g := tagGen(lan)
	for _, value := range []string{v4(192, 168, 77, 11).String(), v4(203, 0, 113, 9).String()} {
		addr, _, rest := splitTag(t, g.Pseudonym(detect.KindIPv4, value, 0))
		if rest != "" || !matchesCGNAT(addr) {
			t.Errorf("IPv4 pseudonym: address part in the marker range %v, rest %q", matchesCGNAT(addr), rest)
		}
	}
	v6 := netip.AddrFrom16([16]byte{0x2a, 0x0f, 0x05, 0xc0, 15: 0x17}).String()
	if addr, _, rest := splitTag(t, g.Pseudonym(detect.KindIPv6, v6, 0)); rest != "" || !matchesULA(addr) {
		t.Errorf("IPv6 pseudonym: address part in the marker range %v, rest %q", matchesULA(addr), rest)
	}
	pseudoNet(t, g, lan)
	wild := "10.20.*.*/16"
	if p := g.Pseudonym(detect.KindCIDR, wild, 0); strings.IndexByte(p, detect.AddressTagSep) >= 0 {
		t.Errorf("a wildcard network got a tag")
	}
	if !g.IsPseudonym(g.Pseudonym(detect.KindIPv4, v4(203, 0, 113, 9).String(), 0)) {
		t.Errorf("IsPseudonym does not know a tagged address")
	}

	plain := NewGenerator(tagSecret, tagSalt, nil).WithNetworks([]netip.Prefix{lan})
	off := NewGenerator(tagSecret, tagSalt, nil).WithNetworks([]netip.Prefix{lan}).WithAddressTags(false)
	for _, c := range []struct {
		kind  detect.Kind
		value string
	}{
		{detect.KindIPv4, v4(192, 168, 77, 11).String()},
		{detect.KindIPv4, v4(203, 0, 113, 9).String()},
		{detect.KindCIDR, lan.String()},
		{detect.KindIPv6, v6},
	} {
		for attempt := 0; attempt < 3; attempt++ {
			if a, b := plain.Pseudonym(c.kind, c.value, attempt), off.Pseudonym(c.kind, c.value, attempt); a != b {
				t.Errorf("%s attempt %d: without tags the pseudonym changed", c.kind, attempt)
			}
		}
	}
	if off.MaxLen() != plain.MaxLen() || g.MaxLen() != plain.MaxLen()+tagLen {
		t.Errorf("MaxLen: off %d, plain %d, tags %d", off.MaxLen(), plain.MaxLen(), g.MaxLen())
	}
}

// Inside a configured network the host bits are a permutation: every host
// of a /24 and of a /22 gets an address part of its own inside the
// network's pseudonym network, the network address and the broadcast
// address keep their places, and two generators agree.
func TestAddressTags_Permutation(t *testing.T) {
	for _, n := range []netip.Prefix{net4(192, 168, 77, 0, 24), net4(10, 8, 4, 0, 22), net4(10, 9, 0, 0, 31)} {
		g := tagGen(n)
		again := tagGen(n)
		pn := pseudoNet(t, g, n)
		size := 1 << (32 - n.Bits())
		seen := make(map[netip.Addr]bool, size)
		host := n.Addr()
		for i := 0; i < size; i++ {
			p := g.Pseudonym(detect.KindIPv4, host.String(), 0)
			if again.Pseudonym(detect.KindIPv4, host.String(), 0) != p {
				t.Fatalf("%s: two generators disagree", n)
			}
			addrText, _, _ := splitTag(t, p)
			a := netip.MustParseAddr(addrText)
			if !pn.Contains(a) {
				t.Fatalf("%s: host %d lies outside the pseudonym network", n, i)
			}
			if seen[a] {
				t.Fatalf("%s: host %d shares its address part with another host", n, i)
			}
			seen[a] = true
			if size >= 4 && (i == 0 || i == size-1) {
				want := pn.Masked().Addr()
				if i == size-1 {
					want = lastAddr(pn)
				}
				if a != want {
					t.Errorf("%s: host %d did not keep its place", n, i)
				}
			}
			host = host.Next()
		}
	}
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) | host
	return v4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

// Twenty-four /16 networks, more than a third of the 64 places a /16 has
// in the marker range: every one reserves a pseudonym network of its own.
// A network inside one of them lies inside its pseudonym network, beside
// no sibling. Appending a network to the list moves none of the others.
func TestAddressTags_Reservation(t *testing.T) {
	var nets []netip.Prefix
	for i := 1; i <= 24; i++ {
		nets = append(nets, net4(10, byte(i), 0, 0, 16))
	}
	child := net4(10, 1, 5, 0, 24)
	sibling := net4(10, 1, 6, 0, 24)
	all := append(append([]netip.Prefix(nil), nets...), child, sibling)
	g := tagGen(all...)
	pn := make([]netip.Prefix, len(nets))
	for i, n := range nets {
		pn[i] = pseudoNet(t, g, n)
		for j := 0; j < i; j++ {
			if pn[i].Overlaps(pn[j]) {
				t.Errorf("%s and %s share pseudonym space", nets[i], nets[j])
			}
		}
	}
	pc, ps := pseudoNet(t, g, child), pseudoNet(t, g, sibling)
	if !pn[0].Contains(pc.Addr()) || !pn[0].Contains(ps.Addr()) || pc.Overlaps(ps) {
		t.Errorf("child inside parent %v, sibling inside parent %v, child and sibling overlap %v",
			pn[0].Contains(pc.Addr()), pn[0].Contains(ps.Addr()), pc.Overlaps(ps))
	}

	longer := tagGen(append(append([]netip.Prefix(nil), all...), net4(10, 99, 0, 0, 16))...)
	for _, n := range all {
		if pseudoNet(t, longer, n) != pseudoNet(t, g, n) {
			t.Errorf("appending a network moved %s", n)
		}
	}
}

// A hashed address does not land where it would say something false: an
// address outside every configured network never in a reserved pseudonym
// network, a host of a parent network never in the pseudonym network of a
// configured network inside it, and no pseudonym in a configured network of
// the marker range.
func TestAddressTags_HashedAddressesStayOut(t *testing.T) {
	parent := net4(10, 40, 0, 0, 22)
	child := net4(10, 40, 1, 0, 24)
	inRange := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 100, 0, 0}), 16)
	var nets []netip.Prefix
	for i := 0; i < 12; i++ {
		nets = append(nets, net4(172, 16, byte(i), 0, 24))
	}
	nets = append(nets, parent, child, inRange)
	g := tagGen(nets...)
	reserved := map[netip.Prefix]netip.Prefix{}
	for _, n := range nets {
		p := pseudoNet(t, g, n)
		reserved[n] = p
		if p.Overlaps(inRange) {
			t.Errorf("the pseudonym network of %s overlaps the configured network of the marker range", n)
		}
	}
	for i := 0; i < 2000; i++ {
		value := v4(203, byte(i>>8), byte(i), 7).String()
		addrText, _, _ := splitTag(t, g.Pseudonym(detect.KindIPv4, value, 0))
		a := netip.MustParseAddr(addrText)
		for n, p := range reserved {
			if p.Contains(a) {
				t.Fatalf("an address outside every network landed in the pseudonym network of %s", n)
			}
		}
		if inRange.Contains(a) {
			t.Fatalf("an address landed in the configured network of the marker range")
		}
	}
	host := parent.Addr()
	for i := 0; i < 1<<(32-parent.Bits()); i++ {
		if !child.Contains(host) {
			addrText, _, _ := splitTag(t, g.Pseudonym(detect.KindIPv4, host.String(), 0))
			a := netip.MustParseAddr(addrText)
			if !reserved[parent].Contains(a) || reserved[child].Contains(a) {
				t.Fatalf("host %d of the parent: in the parent's pseudonym network %v, in the child's %v",
					i, reserved[parent].Contains(a), reserved[child].Contains(a))
			}
		}
		host = host.Next()
	}
}

// The shape rule finds a tagged address behind a colon, in brackets, in
// front of a port and in front of a prefix length, at the beginning of a
// line of a tool input, and in order among the hex tokens. It leaves an
// address without its tag, with the tag in upper case, glued to a word or
// out of the marker ranges.
func TestAddressTags_Spans(t *testing.T) {
	g := tagGen()
	p := g.Pseudonym(detect.KindIPv4, v4(192, 168, 77, 11).String(), 0)
	p6 := g.Pseudonym(detect.KindIPv6, netip.AddrFrom16([16]byte{0x2a, 0x0f, 15: 0x17}).String(), 0)
	addr, tag, _ := splitTag(t, p)
	hexTok := PrefixHost + "0123456789ab"

	text := "host:" + p + " und [" + p6 + "]:22 " + hexTok + " " + p + ":8006 " + p + "/24 " + addr
	got := ShapedSpans(text, false)
	want := []string{p, p6, hexTok, p, p}
	if len(got) != len(want) {
		t.Fatalf("found %d spans, want %d", len(got), len(want))
	}
	for i, s := range got {
		if text[s[0]:s[1]] != want[i] {
			t.Errorf("span %d is not the token it should be", i)
		}
	}
	for i, c := range []string{
		addr,
		addr + string(rune(detect.AddressTagSep)) + "ABCD",
		"x" + p,
		p + "x",
		v4(192, 168, 77, 11).String() + tag,
	} {
		if s := ShapedSpans("vor "+c+" nach", false); len(s) != 0 {
			t.Errorf("case %d: a token that is no tagged address was found", i)
		}
	}
	if s := ShapedSpans(`a\n`+p, true); len(s) != 1 {
		t.Errorf("a tagged address at the beginning of a line of a tool input was not found")
	}
	if ShapedTokens(p)[0] != p {
		t.Errorf("ShapedTokens does not name the tagged address")
	}
}

// The count of a stream keeps the end of a block that may still grow into
// a tagged address, and nothing that cannot.
func TestAddressTags_Tail(t *testing.T) {
	p := tagGen().Pseudonym(detect.KindIPv4, v4(192, 168, 77, 11).String(), 0)
	addr, tag, _ := splitTag(t, p)
	for _, c := range []struct {
		text string
		want int
	}{
		{"siehe " + addr[:5], 5},
		{"siehe " + addr, len(addr)},
		{"siehe " + addr + tag[:3], len(addr) + 3},
		{"siehe " + p, len(p)},
		{"siehe " + ulaTextHead[:6], 6},
		{"siehe abc", 0},
		{"siehe 99", 0},
		{"siehe " + v4(192, 168, 77, 11).String(), 0},
	} {
		if got := ShapedTail(c.text, false); got != c.want {
			t.Errorf("ShapedTail(%d bytes, ending %q) = %d, want %d", len(c.text), c.text[len(c.text)-3:], got, c.want)
		}
	}
}
