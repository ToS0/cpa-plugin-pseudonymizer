package pseudo

// This file holds the address rule of address_tags; see WithAddressTags.

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
)

const (
	// tagLen is the length of a tag with its separator.
	tagLen = 1 + detect.AddressTagHex
	// maxAddrText is the longest canonical spelling of an address of the
	// marker ranges, an IPv6 address with eight groups.
	maxAddrText = len("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
	// feistelRounds is the number of rounds of the host permutation.
	feistelRounds = 8
	// maxReserveAttempts bounds the search for a free pseudonym network.
	maxReserveAttempts = 4096
	// maxRedraws bounds the search for a hashed address outside the
	// reserved pseudonym networks.
	maxRedraws = 64
)

// kindPermute and kindRedraw are digest domains of their own, so that no
// round key of the permutation and no second draw of an address equals the
// digest of a value.
const (
	kindPermute detect.Kind = "addr-permute"
	kindRedraw  detect.Kind = "addr-redraw"
)

// WithAddressTags switches the address rule that keeps an address pseudonym
// apart from an address the model computes or invents. Three things change
// together, because each needs the others:
//
//   - Every address pseudonym, IPv4, IPv6 and the address part of a network,
//     carries a tag: the separator "~" and four hex digits from the digest of
//     the original, behind the address and in front of a prefix length. The
//     way back restores the tagged spelling only. An address the model
//     computes from a pseudonym, the next host, a free one, a neighbour, has
//     no row and no valid tag and goes back unrestored, instead of landing
//     on the original of another host the conversation carried.
//   - The configured networks reserve their pseudonym networks once per
//     generator, in the order of the list and a parent before its children:
//     two networks that do not overlap never share pseudonym space, and no
//     pseudonym network overlaps a configured network that lies in the
//     marker range itself. A network wider than the marker range, an IPv4
//     network shorter than /10 or an IPv6 network shorter than /48, reserves
//     nothing.
//   - Inside a reserved network with no configured network inside it, the
//     host bits go through a keyed permutation of the network's host space
//     that keeps the network address and the broadcast address in their
//     places, so every host gets a host number of its own, whatever order
//     the table meets them in. IPv6 networks with more than 64 host bits
//     and networks with configured networks inside them keep hashed host
//     bits, drawn again while they land in the pseudonym network of a
//     configured network inside. An address outside every configured
//     network is drawn again while it lands in a reserved pseudonym network
//     or in a configured network of the marker range.
//
// With the tag two originals collide only when address part and tag agree,
// so the table's attempt stays 0 for practically every row, and a rebuilt
// table gives every address the pseudonym it had, whatever order the
// request that fills it names them in. Off, the generator renders as before.
// Wildcard networks and networks rendered as opaque tokens get no tag.
func (g *Generator) WithAddressTags(on bool) *Generator {
	g.tags = on
	g.reserve()
	return g
}

// AddressTags reports whether the generator renders addresses with tags.
func (g *Generator) AddressTags() bool {
	return g.tags
}

// fits reports whether a pseudonym network of n's length fits into the
// marker range with room to spare, so that n can reserve one of its own.
func fits(n netip.Prefix) bool {
	if n.Addr().Is4() {
		return n.Bits() > cgnatPrefix.Bits()
	}
	return n.Bits() > ulaPseudoPrefix.Bits()
}

// reserve computes the pseudonym networks of the configured networks: in
// the order of the list, a parent before its children, each network takes
// the first attempt whose pseudonym network is no marker range, overlaps no
// network reserved before it unless the real networks overlap as well, and
// overlaps no configured network. The result depends on the secret, the
// salt and the list, never on the order of the requests.
func (g *Generator) reserve() {
	g.reserved = nil
	if !g.tags || len(g.listed) == 0 {
		return
	}
	g.reserved = make(map[netip.Prefix]netip.Addr, len(g.listed))
	var order []netip.Prefix
	var take func(n netip.Prefix)
	take = func(n netip.Prefix) {
		if _, ok := g.reserved[n]; ok || !fits(n) {
			return
		}
		if parent, ok := g.containing(n.Addr(), n.Bits()); ok {
			take(parent)
		}
		var addr netip.Addr
		for a := 0; a < maxReserveAttempts; a++ {
			addr = g.netAddrRaw(n, a)
			if g.reservable(n, netip.PrefixFrom(addr, n.Bits()), order) {
				break
			}
		}
		g.reserved[n] = addr
		order = append(order, n)
	}
	for _, n := range g.listed {
		take(n)
	}
}

// reservable reports whether pseudonym network p is free for the real
// network n against the networks reserved so far.
func (g *Generator) reservable(n, p netip.Prefix, order []netip.Prefix) bool {
	if detect.IsMarkerRange(p.String()) {
		return false
	}
	for _, m := range order {
		if !m.Overlaps(n) && netip.PrefixFrom(g.reserved[m], m.Bits()).Overlaps(p) {
			return false
		}
	}
	for _, m := range g.listed {
		if m.Overlaps(p) {
			return false
		}
	}
	return true
}

// hasListedChild reports whether a configured network lies inside n.
func (g *Generator) hasListedChild(n netip.Prefix) bool {
	for _, m := range g.listed {
		if m.Bits() > n.Bits() && n.Contains(m.Addr()) {
			return true
		}
	}
	return false
}

// addressFor renders the address pseudonym of addr, the parsed value. It
// reports false when the address lies in no configured network and the
// generator renders without tags; the renderer of the kind answers then, as
// it always has. Without tags an address in a configured network takes the
// network's pseudonym prefix and hashed host bits; with tags see
// WithAddressTags.
func (g *Generator) addressFor(kind detect.Kind, value string, addr netip.Addr, attempt int) (netip.Addr, bool) {
	net, inNet := g.containing(addr, addr.BitLen())
	if !inNet && !g.tags {
		return netip.Addr{}, false
	}
	if inNet && g.tags && attempt == 0 && !g.hasListedChild(net) {
		if out, ok := g.permuteHost(net, g.netAddr(net, 0), addr); ok {
			return out, true
		}
	}
	d := g.Digest(kind, value, attempt)
	for draw := 0; ; draw++ {
		out := cgnatAddr(d)
		if addr.Is6() {
			out = ulaAddr(d)
		}
		if inNet {
			out = combineBits(g.netAddr(net, 0), out, net.Bits())
			if out.Is4() {
				out = forceCGNAT(out)
			} else {
				out = forceULA(out)
			}
		}
		if !g.tags || draw == maxRedraws || !g.occupied(out, net, inNet) {
			return out, true
		}
		d = g.Digest(kindRedraw, string(kind)+"\x00"+value+"\x00"+strconv.Itoa(attempt), draw)
	}
}

// occupied reports whether a hashed address pseudonym lands where it must
// not: in the reserved pseudonym network of a configured network that is
// neither net nor a parent of net, or in a configured network of the marker
// range. inNet says the address lies in the configured network net.
func (g *Generator) occupied(out netip.Addr, net netip.Prefix, inNet bool) bool {
	for m, a := range g.reserved {
		if inNet && m.Bits() <= net.Bits() && m.Contains(net.Addr()) {
			continue
		}
		if netip.PrefixFrom(a, m.Bits()).Contains(out) {
			return true
		}
	}
	for _, m := range g.listed {
		if m.Contains(out) {
			return true
		}
	}
	return false
}

// permuteHost renders addr inside net with its host bits permuted, behind
// the pseudonym prefix of the network. It declines a network that reserves
// nothing, see fits, and a host part of more than 64 bits; the caller then
// hashes the host bits.
func (g *Generator) permuteHost(net netip.Prefix, prefix, addr netip.Addr) (netip.Addr, bool) {
	if !fits(net) {
		return netip.Addr{}, false
	}
	h := addr.BitLen() - net.Bits()
	if h == 0 {
		return prefix, true
	}
	if h > 64 {
		return netip.Addr{}, false
	}
	mask := ^uint64(0)
	if h < 64 {
		mask = uint64(1)<<uint(h) - 1
	}
	if addr.Is4() {
		a, p := addr.As4(), prefix.As4()
		x := uint64(binary.BigEndian.Uint32(a[:]))
		v := uint64(binary.BigEndian.Uint32(p[:]))
		y := g.feistel(net, h, x&mask)
		var out [4]byte
		binary.BigEndian.PutUint32(out[:], uint32(v&^mask|y))
		return netip.AddrFrom4(out), true
	}
	a, p := addr.As16(), prefix.As16()
	x := binary.BigEndian.Uint64(a[8:])
	v := binary.BigEndian.Uint64(p[8:])
	y := g.feistel(net, h, x&mask)
	binary.BigEndian.PutUint64(p[8:], v&^mask|y)
	return netip.AddrFrom16(p), true
}

// feistel is a keyed permutation of the h-bit values: a balanced Feistel
// network over the next even bit count, walked in cycles until the result
// is in range again. For h of two and more the range leaves out the lowest
// and the highest value, which map to themselves, so the network address
// and the broadcast address of a network stay what they are.
func (g *Generator) feistel(net netip.Prefix, h int, x uint64) uint64 {
	top := ^uint64(0)
	if h < 64 {
		top = uint64(1)<<uint(h) - 1
	}
	lo, hi := uint64(0), top
	if h >= 2 {
		if x == 0 || x == top {
			return x
		}
		lo, hi = 1, top-1
	}
	half := uint((h + h%2) / 2)
	halfMask := uint64(1)<<half - 1
	enc := func(v uint64) uint64 {
		l, r := v>>half, v&halfMask
		for round := 0; round < feistelRounds; round++ {
			l, r = r, l^(g.feistelRound(net, round, r)&halfMask)
		}
		return l<<half | r
	}
	y := enc(x)
	for y < lo || y > hi {
		y = enc(y)
	}
	return y
}

// feistelRound is the round function of the permutation, keyed with the
// conversation's key and bound to the network.
func (g *Generator) feistelRound(net netip.Prefix, round int, r uint64) uint64 {
	d := g.Digest(kindPermute, net.String()+"\x00"+strconv.Itoa(round)+"\x00"+strconv.FormatUint(r, 10), 0)
	return binary.BigEndian.Uint64(d[:8])
}

// tagged inserts the tag of value into out, its address pseudonym: behind
// the address, in front of a prefix length or mask. A pseudonym whose
// address part is no address, a wildcard network or an opaque token, stays
// as it is.
func (g *Generator) tagged(kind detect.Kind, value string, attempt int, out string) string {
	addrPart, rest := out, ""
	if i := strings.IndexByte(out, '/'); i >= 0 {
		addrPart, rest = out[:i], out[i:]
	}
	if _, err := netip.ParseAddr(addrPart); err != nil {
		return out
	}
	return addrPart + g.addressTag(kind, value, attempt) + rest
}

// addressTag returns the tag of value with its separator. It takes bytes of
// the digest that no address renderer reads, so the tag says nothing about
// the address part, and two originals with the same address part differ in
// it.
func (g *Generator) addressTag(kind detect.Kind, value string, attempt int) string {
	d := g.Digest(kind, value, attempt)
	return string(rune(detect.AddressTagSep)) + hex.EncodeToString(d[28:28+detect.AddressTagHex/2])
}

// untagged returns s without the tag of a tagged address pseudonym and
// true, or s and false when s carries none.
func untagged(s string) (string, bool) {
	i := strings.IndexByte(s, detect.AddressTagSep)
	if i < 0 || i+tagLen > len(s) || !isLowerHex(s[i+1:i+tagLen]) {
		return s, false
	}
	if i+tagLen < len(s) && s[i+tagLen] != '/' {
		return s, false
	}
	return s[:i] + s[i+tagLen:], true
}

// taggedSpans returns the spans of the tokens in the shape of a tagged
// address pseudonym: an address of one of the two marker ranges in
// canonical spelling on a token boundary, the separator and four lower-case
// hex digits, and nothing behind them that continues a word. A real address
// never has this shape, whether the plugin renders tags or not. escaped is
// the boundary rule of ShapedSpans.
func taggedSpans(text string, escaped bool) [][2]int {
	var out [][2]int
	for i := 0; i+tagLen <= len(text); i++ {
		if text[i] != detect.AddressTagSep {
			continue
		}
		end := i + tagLen
		if !isLowerHex(text[i+1:end]) || end < len(text) && continuesWord(text[end]) {
			continue
		}
		start := i
		for start > 0 && i-start < maxAddrText && addressByte(text[start-1]) {
			start--
		}
		for s := start; s < i; s++ {
			if !shapedBoundary(text, s, escaped) {
				continue
			}
			if a := text[s:i]; matchesCGNAT(a) || matchesULA(a) {
				out = append(out, [2]int{s, end})
				break
			}
		}
	}
	return out
}

// taggedTail is ShapedTail for the tagged addresses: the end of text that
// is an address of the marker ranges or the beginning of one in canonical
// spelling, with or without the separator and up to four hex digits behind
// it.
func taggedTail(text string, escaped bool) int {
	start := len(text) - (maxAddrText + tagLen)
	if start < 0 {
		start = 0
	}
	for i := start; i < len(text); i++ {
		if shapedBoundary(text, i, escaped) && taggedPrefix(text[i:]) {
			return len(text) - i
		}
	}
	return 0
}

// taggedPrefix reports whether s may still grow into a tagged address.
func taggedPrefix(s string) bool {
	if i := strings.IndexByte(s, detect.AddressTagSep); i >= 0 {
		tag := s[i+1:]
		if len(tag) > detect.AddressTagHex || tag != "" && !isLowerHex(tag) {
			return false
		}
		return matchesCGNAT(s[:i]) || matchesULA(s[:i])
	}
	return cgnatTextPrefix(s) || ulaTextPrefix(s)
}

// cgnatTextPrefix reports whether s is an address of 100.64.0.0/10 in
// canonical spelling or the beginning of one.
func cgnatTextPrefix(s string) bool {
	fields := strings.Split(s, ".")
	if s == "" || len(fields) > 4 {
		return false
	}
	for i, f := range fields {
		lo, hi := 0, 255
		switch i {
		case 0:
			lo, hi = 100, 100
		case 1:
			lo, hi = 64, 127
		}
		if !octetPrefix(f, lo, hi, i == len(fields)-1) {
			return false
		}
	}
	return true
}

// octetPrefix reports whether f is a number from lo to hi without leading
// zeros, or, when last, the beginning of one; an empty last field is the
// beginning of every number.
func octetPrefix(f string, lo, hi int, last bool) bool {
	if f == "" {
		return last
	}
	for n := lo; n <= hi; n++ {
		d := strconv.Itoa(n)
		if d == f || last && strings.HasPrefix(d, f) {
			return true
		}
	}
	return false
}

// ulaTextHead is the beginning every canonical address of the IPv6 marker
// range shares: its three groups and the colon behind them.
var ulaTextHead = strings.TrimSuffix(ulaPseudoPrefix.Addr().String(), ":")

// ulaTextPrefix reports whether s is the beginning of an address of the
// IPv6 marker range: a beginning of ulaTextHead, or ulaTextHead and address
// characters behind it.
func ulaTextPrefix(s string) bool {
	if s == "" || len(s) > maxAddrText {
		return false
	}
	if len(s) <= len(ulaTextHead) {
		return strings.HasPrefix(ulaTextHead, s)
	}
	if !strings.HasPrefix(s, ulaTextHead) {
		return false
	}
	for i := len(ulaTextHead); i < len(s); i++ {
		if !addressByte(s[i]) || s[i] == '.' {
			return false
		}
	}
	return true
}

// addressByte reports whether c can be part of an address in canonical
// spelling.
func addressByte(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || c == '.' || c == ':'
}
