// Package pseudo turns confidential values into stable, format-preserving
// pseudonyms. A pseudonym is
//
//	render(kind, HMAC-SHA256(secret || salt, kind || "\x00" || value || "\x00" || attempt))
//
// where secret comes from the file pseudonym.secret next to the shared
// object, salt is derived once per conversation (see salt.go), and attempt
// is a decimal counter that the mapping table raises when two different
// values would otherwise collide. Rendering is per kind: an IPv4 address
// becomes another IPv4 address, a hostname a short token, and so on, so a
// coding model can still use what it reads as a value of its kind: an
// address parses as an address, an IBAN passes its check digits (see
// render.go). A value the model computes from a pseudonym is another matter;
// see WithNetworks.
//
// Nothing in this package keeps state between calls, and nothing here
// depends on time or randomness. The same secret, salt, kind, value and
// attempt always give the same pseudonym.
package pseudo

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/ToS0/cpa-plugin-pseudonymizer/detect"
)

// ErrNotImplemented marks a contract stub that has no implementation yet.
var ErrNotImplemented = errors.New("pseudo: not implemented")

// DigestLen is the number of bytes every Renderer receives. It equals the
// output size of HMAC-SHA256.
const DigestLen = 32

// separator ends every field of the HMAC input, so no two different field
// splits produce the same message.
var separator = []byte{0}

// Generator produces pseudonyms for one conversation. It is safe for
// concurrent use once built.
type Generator struct {
	key       []byte
	renderers map[detect.Kind]Renderer
	maxLen    int
	// networks are the configured networks, longest prefix first; see
	// WithNetworks. listed are the same networks in the order of the list,
	// the order in which they reserve their pseudonym networks.
	networks []netip.Prefix
	listed   []netip.Prefix
	// tags selects the address rule of WithAddressTags; reserved holds the
	// pseudonym network address of every configured network that reserved
	// one, nil without tags.
	tags     bool
	reserved map[netip.Prefix]netip.Addr
}

// WithNetworks makes the generator keep the structure of the given
// networks: the pseudonym of a network is a network of the same prefix
// length inside the marker range, and every address inside a configured
// network is rendered into the pseudonym of that network, with only the
// host bits taken from its own digest. A network inside another configured
// network lies inside that one's pseudonym as well. So "host X is in net
// Y" and "the gateway is in the same /24" stay true for the model.
//
// Host numbers do not: the host bits are hashed, or permuted with tags, so
// X and the address after it are no neighbours among the pseudonyms.
// Without tags an address the model computes inside a network either is in
// no table and goes back unrestored, or lands on the pseudonym of another
// host the conversation carried and comes back as that host's real
// address; two hosts whose host bits collide get their pseudonyms in the
// order the table meets them, and two configured networks can draw the
// same pseudonym network. WithAddressTags closes all three.
//
// Addresses outside every configured network render as before, spread
// over the whole marker range. Wildcard networks are ignored. The list is
// part of what the pseudonyms depend on, like the term list, and with tags
// its order as well.
func (g *Generator) WithNetworks(nets []netip.Prefix) *Generator {
	g.networks = g.networks[:0]
	g.listed = g.listed[:0]
	for _, n := range nets {
		if n.IsValid() {
			g.networks = append(g.networks, n.Masked())
			g.listed = append(g.listed, n.Masked())
		}
	}
	sort.SliceStable(g.networks, func(i, j int) bool { return g.networks[i].Bits() > g.networks[j].Bits() })
	g.reserve()
	return g
}

// containing returns the longest configured network that contains addr
// with fewer bits than limit. limit is the bit length of the address for a
// host lookup, and the prefix length of a network for its parent lookup.
func (g *Generator) containing(addr netip.Addr, limit int) (netip.Prefix, bool) {
	for _, n := range g.networks {
		if n.Bits() < limit && n.Addr().Is4() == addr.Is4() && n.Contains(addr) {
			return n, true
		}
	}
	return netip.Prefix{}, false
}

// netAddr returns the pseudonym address of a configured network: the
// address of its pseudonym network, masked. Attempt 0 of a network that
// reserved one is the reservation, see WithAddressTags; otherwise see
// netAddrRaw.
func (g *Generator) netAddr(net netip.Prefix, attempt int) netip.Addr {
	if attempt == 0 && g.reserved != nil {
		if a, ok := g.reserved[net]; ok {
			return a
		}
	}
	return g.netAddrRaw(net, attempt)
}

// netAddrRaw is netAddr without the reservation. The prefix bits come from
// the parent network's pseudonym when there is one, the rest from the
// digest of the network itself.
func (g *Generator) netAddrRaw(net netip.Prefix, attempt int) netip.Addr {
	d := g.Digest(detect.KindCIDR, net.String(), attempt)
	var base netip.Addr
	if net.Addr().Is4() {
		base = cgnatAddr(d)
	} else {
		base = ulaAddr(d)
	}
	if parent, ok := g.containing(net.Addr(), net.Bits()); ok {
		base = combineBits(g.netAddr(parent, 0), base, parent.Bits())
	}
	masked := netip.PrefixFrom(base, net.Bits()).Masked().Addr()
	if masked.Is4() {
		return forceCGNAT(masked)
	}
	return forceULA(masked)
}

// combineBits takes the first bits of prefix and the rest from host.
func combineBits(prefix, host netip.Addr, bits int) netip.Addr {
	if prefix.Is4() {
		p, h := prefix.As4(), host.As4()
		for i := 0; i < 4; i++ {
			p[i] = mixByte(p[i], h[i], bits-8*i)
		}
		return netip.AddrFrom4(p)
	}
	p, h := prefix.As16(), host.As16()
	for i := 0; i < 16; i++ {
		p[i] = mixByte(p[i], h[i], bits-8*i)
	}
	return netip.AddrFrom16(p)
}

// mixByte keeps the first n bits of p and takes the rest from h; n may be
// outside 0..8.
func mixByte(p, h byte, n int) byte {
	switch {
	case n >= 8:
		return p
	case n <= 0:
		return h
	}
	mask := byte(0xff) << (8 - n)
	return p&mask | h&^mask
}

// NewGenerator binds a secret and a salt. The HMAC key is the concatenation
// secret || salt. renderers may be nil, in which case DefaultRenderers is
// used; a kind without a renderer falls back to the secret renderer.
//
// The constructor does not judge the secret: a short one renders like any
// other, and tests build generators over fixed strings. The rule of
// MinSecretLen is applied where a secret enters service, in LoadSecret, and
// a caller that takes a secret from elsewhere checks it with CheckSecret.
func NewGenerator(secret, salt []byte, renderers map[detect.Kind]Renderer) *Generator {
	if renderers == nil {
		renderers = DefaultRenderers()
	}
	key := make([]byte, 0, len(secret)+len(salt))
	key = append(key, secret...)
	key = append(key, salt...)
	g := &Generator{key: key, renderers: renderers, maxLen: SecretRenderer{}.MaxLen()}
	for _, r := range renderers {
		if n := r.MaxLen(); n > g.maxLen {
			g.maxLen = n
		}
	}
	return g
}

// renderer returns the renderer for kind, or the secret renderer when the
// kind has none.
func (g *Generator) renderer(kind detect.Kind) Renderer {
	if r, ok := g.renderers[kind]; ok {
		return r
	}
	return SecretRenderer{}
}

// Pseudonym renders the pseudonym for value under kind. attempt is 0 for the
// first try; the mapping table passes 1, 2, ... when the result collides
// with the pseudonym of a different value.
//
// Two kinds are composed rather than rendered directly, so related values
// stay related in the output:
//
//   - KindEmail: the part after the last "@" is pseudonymized as KindDomain
//     with attempt 0, the local part becomes "u-" plus eight hex digits from
//     the digest of the whole address. An address and its domain therefore
//     share the domain pseudonym.
//   - KindCIDR: the address part is pseudonymized as KindIPv4 or KindIPv6,
//     the prefix length or mask is kept as written, and wildcard octets
//     ("10.13.*.*") stay wildcards.
//   - KindPerson: the value is lower-cased before hashing, so the case
//     variants of one name select the same entry of Names; the renderer then
//     applies the original's case (see render.go). The mapping table still
//     keys entries by the value as written, so each variant restores to
//     exactly what it replaced.
//
// With WithAddressTags an address pseudonym and the address part of a
// network pseudonym carry their tag.
func (g *Generator) Pseudonym(kind detect.Kind, value string, attempt int) string {
	out := g.pseudonym(kind, value, attempt)
	if g.tags {
		switch kind {
		case detect.KindIPv4, detect.KindIPv6, detect.KindCIDR:
			return g.tagged(kind, value, attempt, out)
		}
	}
	return out
}

// pseudonym is Pseudonym without the tag; the address part of a network
// pseudonym is rendered with it.
func (g *Generator) pseudonym(kind detect.Kind, value string, attempt int) string {
	switch kind {
	case detect.KindEmail:
		domain := value
		if i := strings.LastIndexByte(value, '@'); i >= 0 {
			domain = value[i+1:]
		}
		d := g.Digest(kind, value, attempt)
		return PrefixUser + shortHex(d) + "@" + g.Pseudonym(detect.KindDomain, domain, 0)
	case detect.KindCIDR:
		d := g.Digest(kind, value, attempt)
		if len(g.networks) > 0 {
			if net, err := netip.ParsePrefix(value); err == nil {
				for _, known := range g.networks {
					if known == net.Masked() {
						return g.netAddr(known, attempt).String() + keptSuffix(value[strings.LastIndexByte(value, '/')+1:], known.Addr().BitLen())
					}
				}
			}
		}
		return buildCIDR(value, d, func(k detect.Kind, addr string) (netip.Addr, bool) {
			a, err := netip.ParseAddr(g.pseudonym(k, addr, 0))
			return a, err == nil
		})
	case detect.KindIPv4, detect.KindIPv6:
		if len(g.networks) > 0 || g.tags {
			if addr, err := netip.ParseAddr(value); err == nil && !addr.Is4In6() && addr.Is4() == (kind == detect.KindIPv4) {
				if out, ok := g.addressFor(kind, value, addr, attempt); ok {
					return out.String()
				}
			}
		}
	case detect.KindPerson:
		d := g.Digest(kind, strings.ToLower(value), attempt)
		return g.renderer(kind).Render(d, value)
	}
	return g.renderer(kind).Render(g.Digest(kind, value, attempt), value)
}

// Digest returns the raw HMAC for kind, value and attempt without rendering.
// It exists for tests and for renderers that need a second digest.
func (g *Generator) Digest(kind detect.Kind, value string, attempt int) []byte {
	m := hmac.New(sha256.New, g.key)
	m.Write([]byte(kind))
	m.Write(separator)
	m.Write([]byte(value))
	m.Write(separator)
	m.Write([]byte(strconv.Itoa(attempt)))
	return m.Sum(nil)
}

// MaxLen returns the longest pseudonym any registered renderer can produce,
// with the tag of an address when the generator renders tags.
func (g *Generator) MaxLen() int {
	if g.tags {
		return g.maxLen + tagLen
	}
	return g.maxLen
}

// CheckSecret applies the rule of LoadSecret to a secret that came from
// elsewhere: ErrSecretTooShort when fewer than MinSecretLen bytes remain
// after trimming, nil otherwise.
func CheckSecret(secret []byte) error {
	if len(bytes.TrimSpace(secret)) < MinSecretLen {
		return ErrSecretTooShort
	}
	return nil
}

// IsPseudonym reports whether s, taken as a whole, has the shape of a
// pseudonym produced by any registered renderer. It does not consult a
// mapping table: a string of the right shape counts even if it was never
// generated. The forward pass does not use it. Since 031f72b a value is kept
// from a second replacement because the conversation's table knows it
// (mapping.Table.Knows and PseudonymSpans), and since 8560e73 a token of a
// hex shape also by its shape (ShapedSpans); a real address out of the
// carrier-grade NAT range has the shape this reports and is replaced all the
// same. The tests use it to check that every renderer knows its own output.
// A tagged address counts by its address part.
func (g *Generator) IsPseudonym(s string) bool {
	if s == "" {
		return false
	}
	s, _ = untagged(s)
	if (SecretRenderer{}).Matches(s) {
		return true
	}
	for _, r := range g.renderers {
		if r.Matches(s) {
			return true
		}
	}
	return false
}
