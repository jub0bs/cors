package origins

import (
	"math"
	"net/netip"
	"strings"
	"sync"

	"github.com/jub0bs/cors/cfgerrors"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	schemeHostSep = "://" // scheme-host separator
	hostPortSep   = ':'   // host-port separator
	labelSep      = '.'   // DNS-label separator

	subdomainWildcard = "*" // marks one or more period-separated DNS labels
	wildcardSeq       = subdomainWildcard + string(labelSep)
	portWildcard      = "*" // marks an arbitrary (possibly implicit) port number
)

const (
	// maxHostLen is the maximum length of a host, which is dominated by
	// the maximum length of an (absolute) domain name (253);
	// see https://devblogs.microsoft.com/oldnewthing/20120412-00/?p=7873.
	maxHostLen = 253
	// maxSchemeLen is the maximum tolerated length for schemes.
	// Its value is somewhat arbitrary but chosen so as to cover the great
	// majority of commonly used schemes.
	maxSchemeLen = 64
	// maxPortLen is the maximum length of a port's decimal representation.
	maxPortLen = len("65535")
	// maxHostPortLen is the maximum length of an origin's host-port part.
	maxHostPortLen = maxHostLen + len(string(hostPortSep)) + maxPortLen
	// maxOriginLen is the maximum length of an origin.
	maxOriginLen = maxSchemeLen + len(schemeHostSep) + maxHostPortLen
	// maxPatternLen is the maximum length of an origin pattern.
	// It is simply equal to maxOriginLen because *. is a placeholder for at
	// least two bytes (e.g. "a.").
	maxPatternLen = maxOriginLen
)

// Kind represents the kind of a host pattern.
type Kind uint8

const (
	Domain              Kind = iota // exact domain
	ArbitrarySubdomains             // arbitrary subdomains of a domain
	NonLoopbackIP                   // non-loopback IP address
	LoopbackIP                      // loopback IP address
)

// A Pattern represents an origin pattern.
// The zero value does not correspond to a valid pattern.
type Pattern struct {
	// Scheme is the scheme of this origin pattern.
	Scheme string
	// HostPattern is the host pattern of this origin pattern.
	HostPattern string
	// Port is the positive port number (if any) of this origin pattern.
	// The zero value marks the absence of an explicit port.
	// -1 is used as a sentinel value to indicate that all ports are allowed.
	Port int32
	// Kind is the kind of this origin pattern's host pattern.
	Kind Kind
}

// ParsePattern parses str into a fully valid [Pattern] structure.
// If it fails, it returns a non-nil error and some invalid pattern.
// Note that origin pattern "*" is handled elsewhere.
func ParsePattern(str string) (p Pattern, err error) {
	// Using [url.Parse] to parse str is tempting, but the impedance
	// mismatch between that function's behavior and our needs is too great;
	// not only does this function allocates too much for our taste, but it
	// is in some ways too permissive and in other ways too strict.
	// Relying on manual scanning and parsing and on net/netip
	// and golang.org/x/net packages seems like a good alternative.

	// As a defensive measure against maliciously long origin patterns,
	// let's first check the length of str.
	if len(str) > maxPatternLen {
		err = invalidOriginPatternError(str)
		return
	}
	if str == "null" {
		// If credentialed access isn't enabled, the null origin is no less
		// secure than origin pattern "*" is, but users who wish to allow
		// any origin can specify that pattern instead of the null origin.
		err = prohibitedOriginPatternError(str)
		return
	}
	var (
		rest string
		ok   bool
	)
	p.Scheme, rest, ok = parseScheme(str)
	if !ok {
		err = invalidOriginPatternError(str)
		return
	}
	if p.Scheme == "file" {
		// Origins whose scheme is "file" get serialized to "null" (see
		// https://fetch.spec.whatwg.org/#serializing-a-request-origin)
		// and we prohibit the null origin.
		err = prohibitedOriginPatternError(str)
		return
	}

	rest, ok = strings.CutPrefix(rest, schemeHostSep)
	if !ok {
		err = invalidOriginPatternError(str)
		return
	}
	p.HostPattern, p.Kind, rest, err = parseHostPattern(rest, str)
	if err != nil {
		return
	}
	// Note that we tolerate origin patterns consisting of the https scheme and
	// an IP-address host pattern, in order to cater for RFC 8738.
	if rest != "" {
		rest, ok = strings.CutPrefix(rest, string(hostPortSep))
		if !ok {
			err = invalidOriginPatternError(str)
			return
		}
		p.Port, ok = parsePortPattern(rest)
		if !ok {
			err = invalidOriginPatternError(str)
			return
		}
		if isDefaultPortForScheme(p.Scheme, p.Port) {
			err = prohibitedOriginPatternError(str)
			return
		}
	}
	return p, nil
}

func prohibitedOriginPatternError(pattern string) error {
	return &cfgerrors.UnacceptableOriginPatternError{
		Value:  pattern,
		Reason: "prohibited",
	}
}

func invalidOriginPatternError(pattern string) error {
	return &cfgerrors.UnacceptableOriginPatternError{
		Value:  pattern,
		Reason: "invalid",
	}
}

// parseScheme parses a URI scheme. If successful, it returns the scheme,
// the unconsumed part of str, and true; otherwise, its ok result is false.
func parseScheme(str string) (scheme, rest string, ok bool) {
	// See https://www.rfc-editor.org/rfc/rfc3986.html#section-3.1.

	if str == "" || !isLowerAlpha(str[0]) {
		return
	}
	end := min(maxSchemeLen, len(str))
	for i := 1; i < end; i++ {
		if !isSubsequentSchemeByte(str[i]) {
			return str[:i], str[i:], true
		}
	}
	return str[:end], str[end:], true
}

// isLowerAlpha reports whether c is in the 0x61-0x7A ASCII range.
func isLowerAlpha(c byte) bool {
	return 'a' <= c && c <= 'z'
}

// isSubsequentSchemeByte reports whether c a valid byte at index >= 1 in a scheme.
func isSubsequentSchemeByte(c byte) bool {
	// See https://www.rfc-editor.org/rfc/rfc3986.html#section-3.1.
	const mask = 0 |
		1<<'+' |
		1<<'-' |
		1<<'.' |
		(1<<10-1)<<'0' |
		(1<<26-1)<<'a'
	return ((uint64(1)<<c)&(mask&math.MaxUint64) |
		(uint64(1)<<(c-64))&(mask>>64)) != 0
}

// parseHostPattern scans and validates a host pattern in str.
// If it succeeds, it returns the host pattern, its kind, the unconsumed part
// of str, and nil; otherwise, its err result is some non-nil error.
func parseHostPattern(str, rawOriginPattern string) (hostPattern string, kind Kind, rest string, err error) {
	var assumeIP, arbitrarySubs bool
	if str != "" && str[0] == '[' { // str must be an IPv6 address.
		var ok bool
		hostPattern, rest, ok = strings.Cut(str[1:], "]")
		if !ok { // unmatched left bracket
			err = invalidOriginPatternError(rawOriginPattern)
			return
		}
		assumeIP = true
	} else { // str must be either an IPv4 address or a domain pattern.
		hostPattern, rest, arbitrarySubs = scanHostPattern(str)
		if arbitrarySubs {
			kind = ArbitrarySubdomains
		}
		// If the last non-empty label starts with a digit,
		// assume an IPv4 address, since no TLD starts with a digit
		// (see https://www.iana.org/domains/root/db).
		var (
			b  byte
			ok bool
		)
		if b, ok = firstByteOfRightmostLabel(hostPattern); !ok {
			err = invalidOriginPatternError(rawOriginPattern)
			return
		}
		assumeIP = isDigit(b)
		if assumeIP && arbitrarySubs {
			err = invalidOriginPatternError(rawOriginPattern)
			return
		}
	}
	if assumeIP { // hostPattern must be an IPv4 or IPv6 address.
		var ip netip.Addr
		ip, err = netip.ParseAddr(hostPattern)
		if err != nil || ip.Zone() != "" {
			err = invalidOriginPatternError(rawOriginPattern)
			return
		}
		if ip.Is4In6() || hostPattern != ip.String() {
			err = prohibitedOriginPatternError(rawOriginPattern)
			return
		}
		if ip.IsLoopback() {
			kind = LoopbackIP
		} else {
			kind = NonLoopbackIP
		}
		return hostPattern, kind, rest, nil
	}
	// hostPattern must be a domain pattern.
	host, arbitrarySubs := strings.CutPrefix(hostPattern, wildcardSeq)
	if arbitrarySubs && len(host) > maxHostLen-len(wildcardSeq) {
		err = invalidOriginPatternError(rawOriginPattern)
		return
	}
	if _, err = profile().ToASCII(cleanHost(host)); err != nil {
		err = prohibitedOriginPatternError(rawOriginPattern)
		return
	}
	return hostPattern, kind, rest, nil
}

// scanHostPattern scans a host pattern in str; it does not
// attempt to validate the resulting host pattern.
// It returns the scanned host pattern, the unconsumed part of str, and reports
// whether the host pattern starts with the *. sequence.
func scanHostPattern(str string) (hostPattern, rest string, arbitrarySubs bool) {
	arbitrarySubs = strings.HasPrefix(str, wildcardSeq)
	for i, c := range []byte(str) {
		// Skip over "*." if needed.
		if arbitrarySubs && i < len(wildcardSeq) {
			continue
		}
		if !isDomainByte(c) {
			return str[:i], str[i:], arbitrarySubs
		}
	}
	return str, "", arbitrarySubs
}

// isDomainByte reports whether c is an ASCII lowercase letter, an ASCII digit,
// a hyphen (0x2D), a period (0x2E), or an underscore (0x5F).
func isDomainByte(c byte) bool {
	const mask = 0 |
		1<<'-' |
		1<<labelSep |
		(1<<10-1)<<'0' |
		(1<<26-1)<<'a' |
		1<<'_' // see https://stackoverflow.com/q/2180465
	return ((uint64(1)<<c)&(mask&(1<<64-1)) |
		(uint64(1)<<(c-64))&(mask>>64)) != 0
}

// firstByteOfRightmostLabel returns
//   - the first byte of the rightmost label in hostPattern and true
//     if hostPattern contains no empty root label, or
//   - the first byte of the second rightmost label in hostPattern and true
//     if hostPattern contains an empty root label.
//
// If no such byte is found in hostPattern, firstByteOfRightmostLabel's ok
// result is false.
func firstByteOfRightmostLabel(hostPattern string) (_ byte, ok bool) {
	rest, label, _ := lastCutByte(hostPattern, labelSep)
	if label != "" {
		return label[0], true
	}
	// hostPattern contains an empty root label.
	_, label, _ = lastCutByte(rest, labelSep)
	if label != "" {
		return label[0], true
	}
	return
}

// isDigit reports whether c is in the 0x30-0x39 ASCII range.
func isDigit(c byte) bool {
	return '0' <= c && c <= '9'
}

// lastCutByte slices s around the last instance of sep, returning the text
// before and after sep. The found result reports whether sep appears in s.
// If sep does not appear in s, lastCutByte returns "", s, false.
func lastCutByte(s string, sep byte) (before, after string, found bool) {
	// Relying on strings.LastIndexByte here is tempting but would bring
	// the function's inlining cost over budget. Instead, let's just manually
	// inline strings.LastIndexByte; there's no performance downside in doing
	// so, because strings.LastIndexByte only has a pure-Go implementation.
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == sep {
			return s[:i], s[i+1:], true
		}
	}
	return "", s, false
}

var profile = sync.OnceValue(func() *idna.Profile {
	return idna.New(
		idna.BidiRule(),
		idna.ValidateLabels(true),
		idna.StrictDomainName(true),
		idna.VerifyDNSLength(true),
	)
})

// parsePortPattern parses a port pattern.
// It it succeeds, it returns the port number and true;
// otherwise, it returns 0 and false.
func parsePortPattern(str string) (int32, bool) {
	if str == portWildcard {
		return arbitraryPort, true
	}
	p, ok := parsePort(str)
	return int32(p), ok
}

const (
	absentPort = 0
	// arbitraryPort is a sentinel value that subsumes all other port numbers.
	// arbitraryPort is, by design, less than all of the other valid
	// Pattern.Port values.
	arbitraryPort = -1
)

// isDefaultPortForScheme returns true for the following combinations
//   - (https, 443)
//   - (http, 80)
//
// and false otherwise.
func isDefaultPortForScheme(scheme string, port int32) bool {
	const (
		portHTTP   = 80
		schemeHTTP = "http"
		portHTTPS  = 443
	)
	return port == portHTTP && scheme == schemeHTTP ||
		port == portHTTPS && scheme == schemeHTTPS
}

const schemeHTTPS = "https"

// IsDeemedInsecure reports whether all of the following conditions are
// fulfilled:
//   - p's scheme is not https,
//   - p's host is not a loopback IP address,
//   - p's host is not a [localhost name].
//
// Note: protocols using a scheme other than https may well encrypt traffic,
// but let's be conservative here.
//
// [localhost name]: https://datatracker.ietf.org/doc/html/rfc6761#section-6.3
func (p *Pattern) IsDeemedInsecure() bool {
	if p.Scheme == schemeHTTPS || p.Kind == LoopbackIP {
		return false
	}
	// Section 6.3 of RFC 6761 states that "users may assume that
	// IPv4 and IPv6 address queries for localhost names
	// will always resolve to the respective IP loopback address".
	// See https://datatracker.ietf.org/doc/html/rfc6761#section-6.3.
	const period = string(labelSep)
	trimmed := strings.TrimSuffix(p.HostPattern, period) // Handle FQDNs also.
	before, found := strings.CutSuffix(trimmed, "localhost")
	return !found || (before != "" && !strings.HasSuffix(before, period))
}

// HostIsEffectiveTLD reports whether p's host is an effective top-level
// domain (eTLD), also known as [public suffix].
//
// [public suffix]: https://publicsuffix.org/list/
func (p *Pattern) HostIsEffectiveTLD() bool {
	host := strings.TrimPrefix(p.HostPattern, wildcardSeq)
	// For cases like of a Web origin whose host contains an empty root label,
	// we need to elide the latter (and the preceding period) for this check.
	host = strings.TrimSuffix(host, string(labelSep))
	// We ignore the second (boolean) result because
	// it's false for some listed eTLDs (e.g. github.io)
	etld, _ := publicsuffix.PublicSuffix(host)
	return etld == host
}

// Compare returns an integer comparing two [*Pattern] values
//   - first by lexicographical order of their reversed host patterns,
//   - second by lexicographical order of their schemes,
//   - third by increasing order of their ports.
//
// The result will be
//   - -1 if *p is less than *p2,
//   - 0 if *p == *p2,
//   - +1 if *p is greater than *p2.
//
// Precondition: p and p2 are non-nil.
func (p *Pattern) Compare(p2 *Pattern) int {
	// Conveniently for us, '*' (0x2A) requires no special handling,
	// since it is less that all other valid host-pattern bytes.
	if c := reverseCompare(p.HostPattern, p2.HostPattern); c != 0 {
		return c
	}
	if c := strings.Compare(p.Scheme, p2.Scheme); c != 0 {
		return c
	}
	// We declare arbitraryPort to be less than all other port values.
	return intsCompare(p.Port, p2.Port)
}

func intsCompare[Int int32 | int](x, y Int) int {
	switch {
	case x < y:
		return -1
	default:
		return 0
	case x > y:
		return +1
	}
}

// Equal reports whether *p == *p2.
// Precondition: p and p2 are non-nil.
func (p *Pattern) Equal(p2 *Pattern) bool {
	return *p == *p2
}
