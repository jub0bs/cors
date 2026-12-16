//go:build !go1.27

package origins

// splitAtCommonSuffix finds the longest suffix common to x and y and returns
// x and y both trimmed of that suffix along with the suffix itself.
func splitAtCommonSuffix(x, y string) (string, string, string) {
	// This implementation is inlineable but not free of bounds checks.
	s, l := x, y // s for short, l for long
	if len(l) < len(s) {
		s, l = l, s
	}
	i := len(s)
	l = l[len(l)-i:]
	_ = l[:i] // hoist bounds checks on l out of the loop
	for ; 0 < i && s[i-1] == l[i-1]; i-- {
		// deliberately empty body
	}
	return x[:len(x)-len(s)+i], y[:len(y)-len(s)+i], s[i:]
}

// This is a no-op; see ./go127.go.
func cleanHost(host string) string {
	return host
}
