package origins

import (
	"bytes"
	"iter"
	"slices"
	"strconv"
	"strings"
)

// A Tree is a specialized radix tree that represents a (possibly infinite) set
// of Web origins. The zero value corresponds to an empty tree.
type Tree struct {
	root *node
}

// Insert inserts p in t.
func (t *Tree) Insert(p *Pattern) {
	s := strings.TrimPrefix(p.HostPattern, subdomainWildcard)
	if t.IsEmpty() {
		t.root = &node{suf: s}
		t.root.addLeaf(p.Scheme, p.Port)
		return
	}
	n := t.root
	for {
		prefixOfNSuf, prefixOfS, suf := splitAtCommonSuffix(n.suf, s)
		label1, ok1 := last(prefixOfNSuf)
		label2, ok2 := last(prefixOfS)
		switch {
		case !ok1 && !ok2:
			// n.suf and s are equal.
			n.addLeaf(p.Scheme, p.Port)
			return
		case !ok1 && ok2:
			// n.suf is a strict suffix of s. Examples:
			//  - n.suf:     kin	or	    .kin
			//  - s:     pumpkin	or	pump.kin
			if n.isWildcardNode() && // example: .kin
				n.covers(p.Scheme, p.Port) {
				// Inserting p in t would cause redundancy. Let's not.
				return
			}
			// Look for an edge labeled label2 stemming from n.
			child := n.find(label2)
			if child == nil {
				// No such edge was found.
				// Create one leading to the new child:
				//
				//      ...
				//     /
				//  kin - ...
				//     \
				//      pump (child)
				//
				child = &node{suf: prefixOfS}
				child.addLeaf(p.Scheme, p.Port)
				n.labels = append(n.labels, label2)
				n.children = append(n.children, child)
				return
			}
			// Such an edge was found. Follow it and keep searching.
			s = prefixOfS
			n = child
			continue
		case ok1 && !ok2:
			// s is a strict suffix of n.suf.
			// Example:
			//  - n.suf: akin
			//  - s:      kin
			//
			// Perform a one-way split of n:
			//
			//  kin - a (child)
			//
			child := &node{
				suf:      prefixOfNSuf,
				labels:   n.labels,
				children: n.children,
				leaves:   n.leaves,
			}
			*n = node{
				suf:      suf,
				labels:   []byte{label1},
				children: []*node{child},
			}
			n.addLeaf(p.Scheme, p.Port)
			return
		case ok1 && ok2:
			// Neither n.suf nor s is a suffix (strict or not) of the other.
			// Example:
			//  - n.suf:    akin
			//  - s:     pumpkin
			//
			// Perform a two-way split of n:
			//
			//   kin - a (child1)
			//      \
			//       pump (child2)
			//
			child1 := &node{
				suf:      prefixOfNSuf,
				labels:   n.labels,
				children: n.children,
				leaves:   n.leaves,
			}
			child2 := &node{suf: prefixOfS}
			child2.addLeaf(p.Scheme, p.Port)
			*n = node{
				suf:      suf,
				labels:   []byte{label1, label2},
				children: []*node{child1, child2},
			}
			return
		}
	}
}

// last, if s is not empty, returns the last byte in s and true;
// otherwise, it returns zero and false.
func last(s string) (byte, bool) {
	if len(s) == 0 {
		return 0, false
	}
	return s[len(s)-1], true
}

// IsEmpty reports whether t is empty.
func (t *Tree) IsEmpty() bool {
	return t.root == nil
}

// Contains reports whether t contains o.
func (t *Tree) Contains(o *Origin) bool {
	if t.IsEmpty() {
		return false
	}
	s := o.Host
	n := t.root
	for {
		prefixOfS, ok := strings.CutSuffix(s, n.suf)
		if !ok {
			// n.suf is NOT a suffix of s. Example:
			// - n.suf: akin
			// - s:      kin
			return false
		}
		// n.suf is a suffix of s.
		label, ok := last(prefixOfS)
		if !ok {
			// n.suf == s
			return n.covers(o.Scheme, o.Port)
		}
		// n.suf is a strict suffix of s. Examples:
		//  - n.suf:  kin	or	 .kin
		//  - s:     akin	or	a.kin
		if n.isWildcardNode() && // example: .kin
			n.covers(o.Scheme, o.Port) {
			return true
		}
		// Look for an edge labeled label stemming from n.
		child := n.find(label)
		if child == nil {
			return false
		}
		// Such an edge was found. Follow it and keep searching.
		s = prefixOfS
		n = child
	}
}

// Size returns the smallest number of origin patterns that constitute t.
// Note that t's size could be derived from t.Elems, but Size is faster.
func (t *Tree) Size() int {
	return t.root.size()
}

// Elems returns an iterator over textual representations of t's elements.
// The order is unspecified and unstable, in the sense that different calls to
// t.Elems may yield the elements in a different order.
func (t *Tree) Elems() iter.Seq[string] {
	return func(yield func(string) bool) {
		if t.IsEmpty() {
			return
		}
		var scratch [maxPatternLen]byte // reusable stack-allocated array
		t.root.elems(newPatternBuffer(&scratch), yield)
	}
}

// A node represents a node of a Tree.
type node struct {
	// suf is the suffix of this node.
	suf string
	// labels tag the edges to the children of this node.
	// This slice is unsorted.
	labels []byte
	// children are the children of this node.
	// This slice parallels labels.
	children []*node
	// leaves represents scheme-ports pairs in this node.
	leaves leaves
}

// addLeaf adds the pair (scheme, port) in n and eliminates any redundancy
// that may appear in n's descendants as a result of this addition.
func (n *node) addLeaf(scheme string, port int) {
	n.leaves.add(scheme, port)
	if n.isWildcardNode() {
		n.pruneDescendants(scheme, port)
	}
}

// pruneDescendants walks down the descendants of n and prunes them of the
// leaves covered by the (scheme, port) pair.
func (n *node) pruneDescendants(scheme string, port int) {
	// Because we possibly shrink n.labels (and n.children) by one,
	// we iterate over n.labels backward rather than forward.
	for i := range slices.Backward(n.labels) {
		child := n.children[i]
		covered := child.leaves.remove(scheme, port)
		// If child is a wildcard node and already covered (scheme, port),
		// its own descendants were already pruned when that pair was added
		// to child.
		// Otherwise (including when child is non-wildcard, as it then only
		// covers itself), we must keep recursing into child's descendants.
		if !covered || !child.isWildcardNode() {
			child.pruneDescendants(scheme, port)
		}
		if !child.isLeafless() {
			continue
		}
		// child is leafless.
		switch len(child.labels) {
		case 0: // child is childless.
			// Delete the ith edge in n.
			switch len(n.labels) {
			// len(n.labels) is positive because we're in the middle of an
			// iteration over n.labels.
			case 1:
				n.labels = nil
				n.children = nil
			default: // len(n.labels) >= 2
				// See https://go.dev/wiki/SliceTricks#delete-without-preserving-order.
				var (
					last     = len(n.labels) - 1
					labels   = n.labels
					children = n.children
				)
				labels[i] = labels[last]
				n.labels = labels[:last]
				children[i] = children[last]
				n.children = children[:last]
				children[last] = nil // nil out the obsolete element, for GC
			}
		case 1: // child has a single child.
			// Fold the latter into the former.
			grandChild := child.children[0]
			grandChild.suf += child.suf
			n.children[i] = grandChild
			child.labels = nil
			child.children = nil
		default: // child still has two or more children.
			// Keep it as an internal node.
		}
	}
}

// find returns the child node (if any) associated with label in n.
func (n *node) find(label byte) *node {
	i := bytes.IndexByte(n.labels, label)
	if i < 0 {
		return nil
	}
	return n.children[i]
}

// covers reports whether n covers the pair (scheme, port).
func (n *node) covers(scheme string, port int) bool {
	return n.leaves.covers(scheme, port)
}

// size returns the sum of the size of n.leaves and the sizes of n's children.
func (n *node) size() int {
	if n == nil {
		return 0
	}
	acc := n.leaves.size()
	for _, child := range n.children {
		acc += child.size()
	}
	return acc
}

// isLeafless reports whether n has no leaves.
func (n *node) isLeafless() bool {
	ls := n.leaves
	return ls.https.isEmpty() && len(ls.nonHTTPS) == 0
}

// isWildcardNode reports whether n.suf starts with a period.
func (n *node) isWildcardNode() bool {
	return strings.HasPrefix(n.suf, string(labelSep))
}

// elems reports whether f(x) is true for the string representation x of every
// Pattern that n conceptually leads to.
func (n *node) elems(pb patternBuffer, f func(string) bool) bool {
	pb.prepend(n.suf)
	var maybeWildcard string
	if n.isWildcardNode() {
		maybeWildcard = subdomainWildcard
	}
	for scheme, port := range n.leaves.all() {
		pb := pb // Each leaf needs to operate on its own copy of pb.
		pb.prepend(maybeWildcard)
		pb.prepend(schemeHostSep)
		pb.prepend(scheme)
		if !f(pb.stringWithPort(port)) {
			return false
		}
	}
	for _, child := range n.children {
		if !child.elems(pb, f) {
			return false
		}
	}
	return true
}

// patternBuffer is a specialized buffer for incrementally building the string
// representation of a Pattern without incurring too many allocations.
type patternBuffer struct {
	b     *[maxPatternLen]byte
	start uint
	end   uint
}

// Precondition: scratch is non-nil.
func newPatternBuffer(scratch *[maxPatternLen]byte) patternBuffer {
	const slack = uint(len(string(hostPortSep))) + maxPortLen // len(":65355")
	return patternBuffer{
		b:     scratch,
		start: maxPatternLen - slack,
		end:   maxPatternLen - slack,
	}
}

// Precondition: pb.start >= uint(len(s))
func (pb *patternBuffer) prepend(s string) {
	pb.start -= uint(len(s))
	copy(pb.b[pb.start:], s)
}

func (pb *patternBuffer) stringWithPort(port int) string {
	b := pb.b[pb.start:pb.end]
	switch port {
	case absentPort:
		// Nothing to do.
	case arbitraryPort:
		b = append(b, string(hostPortSep)+portWildcard...)
	default:
		b = strconv.AppendInt(append(b, hostPortSep), int64(port), 10)
	}
	return string(b)
}

// leaves is a hybrid data structure (optimized for the https scheme) that
// represents a set of (scheme, port) pairs. The zero value corresponds to an
// empty set.
type leaves struct {
	https    portSet
	nonHTTPS map[string]portSet
}

// add adds (scheme, port) in ls.
//
// Precondition: port == arbitraryPort || 0 <= port && port <= math.MaxUint16
func (ls *leaves) add(scheme string, port int) {
	switch scheme {
	case schemeHTTPS:
		ls.https.add(port)
	default:
		if ls.nonHTTPS == nil {
			ls.nonHTTPS = make(map[string]portSet)
		}
		ps := ls.nonHTTPS[scheme]
		ps.add(port)
		ls.nonHTTPS[scheme] = ps
	}
}

// remove deletes (scheme, port) from ls and reports whether ls covered
// (scheme, port).
//
// Precondition: port == arbitraryPort || 0 <= port && port <= math.MaxUint16
func (ls *leaves) remove(scheme string, port int) (covered bool) {
	switch scheme {
	case schemeHTTPS:
		return ls.https.remove(port)
	default:
		ps, found := ls.nonHTTPS[scheme]
		if !found {
			return false
		}
		covered = ps.remove(port)
		if ps.isEmpty() {
			delete(ls.nonHTTPS, scheme)
			if len(ls.nonHTTPS) == 0 {
				ls.nonHTTPS = nil
			}
		} else {
			ls.nonHTTPS[scheme] = ps
		}
		return
	}
}

// covers reports whether ls covers (scheme, port).
//
// Precondition: port == arbitraryPort || 0 <= port && port <= math.MaxUint16
func (ls leaves) covers(scheme string, port int) bool {
	switch scheme {
	case schemeHTTPS:
		return ls.https.covers(port)
	default:
		ps, found := ls.nonHTTPS[scheme]
		return found && ps.covers(port)
	}
}

// size returns the number of (scheme, port) pairs in ls.
func (ls leaves) size() int {
	acc := ls.https.size()
	for _, ps := range ls.nonHTTPS {
		acc += ps.size()
	}
	return acc
}

// all returns an iterator over the (scheme, port) pairs covered by ls.
func (ls leaves) all() iter.Seq2[string, int] {
	return func(yield func(string, int) bool) {
		for p := range ls.https.all() {
			if !yield(schemeHTTPS, p) {
				return
			}
		}
		for scheme, portSet := range ls.nonHTTPS {
			for p := range portSet.all() {
				if !yield(scheme, p) {
					return
				}
			}
		}
	}
}

// A portSet is a hybrid data structure that represents a set of ports.
// The zero value corresponds to an empty set.
type portSet struct {
	// v optionally holds either a single discrete port (offset by 1) or
	// arbitraryPort; its value is 0 if and only if m is non-nil.
	v int
	// m is a map-based set (lazily initialized).
	m map[uint16]struct{}
}

// add adds port in ps.
//
// Precondition: port == arbitraryPort || 0 <= port && port <= math.MaxUint16
func (ps *portSet) add(port int) {
	switch {
	case ps.v == arbitraryPort:
		// Nothing to do.
	case port == arbitraryPort:
		ps.v = arbitraryPort
		ps.m = nil
	case ps.v == 0 && len(ps.m) == 0: // Empty set.
		ps.v = port + 1
	case ps.v == port+1:
		// Nothing to do.
	case ps.v != 0:
		// Transition from singleton to map-based set.
		ps.m = make(map[uint16]struct{})
		ps.m[uint16(ps.v-1)] = struct{}{}
		ps.v = 0
		fallthrough
	default:
		ps.m[uint16(port)] = struct{}{}
	}
}

// remove deletes port from ps and reports whether ps already covered port
// (either because port was present and removed, or because ps consists of
// arbitraryPort).
//
// Precondition: port == arbitraryPort || 0 <= port && port <= math.MaxUint16
func (ps *portSet) remove(port int) (covered bool) {
	switch {
	case port == arbitraryPort:
		covered = ps.v == arbitraryPort
		// Clear the set.
		*ps = portSet{}
		return
	case ps.v == arbitraryPort:
		// A discrete port cannot be removed from a set covering all ports.
		return true
	case ps.v != 0:
		if ps.v == port+1 {
			ps.v = 0
			return true
		}
		return false
	case ps.m == nil:
		return false
	default: // map-based set
		_, found := ps.m[uint16(port)]
		if !found {
			return false
		}
		delete(ps.m, uint16(port))
		covered = true
		if len(ps.m) == 1 {
			// Transition from map-based set back to singleton.
			for p := range ps.m {
				ps.v = int(p) + 1
			}
			ps.m = nil
		}
		return
	}
}

// covers reports whether ps covers port (either because port is present, or
// because ps consists of arbitraryPort).
//
// Precondition: port == arbitraryPort || 0 <= port && port <= math.MaxUint16
func (ps portSet) covers(port int) bool {
	switch {
	case ps.v == arbitraryPort:
		return true
	case port == arbitraryPort:
		return false
	case ps.v != 0:
		return ps.v == port+1
	default:
		_, found := ps.m[uint16(port)]
		return found
	}
}

// isEmpty reports whether ps is empty.
func (ps portSet) isEmpty() bool {
	return ps.v == 0 && ps.m == nil
}

// size returns the number of ports in ps. arbitraryPort counts as one.
func (ps portSet) size() int {
	if ps.v != 0 {
		return 1
	}
	return len(ps.m)
}

// all returns an iterator over the ports covered by ps.
func (ps portSet) all() iter.Seq[int] {
	return func(yield func(int) bool) {
		switch {
		case ps.v == arbitraryPort:
			yield(arbitraryPort)
		case ps.v != 0:
			yield(ps.v - 1)
		default:
			for p := range ps.m {
				if !yield(int(p)) {
					return
				}
			}
		}
	}
}
