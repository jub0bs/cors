package origins

import (
	"bytes"
	"iter"
	"slices"
	"strconv"
	"strings"
)

// A Tree is a specialized radix tree that represents a (possibly infinite) set
// of Web origins. Once built, a Tree is read-only. The zero value corresponds
// to an empty tree.
type Tree struct {
	root *node
}

// NewTree returns a new tree in which all of ps (and no other origin patterns)
// have been inserted.
func NewTree(ps []*Pattern) Tree {
	// Sorting patterns with (*Pattern).Compare before inserting them in an
	// empty tree guarantees that the resulting tree be free of redundant
	// elements, thereby obviating any need to subsequently prune the tree.
	slices.SortFunc(ps, (*Pattern).Compare)
	// Avoid inserting identical patterns multiple times.
	ps = slices.CompactFunc(ps, (*Pattern).Equal)
	var t Tree
	if len(ps) > 0 {
		// Inserting the first pattern is easy, since t is empty.
		p := ps[0]
		s := strings.TrimPrefix(p.HostPattern, subdomainWildcard)
		t.root = &node{suf: s}
		t.root.add(p.Scheme, p.Port)
		// Now deal with the remaining patterns.
		ps = ps[1:]
	}
	for _, p := range ps {
		s := strings.TrimPrefix(p.HostPattern, subdomainWildcard)
		n := t.root
		for {
			prefixOfNSuf, prefixOfS, suf := splitAtCommonSuffix(n.suf, s)
			label1, ok1 := last(prefixOfNSuf)
			label2, ok2 := last(prefixOfS)
			if !ok1 {
				if !ok2 {
					// n.suf and s are equal.
					n.add(p.Scheme, p.Port)
					break
				} else {
					// n.suf is a strict suffix of s. Examples:
					//  - n.suf:     kin	or	    .kin
					//  - s:     pumpkin	or	pump.kin
					if n.isWildcardNode() && // example: .kin
						n.contains(p.Scheme, p.Port) {
						// Inserting p in t would cause redundancy. Let's not.
						break
					}
					// Look for an edge labeled label2 stemming from n.
					child := n.edges.find(label2)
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
						child.add(p.Scheme, p.Port)
						n.edges.add(label2, child)
						break
					}
					// Such an edge was found. Follow it and keep searching.
					s = prefixOfS
					n = child
					continue
				}
			} else {
				// If !ok2, s is a strict suffix of n.suf.
				// Example:
				//  - n.suf: akin
				//  - s:      kin
				//
				// However, because of how we sort ps before inserting
				// them into t, this case cannot occur.
				//
				// If ok2, neither n.suf nor s is a suffix (strict or not)
				// of the other.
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
					suf:    prefixOfNSuf,
					edges:  n.edges,
					leaves: n.leaves,
				}
				child2 := &node{suf: prefixOfS}
				child2.add(p.Scheme, p.Port)
				*n = node{suf: suf}
				n.edges.add(label1, child1)
				n.edges.add(label2, child2)
				break
			}
		}
	}
	return t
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
			return n.contains(o.Scheme, o.Port)
		}
		// n.suf is a strict suffix of s. Examples:
		//  - n.suf:  kin	or	 .kin
		//  - s:     akin	or	a.kin
		if n.isWildcardNode() && // example: .kin
			n.contains(o.Scheme, o.Port) {
			return true
		}
		// Look for an edge labeled label stemming from n.
		child := n.edges.find(label)
		if child == nil {
			return false
		}
		// Such an edge was found. Follow it and keep searching.
		s = prefixOfS
		n = child
	}
}

// Elems returns an iterator over textual representations of t's elements.
// The order is unspecified and unstable, in the sense that different calls to
// t.Elems may yield the elements in a different order.
func (t *Tree) Elems() iter.Seq[string] {
	return func(yield func(string) bool) {
		if t.IsEmpty() {
			return
		}
		t.root.elems("", yield)
	}
}

// A node represents a node of a Tree.
type node struct {
	// suf is the suffix of this node.
	suf string
	// edges represents edges to children of this node.
	edges edges
	// leaves represents scheme-ports pairs in this node.
	leaves leaves
}

// add adds the pair (scheme, port) in n.
func (n *node) add(scheme string, port int) {
	n.leaves.add(scheme, port)
}

// contains reports whether n contains the pair (scheme, port).
func (n *node) contains(scheme string, port int) bool {
	return n.leaves.contains(scheme, port)
}

// isWildcardNode reports whether n.suf starts with a period.
func (n *node) isWildcardNode() bool {
	return strings.HasPrefix(n.suf, string(labelSep))
}

// elems reports whether f(x) is true for the textual representation
// (using suf as base suffix) of every element x in n.
func (n *node) elems(suf string, f func(string) bool) bool {
	suf = n.suf + suf
	var maybeWildcard string
	if n.isWildcardNode() {
		maybeWildcard = subdomainWildcard
	}
	for scheme, port := range n.leaves.all() {
		var s string
		switch port {
		case absentPort:
			s = scheme + schemeHostSep + maybeWildcard + suf
		case arbitraryPort:
			s = scheme + schemeHostSep + maybeWildcard + suf + string(hostPortSep) + portWildcard
		default:
			s = scheme + schemeHostSep + maybeWildcard + suf + string(hostPortSep) + strconv.Itoa(port)
		}
		if !f(s) {
			return false
		}
	}
	for _, child := range n.edges.children {
		if !child.elems(suf, f) {
			return false
		}
	}
	return true
}

// edges represent a node's edges to its children.
// The zero value corresponds to the absence of edges.
type edges struct {
	labels   []byte  // unsorted; of length <= 256
	children []*node // parallels labels
}

// add inserts the child node for the given label.
// Precondition: es.labels does not contain label.
func (es *edges) add(label byte, child *node) {
	es.labels = append(es.labels, label)
	es.children = append(es.children, child)
}

// find returns the child node (if any) associated with label in es.
func (es *edges) find(label byte) *node {
	i := bytes.IndexByte(es.labels, label)
	if i < 0 {
		return nil
	}
	return es.children[i]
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

// contains reports whether ls contains (scheme, port).
//
// Precondition: port == arbitraryPort || 0 <= port && port <= math.MaxUint16
func (ls leaves) contains(scheme string, port int) bool {
	switch scheme {
	case schemeHTTPS:
		return ls.https.contains(port)
	default:
		ps, found := ls.nonHTTPS[scheme]
		return found && ps.contains(port)
	}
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
// Preconditions:
//   - All calls to ps.add involve distinct port values.
//   - port == arbitraryPort || 0 <= port && port <= math.MaxUint16
func (ps *portSet) add(port int) {
	if ps.v == arbitraryPort { // Nothing to do.
		return
	}
	if port == arbitraryPort {
		ps.v = arbitraryPort
		ps.m = nil
		return
	}
	if ps.v == 0 && len(ps.m) == 0 { // Empty set.
		ps.v = port + 1
		return
	}
	if ps.v != 0 {
		// Transition from singleton to map-based set.
		ps.m = make(map[uint16]struct{})
		ps.m[uint16(ps.v-1)] = struct{}{}
		ps.v = 0
	}
	ps.m[uint16(port)] = struct{}{}
}

// contains reports whether ps contains port (either because port is present,
// or because ps consists of arbitraryPort).
//
// Precondition: 0 <= port && port <= math.MaxUint16
func (ps portSet) contains(port int) bool {
	if ps.v == arbitraryPort {
		return true
	}
	if ps.v != 0 {
		return ps.v == port+1
	}
	_, found := ps.m[uint16(port)]
	return found
}

// all returns an iterator over the ports contained in ps.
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
