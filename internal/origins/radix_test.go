package origins_test

import (
	"iter"
	"slices"
	"testing"

	"github.com/jub0bs/cors/internal/origins"
)

func TestTree(t *testing.T) {
	cases := []struct {
		desc     string
		patterns []string
		accepts  []string
		rejects  []string
		elems    []string
	}{
		{
			desc: "empty tree",
			rejects: []string{
				"https://cat",
				"https://concat",
				"https://kin",
				"https://pin",
			},
		}, {
			desc: "one wildcard-free pattern",
			patterns: []string{
				"https://cat",
			},
			elems: []string{
				"https://cat",
			},
			accepts: []string{
				"https://cat",
			},
			rejects: []string{
				"https://concat",
				"https://kin",
				"https://pin",
			},
		}, {
			desc: "wildcard-free patterns",
			patterns: []string{
				"https://cat",
				"https://concat",
				"https://kin",
				"https://pin",
			},
			elems: []string{
				"https://cat",
				"https://concat",
				"https://kin",
				"https://pin",
			},
			accepts: []string{
				"https://cat",
				"https://concat",
				"https://kin",
				"https://pin",
			},
			rejects: []string{
				// different scheme
				"http://cat",
				"http://concat",
				"http://kin",
				"http://pin",
				// different port
				"https://cat:1",
				"https://concat:1",
				"https://kin:1",
				"https://pin:1",
				// truncated host (at the end)
				"https://ca",
				"https://con",
				"https://ki",
				"https://p",
				// truncated host (at the start)
				"https://at",
				"https://ncat",
				"https://in",
				"https://n",
				// host prepended with rubbish
				"https://copycat",
				"https://stringconcat",
				"https://akin",
				"https://bespin",
				// regression tests for GHSA-vhxv-fg4m-p2w8
				"https://pkin",
				"https://kpin",
			},
		}, {
			desc: "wildcard-free patterns with some duplicates",
			patterns: []string{
				"https://cat",
				"https://concat",
				"https://kin",
				"https://pin",
				"https://cat",
				"https://concat",
				"https://kin",
				"https://pin",
			},
			elems: []string{
				"https://cat",
				"https://concat",
				"https://kin",
				"https://pin",
			},
			accepts: []string{
				"https://cat",
				"https://concat",
				"https://kin",
				"https://pin",
			},
			rejects: []string{
				// different scheme
				"http://cat",
				"http://concat",
				"http://kin",
				"http://pin",
				// different port
				"https://cat:1",
				"https://concat:1",
				"https://kin:1",
				"https://pin:1",
				// truncated host (at the end)
				"https://ca",
				"https://con",
				"https://ki",
				"https://p",
				// truncated host (at the start)
				"https://at",
				"https://ncat",
				"https://in",
				"https://n",
				// host prepended with rubbish
				"https://copycat",
				"https://stringconcat",
				"https://akin",
				"https://bespin",
				// regression tests for GHSA-vhxv-fg4m-p2w8
				"https://pkin",
				"https://kpin",
			},
		}, {
			desc: "wildcard-free host patterns, multiple ports",
			patterns: []string{
				"https://cat",
				"https://concat",
				"https://kin",
				"https://pin",
				"https://cat:1",
				"https://concat:1",
				"https://kin:1",
				"https://pin:1",
			},
			elems: []string{
				"https://cat",
				"https://cat:1",
				"https://concat",
				"https://concat:1",
				"https://kin",
				"https://kin:1",
				"https://pin",
				"https://pin:1",
			},
			accepts: []string{
				"https://cat",
				"https://concat",
				"https://kin",
				"https://pin",
				"https://cat:1",
				"https://concat:1",
				"https://kin:1",
				"https://pin:1",
			},
			rejects: []string{
				// different scheme
				"http://cat",
				"http://concat",
				"http://kin",
				"http://pin",
				"http://cat:1",
				"http://concat:1",
				"http://kin:1",
				"http://pin:1",
				// different port
				"https://cat:2",
				"https://concat:2",
				"https://kin:2",
				"https://pin:2",
				// truncated host (at the end)
				"https://ca",
				"https://con",
				"https://ki",
				"https://p",
				"https://ca:1",
				"https://con:1",
				"https://ki:1",
				"https://p:1",
				// truncated host (at the start)
				"https://at",
				"https://ncat",
				"https://in",
				"https://n",
				"https://at:1",
				"https://ncat:1",
				"https://in:1",
				"https://n:1",
				// host prepended with rubbish
				"https://copycat",
				"https://stringconcat",
				"https://akin",
				"https://bespin",
				"https://copycat:1",
				"https://stringconcat:1",
				"https://akin:1",
				"https://bespin:1",
				// regression tests for GHSA-vhxv-fg4m-p2w8
				"https://pkin",
				"https://kpin",
				"https://pkin:1",
				"https://kpin:1",
			},
		}, {
			desc: "wildcard-free patterns in reverse insertion order",
			patterns: []string{
				"https://pin",
				"https://kin",
				"https://concat",
				"https://cat",
			},
			elems: []string{
				"https://cat",
				"https://concat",
				"https://kin",
				"https://pin",
			},
			accepts: []string{
				"https://cat",
				"https://concat",
				"https://kin",
				"https://pin",
			},
			rejects: []string{
				// different scheme
				"http://cat",
				"http://concat",
				"http://kin",
				"http://pin",
				// different port
				"https://cat:1",
				"https://concat:1",
				"https://kin:1",
				"https://pin:1",
				// truncated host (at the end)
				"https://ca",
				"https://con",
				"https://ki",
				"https://p",
				// truncated host (at the start)
				"https://at",
				"https://ncat",
				"https://in",
				"https://n",
				// host prepended with rubbish
				"https://copycat",
				"https://stringconcat",
				"https://akin",
				"https://bespin",
				// regression tests for GHSA-vhxv-fg4m-p2w8
				"https://pkin",
				"https://kpin",
			},
		}, {
			desc: "some wildcard-full patterns",
			patterns: []string{
				"https://cat",
				"https://concat",
				"https://*.kin",
				"https://a.kin",
				"https://*.kin:1",
				"https://pin",
			},
			elems: []string{
				"https://*.kin",
				"https://*.kin:1",
				"https://cat",
				"https://concat",
				"https://pin",
			},
			accepts: []string{
				"https://cat",
				"https://concat",
				"https://a.kin",
				"https://pin",
				// extended host, same port
				"https://nap.kin",
				"https://nap.kin:1",
			},
			rejects: []string{
				// different scheme
				"http://cat",
				"http://concat",
				"http://a.kin",
				"http://pin",
				"http://nap.kin",
				"http://nap.kin:1",
				// different port
				"http://cat:1",
				"http://concat:1",
				"http://pin:1",
				// truncated host (at the end)
				"http://ca",
				"http://conca",
				"http://nap.ki",
				"http://p",
				// truncated host (at the start)
				"http://at",
				"http://ncat",
				"http://in",
				"http://n",
				// host prepended with rubbish
				"https://copycat",
				"https://stringconcat",
				"https://bespin",
				// host prepended with rubbish, different port
				"https://nap.kin:2",
				"https://nap.kin:3",
			},
		}, {
			desc: "some wildcard-full patterns in reverse insertion order",
			patterns: []string{
				"https://pin",
				"https://*.kin:1",
				"https://a.kin",
				"https://*.kin",
				"https://concat",
				"https://cat",
			},
			elems: []string{
				"https://*.kin",
				"https://*.kin:1",
				"https://cat",
				"https://concat",
				"https://pin",
			},
			accepts: []string{
				"https://cat",
				"https://concat",
				"https://a.kin",
				"https://pin",
				// extended host, same port
				"https://nap.kin",
				"https://nap.kin:1",
			},
			rejects: []string{
				// different scheme
				"http://cat",
				"http://concat",
				"http://a.kin",
				"http://pin",
				"http://nap.kin",
				"http://nap.kin:1",
				// different port
				"http://cat:1",
				"http://concat:1",
				"http://pin:1",
				// truncated host (at the end)
				"http://ca",
				"http://conca",
				"http://nap.ki",
				"http://p",
				// truncated host (at the start)
				"http://at",
				"http://ncat",
				"http://in",
				"http://n",
				// host prepended with rubbish
				"https://copycat",
				"https://stringconcat",
				"https://bespin",
				// host prepended with rubbish, different port
				"https://nap.kin:2",
				"https://nap.kin:3",
			},
		}, {
			desc: "wildcard-free patterns and wildcard port",
			patterns: []string{
				"https://cat",
				"https://cat:*",
				"https://concat:*",
				"https://kin",
				"https://pin",
			},
			elems: []string{
				"https://cat:*",
				"https://concat:*",
				"https://kin",
				"https://pin",
			},
			accepts: []string{
				"https://cat",
				"https://concat",
				"https://cat:1",
				"https://concat:1",
				"https://kin",
				"https://pin",
			},
			rejects: []string{
				// different scheme
				"http://cat",
				"http://concat",
				"http://cat:1",
				"http://concat:1",
				"http://kin",
				"http://pin",
				// different value
				"http://kin:1",
				"http://pin:1",
				// truncated host (at the end)
				"https://ca",
				"https://con",
				"https://ki",
				"https://p",
				// truncated host (at the start)
				"https://at",
				"https://ncat",
				"https://in",
				"https://n",
				// host prepended with rubbish
				"https://copycat",
				"https://stringconcat",
				"https://akin",
				"https://bespin",
				// regression tests for GHSA-vhxv-fg4m-p2w8
				"https://pkin",
				"https://kpin",
			},
		}, {
			desc: "some wildcard-full patterns and wildcard port",
			patterns: []string{
				"https://cat",
				"https://concat",
				"https://*.kin",
				"https://*.kin:*",
				"https://pin",
			},
			elems: []string{
				"https://*.kin:*",
				"https://cat",
				"https://concat",
				"https://pin",
			},
			accepts: []string{
				"https://cat",
				"https://concat",
				"https://pin",
				// extended host, arbitrary port
				"https://nap.kin",
				"https://nap.kin:1",
				"https://nap.kin:65355",
			},
			rejects: []string{
				// different scheme
				"http://cat",
				"http://concat",
				"http://pin",
				"http://nap.kin",
				"http://nap.kin:1",
				"http://nap.kin:65355",
				// different port
				"https://cat:1",
				"https://concat:1",
				"https://pin:1",
				// truncated host (at the end)
				"https://ca",
				"https://con",
				"https://nap.ki",
				"https://p",
				// truncated host (at the start)
				"https://at",
				"https://ncat",
				"https://in",
				"https://n",
				// host prepended with rubbish
				"https://copycat",
				"https://stringconcat",
				"https://bespin",
			},
		}, {
			desc: "regression tests for https://github.com/jub0bs/cors/issues/12",
			patterns: []string{
				"https://*.example.net",
				"https://example.net:8080",
				"https://example.net",
				"https://*.example.org",
				"https://example.org:8080",
				"https://example.org",
				"https://*.example.com",
				"https://example.com:8080",
				"https://example.com",
			},
			elems: []string{
				"https://*.example.net",
				"https://example.net:8080",
				"https://example.net",
				"https://*.example.org",
				"https://example.org:8080",
				"https://example.org",
				"https://*.example.com",
				"https://example.com:8080",
				"https://example.com",
			},
			accepts: []string{
				"https://foo.example.net",
				"https://example.net:8080",
				"https://example.net",
				"https://foo.example.org",
				"https://example.org:8080",
				"https://example.org",
				"https://foo.example.com",
				"https://example.com:8080",
				"https://example.com",
			},
			rejects: []string{
				// different scheme
				"http://foo.example.net",
				"http://example.net:8080",
				"http://example.net",
				"http://foo.example.org",
				"http://example.org:8080",
				"http://example.org",
				"http://foo.example.com",
				"http://example.com:8080",
				"http://example.com",
				// different port
				"https://foo.example.net:6060",
				"https://example.net:6060",
				"https://foo.example.org:6060",
				"https://example.org:6060",
				"https://foo.example.com:6060",
				"https://example.com:6060",
				// truncated host (at the end)
				"https://foo.example.ne",
				"https://example.ne:8080",
				"https://example.ne",
				"https://foo.example.or",
				"https://example.or:8080",
				"https://example.or",
				"https://foo.example.co",
				"https://example.co:8080",
				"https://example.co",
				// truncated host (at the start)
				"https://foo.xample.net",
				"https://xample.net:8080",
				"https://xample.net",
				"https://foo.xample.org",
				"https://xample.org:8080",
				"https://xample.org",
				"https://foo.xample.com",
				"https://xample.com:8080",
				"https://xample.com",
				// host prepended with rubbish
				"https://foo.fooexample.net",
				"https://fooexample.net:8080",
				"https://fooexample.net",
				"https://foo.fooexample.org",
				"https://fooexample.org:8080",
				"https://fooexample.org",
				"https://foo.fooexample.com",
				"https://fooexample.com:8080",
				"https://fooexample.com",
			},
		}, {
			desc: "many pairs in mapping",
			patterns: []string{
				"https://bat",
				"https://cat",
				"https://fat",
				"https://hat",
				"https://meerkat",
				"https://mat",
				"https://oat",
				"https://pat",
				"https://rat",
				"https://sat",
			},
			elems: []string{
				"https://bat",
				"https://cat",
				"https://fat",
				"https://hat",
				"https://meerkat",
				"https://mat",
				"https://oat",
				"https://pat",
				"https://rat",
				"https://sat",
			},
			accepts: []string{
				"https://bat",
				"https://cat",
				"https://fat",
				"https://hat",
				"https://meerkat",
				"https://mat",
				"https://oat",
				"https://pat",
				"https://rat",
				"https://sat",
			},
			rejects: []string{
				// different scheme
				"http://bat",
				"http://cat",
				"http://fat",
				"http://hat",
				"http://meerkat",
				"http://mat",
				"http://oat",
				"http://pat",
				"http://rat",
				"http://sat",
				// different port
				"https://bat:6060",
				"https://cat:6060",
				"https://fat:6060",
				"https://hat:6060",
				"https://meerkat:6060",
				"https://mat:6060",
				"https://oat:6060",
				"https://pat:6060",
				"https://rat:6060",
				"https://sat:6060",
				// truncated host (at the end)
				"https://ba",
				"https://ca",
				"https://fa",
				"https://ha",
				"https://meerka",
				"https://ma",
				"https://oa",
				"https://pa",
				"https://ra",
				"https://sa",
				// truncated host (at the start)
				"https://at",
				"https://eerkat",
				// host prepended with rubbish
				"https://foobat",
				"https://foocat",
				"https://foofat",
				"https://foohat",
				"https://foomeerkat",
				"https://foomat",
				"https://foooat",
				"https://foopat",
				"https://foorat",
				"https://foosat",
			},
		}, {
			desc: "different schemes",
			patterns: []string{
				"https://cat",
				"http://cat",
			},
			elems: []string{
				"http://cat",
				"https://cat",
			},
			accepts: []string{
				"http://cat",
				"https://cat",
			},
			rejects: []string{
				"https://concat",
				"https://kin",
				"https://pin",
			},
		}, {
			desc: "discrete port added after arbitrary port",
			patterns: []string{
				"https://cat:*",
				"https://cat",
			},
			elems: []string{
				"https://cat:*",
			},
			accepts: []string{
				"https://cat",
				"https://cat:1",
			},
			rejects: []string{
				// different scheme
				"http://cat",
				"http://cat:1",
				// truncated host (at the end)
				"https://ca",
				// truncated host (at the start)
				"https://at",
				// host prepended with rubbish
				"https://copycat",
			},
		}, {
			desc: "leafless and childless children after pruning",
			patterns: []string{
				"https://a.example.com:6060",
				"https://b.example.com:6060",
				"https://*.example.com:6060",
			},
			elems: []string{
				"https://*.example.com:6060",
			},
			accepts: []string{
				"https://a.example.com:6060",
				"https://b.example.com:6060",
				"https://c.example.com:6060",
			},
			rejects: []string{
				"https://example.com:6060",
				"https://a.example.com:6061",
				"https://b.example.com:6061",
			},
		}, {
			desc: "non-leafless child after pruning",
			patterns: []string{
				"https://a.example.com:6060",
				"https://a.example.com:8080",
				"https://*.example.com:6060",
			},
			elems: []string{
				"https://a.example.com:8080",
				"https://*.example.com:6060",
			},
			accepts: []string{
				"https://a.example.com:8080",
				"https://a.example.com:6060",
				"https://b.example.com:6060",
			},
			rejects: []string{
				"https://a.example.com:6061",
			},
		}, {
			desc: "non-HTTPS child with multiple remaining ports after pruning",
			patterns: []string{
				"http://a.kin:6060",
				"http://a.kin:8080",
				"http://a.kin:9090",
				"http://*.kin:6060",
			},
			elems: []string{
				"http://a.kin:8080",
				"http://a.kin:9090",
				"http://*.kin:6060",
			},
			accepts: []string{
				"http://a.kin:6060",
				"http://a.kin:8080",
				"http://a.kin:9090",
				"http://b.kin:6060",
			},
			rejects: []string{
				"http://kin:6060",
				"http://b.kin:8080",
				"http://b.kin:9090",
			},
		}, {
			desc: "arbitrary port added after discrete ports",
			patterns: []string{
				"http://a.kin:6060",
				"http://a.kin:8080",
				"http://*.kin:*",
			},
			elems: []string{
				"http://*.kin:*",
			},
			accepts: []string{
				"http://a.kin:6060",
				"http://a.kin:8080",
				"http://b.kin:9090",
			},
			rejects: []string{
				"http://kin:6060",
				"https://a.kin:6060",
			},
		}, {
			desc: "wildcard parent with discrete ports does not subsume wildcard child with arbitrary port",
			patterns: []string{
				"https://*.kin:80",
				"https://*.kin:6060",
				"https://*.a.kin:*",
			},
			elems: []string{
				"https://*.kin:80",
				"https://*.kin:6060",
				"https://*.a.kin:*",
			},
			accepts: []string{
				"https://b.kin:80",
				"https://b.kin:6060",
				"https://foo.a.kin",
			},
			rejects: []string{
				"https://b.kin:8080",
			},
		}, {
			desc: "pruning non-HTTPS scheme absent from descendant leaves",
			patterns: []string{
				"https://a.kin:8080",
				"http://*.kin:8080",
			},
			elems: []string{
				"https://a.kin:8080",
				"http://*.kin:8080",
			},
			accepts: []string{
				"https://a.kin:8080",
				"http://a.kin:8080",
				"http://b.kin:8080",
			},
			rejects: []string{
				"http://kin:8080",
				"https://b.kin:8080",
			},
		}, {
			desc: "pruning discrete port when descendant covers arbitrary port",
			patterns: []string{
				"https://*.a.kin:*",
				"https://*.kin:8080",
			},
			elems: []string{
				"https://*.a.kin:*",
				"https://*.kin:8080",
			},
			accepts: []string{
				"https://b.kin:8080",
				"https://b.a.kin",
				"https://t.a.kin",
			},
			rejects: []string{
				"https://kin:8080",
				"https://b.kin:9090",
			},
		}, {
			desc: "pruning discrete port when descendant holds a different single discrete port",
			patterns: []string{
				"https://a.kin:8080",
				"https://*.kin:9090",
			},
			elems: []string{
				"https://a.kin:8080",
				"https://*.kin:9090",
			},
			accepts: []string{
				"https://a.kin:8080",
				"https://a.kin:9090",
				"https://b.kin:9090",
			},
			rejects: []string{
				"https://kin:9090",
				"https://b.kin:8080",
			},
		}, {
			desc: "pruning https port when descendant only has non-HTTPS scheme",
			patterns: []string{
				"http://a.kin:8080",
				"https://*.kin:8080",
			},
			elems: []string{
				"http://a.kin:8080",
				"https://*.kin:8080",
			},
			accepts: []string{
				"http://a.kin:8080",
				"https://a.kin:8080",
				"https://b.kin:8080",
			},
			rejects: []string{
				"https://kin:8080",
				"http://b.kin:8080",
			},
		}, {
			desc: "pruning discrete port absent from descendant's ports",
			patterns: []string{
				"https://a.kin:6060",
				"https://a.kin:8080",
				"https://*.kin:9090",
			},
			elems: []string{
				"https://a.kin:6060",
				"https://a.kin:8080",
				"https://*.kin:9090",
			},
			accepts: []string{
				"https://a.kin:6060",
				"https://a.kin:8080",
				"https://a.kin:9090",
				"https://b.kin:9090",
			},
			rejects: []string{
				"https://kin:9090",
				"https://b.kin:6060",
				"https://b.kin:8080",
			},
		}, {
			desc: "no path compression: leafless child with two children after pruning",
			patterns: []string{
				"https://*.sub.kin:6060",
				"https://deep1.sub.kin:8080",
				"https://deep2.sub.kin:8080",
				"https://*.kin:6060",
			},
			elems: []string{
				"https://*.kin:6060",
				"https://deep1.sub.kin:8080",
				"https://deep2.sub.kin:8080",
			},
			accepts: []string{
				"https://sub.kin:6060",
				"https://other.kin:6060",
				"https://deep1.sub.kin:6060",
				"https://deep1.sub.kin:8080",
				"https://deep2.sub.kin:6060",
				"https://deep2.sub.kin:8080",
			},
			rejects: []string{
				"https://kin:6060",
				"https://sub.kin:8080",
				"https://other.kin:8080",
			},
		}, {
			desc: "path compression: leafless child with one child after pruning",
			patterns: []string{
				"https://*.sub.kin:6060",
				"https://deep.sub.kin:8080",
				"https://*.kin:6060",
			},
			elems: []string{
				"https://*.kin:6060",
				"https://deep.sub.kin:8080",
			},
			accepts: []string{
				"https://sub.kin:6060",
				"https://other.kin:6060",
				"https://deep.sub.kin:6060",
				"https://deep.sub.kin:8080",
			},
			rejects: []string{
				"https://kin:6060",
				"https://sub.kin:8080",
				"https://other.kin:8080",
			},
		},
	}
	for _, tc := range cases {
		f := func(t *testing.T) {
			t.Parallel()
			var tree origins.Tree
			for _, raw := range tc.patterns {
				pattern, err := origins.ParsePattern(raw)
				if err != nil {
					t.Fatalf("origins.ParsePattern(%q): got non-nil error; want nil", raw)
				}
				tree.Insert(&pattern)
			}
			wantEmpty := len(tc.patterns) == 0
			gotEmpty := tree.IsEmpty()
			if gotEmpty != wantEmpty {
				t.Fatalf("tree.IsEmpty(): got %t; want %t", gotEmpty, wantEmpty)
			}
			for _, raw := range tc.accepts {
				origin, ok := origins.Parse(raw)
				if !ok {
					t.Fatalf("origins.Parse(%q): got false; want true", raw)
				}
				if !tree.Contains(&origin) {
					t.Errorf("tree.Contains(%q): got false; want true", raw)
				}
			}
			for _, raw := range tc.rejects {
				origin, ok := origins.Parse(raw)
				if !ok {
					t.Fatalf("origins.Parse(%q): got false; want true", raw)
				}
				if tree.Contains(&origin) {
					t.Errorf("tree.Contains(%q): got true; want false", raw)
				}
			}
			elems := slices.Collect(tree.Elems())
			size := tree.Size()
			if size != len(elems) {
				t.Errorf("tree.Size(): got %d; want %d", size, len(elems))
			}
			// the order is unspecified; sort before asserting equality
			slices.Sort(elems)
			slices.Sort(tc.elems)
			if !slices.Equal(elems, tc.elems) {
				t.Error("tree.Elems():")
				t.Logf("\tgot  %q", elems)
				t.Logf("\twant %q", tc.elems)
			}
			// exercise iteration cut short
			if !allIn(elems, tree.Elems(), uint(len(elems)/2)) {
				t.Error("tree.Elems(): a subsequent call yielded unexpected elements")
			}
		}
		t.Run(tc.desc, f)
	}
}

// allIn reports whether the first n elements of seq are in s.
// Precondition: s is sorted in lexicographical order.
func allIn(s []string, seq iter.Seq[string], n uint) bool {
	for e := range seq {
		if n == 0 {
			break
		}
		_, found := slices.BinarySearch(s, e)
		if !found {
			return false
		}
		n--
	}
	return true
}
