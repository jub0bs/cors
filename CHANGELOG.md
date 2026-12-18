# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.4.0] (2026-12-18)

### Changed

- **Behavior**: Failed attempts at middleware initialization/reconfiguration
  now emit fewer duplicate errors.
- **Performance**: Middleware initialization/reconfiguration is faster and
  allocates less.
- **Tests**: minor improvements
- **Dependencies**: update to golang.org/x/net v0.65.0

## [1.3.0] (2026-10-28)

### Changed

- **Behavior**: `(*Middleware).Wrap` now immediately panics if its argument is
  `nil` (see https://github.com/jub0bs/cors/issues/21).
- **Dependencies**: update to golang.org/x/net v0.62.0
- **Documentation**: minor improvements

## [1.2.0] (2026-10-21)

### Changed

- **Behavior**: All `*Middleware` methods now immediately panic if their
  receiver is `nil` (see https://github.com/jub0bs/cors/issues/20).
- **Performance**: Middleware execution is now a bit faster.
- **Dependencies**: update to golang.org/x/net v0.61.0

## [1.1.3] (2026-09-28)

### Fixed

- **Bug**: In v0.11.0 to v1.1.2 (inclusive), middleware that allowed no methods
  (other than CORS-safelisted ones) and no request headers (other than
  CORS-safelisted ones) would incorrectly fail preflight for client requests
  that use a CORS-safelisted method and carry no CORS-unsafe request headers
  (see https://github.com/jub0bs/cors/issues/18).
- **Bug**: In v1.1.2, unlikely configurations that allowed many request headers
  and/or expose many response headers could cause some string-length overflow
  (see https://github.com/jub0bs/cors/issues/19).

### Changed

- **Performance**: Because of the changes required to fix
  https://github.com/jub0bs/cors/issues/18, the performance gains from v0.11.0
  for middleware execution during preflight have been lost.

## [1.1.2] (2026-09-18)

### Changed

- **Performance**: Middleware initialization and reconfiguration now incurs
  fewer heap allocations.
- **Dependencies**: update to golang.org/x/net v0.59.0

## [1.1.1] (2026-09-04)

### Changed

- **Documentation**: Clarify that middleware configuration cannot be considered
  confidential.
- **Behavior**: Middleware that are configured with a max-age value of five
  seconds (the default max-age value, per the Fetch standard) no longer include
  any Access-Control-Max-Age header in responses to preflight requests.
- **Performance**: Middleware initialization and reconfiguration is now a bit
  faster.
- **Performance**: Middleware execution during preflight is now faster.

## [1.1.0] (2026-08-19)

### Fixed

- **Bug**: In v0.3.0 to v1.0.5 (inclusive), schemes that contain underscores
  would incorrectly be deemed valid
  (see https://github.com/jub0bs/cors/issues/16).
- **Bug**: In v1.0.3 to v1.0.5 (inclusive), if [go1.27rc1][go1.27rc1] or above
  is used, some Web origins deemed valid by major browsers (i.e. Web origins
  that contain an empty root label or labels that contain underscores) would be
  rejected as invalid (see https://github.com/jub0bs/cors/issues/17).

### Changed

- **Tests**: minor improvements
- **Dependencies**: Go 1.26 (or above) is now required.
- **Dependencies**: update to golang.org/x/net v0.58.0

## [1.0.5] (2026-07-15)

### Changed

- **Documentation**: minor improvements
- **Dependencies**: update to golang.org/x/net v0.57.0

## [1.0.4] (2026-06-11)

### Changed

- **Dependencies**: update to golang.org/x/net v0.56.0

## [1.0.3] (2026-05-22)

### Changed

- **Tests**: `util.SortedSet`'s test suite has been augmented with a fuzz test.
- **Dependencies**: update to golang.org/x/net v0.55.0

## [1.0.2] (2026-05-01)

### Fixed

- **Bug**: In v0.13.3 to v1.0.1 (inclusive), some middleware would disallow
  request-header names that they should have allowed (see
  https://github.com/jub0bs/cors/issues/15).

## [1.0.1] (2026-04-23)

### Changed

- **Performance**: minor improvements
- **Documentation**: The README now correctly lists the two major Go versions
  supported by this library.
- **Dependencies**: update to golang.org/x/net v0.53.0

## [1.0.0] (2026-04-07)

### Changed

- **Performance**: minor improvements
- **Documentation**: Contribution guidelines have been clarified.
- **Documentation**: The security policy now relies on GitHub's
  vulnerability-reporting feature.

## [0.14.0] (2026-04-03)

### Changed

- **Behavior**: In accordance with [RFC 6761], all [localhost names] (not just
  "localhost") are now deemed secure. The need for setting field
  `DangerouslyTolerateInsecureOrigins` has therefore been relaxed: you no
  longer necessarily need to set that field if you wish to both allow some
  arbitrary localhost name(s) and enable credentialed access.
- **Documentation**: minor improvements

## [0.13.6] (2026-03-26)

### Security

- **Bug**: In all versions up to v0.13.5 (inclusive), a middleware wrapping a
  CORS middleware could compromise middleware's integrity and concurrency
  safety by mutating some internal package-level slices that were meant to be
  effectively constant (see https://github.com/jub0bs/cors/issues/14).

### Added

- **Documentation**: code of conduct
- **Documentation**: issue template

### Changed

- **Performance**: Middleware execution now incurs slightly more heap
  allocations.
- **Performance**: minor improvements
- **Tests**: Also run benchmarks with Go tip during CI.
- **Documentation**: minor improvements

## [0.13.5] (2026-03-23)

### Changed

- **Performance**: minor improvements
- **Documentation**: minor improvements

## [0.13.4] (2026-03-13)

### Changed

- **Performance**: Middleware execution is now a bit faster.

## [0.13.3] (2026-03-12)

### Changed

- **Performance**: various improvements
- **Tests**: minor improvements
- **Dependencies**: update to golang.org/x/net v0.52.0

## [0.13.2] (2026-02-27)

### Fixed

- **Bug**: inconsequential off-by-one error in `internal/headers` package

### Changed

- **Tests**: More parsing edge cases are now covered.
- **Tests**: other minor improvements

## [0.13.1] (2026-02-25)

### Fixed

- **Bug**: In v0.12.0 to v0.13.0 (inclusive), origin patterns with a `file`
  scheme would not get rejected by `NewMiddleware` and
  `(*Middleware).Reconfigure` but should have been.

## [0.13.0] (2026-02-20)

### Changed

- **Behavior**: The need for setting field
  `DangerouslyTolerateSubdomainsOfPublicSuffixes` has been relaxed; you now
  only need to set that field if you wish to both allow arbitrary subdomains of
  some public suffix and enable credentialed access.
- **Behavior** (breaking change): The set of possible values for the `Reason`
  field of type `cfgerrors.IncompatibleOriginPatternError` has been changed.
  That field may now take one of three possible values: `"wildcard"` (new),
  `"insecure"` (new), and `"psl"`. That field may no longer take value
  `"credentialed"`. Code that doesn't explicitly depend on package `cfgerrors`
  is not affected by this change.
- **Tests**: minor improvements
- **Documentation**: minor improvements

## [0.12.2] (2026-02-19)

### Fixed

- **Bug**: In v0.11.0 to v0.12.1 (inclusive), for some configurations,
  the result of `*Middleware`'s `Config` method would fail to reflect the
  max-age value that the middleware was configured (or last reconfigured) with.

### Changed

- **Performance**: various improvements
- **Tests**: minor improvements
- **Documentation**: minor improvements

## [0.12.1] (2026-02-12)

### Fixed

- **Bug**: In v0.12.0, some middleware would disallow origins that they should
  have allowed (see https://github.com/jub0bs/cors/issues/12).

## [0.12.0] (2026-02-12)

### Changed

- **Behavior**: `*Middleware`'s `Config` method is now guaranteed to return a
  configuration free of redundant origin patterns.
- **Performance**: `*Middleware`'s `Config` method now allocates less,
  especially for some middleware whose configuration consists of many redundant
  origin patterns.
- **Performance**: Middleware initialization allocates less overall (more for
  configurations that consist of inordinately many origin patterns, but less
  for common configurations).
- **Tests**: Relax assertions on expected values of list-based response
  headers; the order of list elements no longer matters and duplicate elements
  are now tolerated.
- **Tests**: other minor improvements
- **Documentation**: various improvements
- **Dependencies**: Go 1.25 (or above) is now required.
- **Dependencies**: update to golang.org/x/net v0.50.0

## [0.11.0] (2026-01-31)

### Added

- **API**: Add fields `DangerouslyTolerateInsecureOrigins` and
  `DangerouslyTolerateSubdomainsOfPublicSuffixes` to struct type `Config`.
  Those used to be fields of struct type `ExtraConfig`, which is now gone
  (see below).

### Changed

- **Behavior** (breaking change): Middleware no longer cater for intermediaries
  that cache responses to prelight requests; such caching behavior indeed
  violates [RFC 9110]. If you choose to configure an intermediary to cache
  those responses anyway, you must make sure (in order to avoid
  [cache poisoning]) that those responses include a [Vary] header listing the
  relevant [CORS request headers].
- **Performance**: Middleware execution during preflight is now faster and
  incurs fewer heap allocations.
- **Performance**: various improvements
- **Tests**: minor improvements
- **Documentation**: various improvements

### Removed

- **API** (breaking change): Drop field `ExtraConfig` from struct type `Config`.
- **API** (breaking change): Remove type `ExtraConfig`.
- **API** (breaking change): Drop field `PreflightSuccessStatus` from struct
  type `Config`. You can no longer set a custom status code to signal preflight
  success; middleware now invariably use status code [204 (No Content)] for
  preflight success. If this restriction does not suit you, either fork this
  library or use another one.
- **API** (breaking change): Remove type
  `cfgerrors.PreflightSuccessStatusOutOfBoundsError`.

## [0.10.0] (2026-01-25)

### Changed

- **Behavior**: Origin patterns composed of the https scheme and an IP address
  are now tolerated, in accordance with [RFC 8738].
- **Performance**: Middleware initialization and reconfiguration is now faster
  but requires (in some cases) more heap allocation, because of a performance
  regression in golang.org/x/net/publicsuffix; see [issue #76766][issue76766].
- **Performance**: `*Middleware`'s `Config` method is now faster.
- **Performance**: Middleware execution is now faster.
- **Documentation**: minor improvements
- **Dependencies**: update to golang.org/x/net v0.49.0

## [0.9.2] (2025-10-25)

- **Performance**: Middleware initialization and reconfiguration now require
  less heap allocation in failure cases.
- **Dependencies**: update to golang.org/x/net v0.46.0

## [0.9.1] (2025-09-30)

### Changed

- **Performance**: `*Middleware`'s `Config` method is now faster.
- **Performance**: other minor improvements
- **Dependencies**: update to golang.org/x/net v0.44.0

## [0.9.0] (2025-09-07)

### Added

- **API**: add a `Debug` method on `*Middleware` for querying the middleware's
  debug mode

### Changed

- **Behavior**: Reconfiguring a middleware now leaves its debug mode unchanged.
- **Performance**: minor improvements
- **Tests**: minor improvements
- **Documentation**: minor improvements

## [0.8.0] (2025-08-13)

### Changed

- **Dependencies**: Go 1.24 (or above) is now required.
- **Dependencies**: update to golang.org/x/net v0.43.0

## [0.7.0] (2025-06-14)

This release drops support for [Private-Network Access][pna].

Private-Network Access was never fully implemented by browsers and has been put
[on (indefinite) hold][pna-on-hold] in favor of
[a new permission-based mechanism named "Local-Network Access"][lna].

### Changed

- **API** (breaking change): Valid values for the `Reason` field of struct type
  `cfgerrors.IncompatibleOriginPatternError` now exclude `"pna"` and are
  limited to `"credentialed"` and `"psl"`.

### Removed

- **API** (breaking changes): Drop fields `PrivateNetworkAccess` and
  `PrivateNetworkAccessInNoCORSModeOnly` from struct type `ExtraConfig`.
- **API** (breaking change): Drop type
  `cfgerrors.IncompatiblePrivateNetworkAccessModesError`.

## [0.6.0] (2025-06-10)

### Changed

- **Behavior**: minor changes to how middleware tolerate optional whitespace
  in the Access-Control-Request-Headers header.
- **Performance**: minor improvements
- **Dependencies**: update to golang.org/x/net v0.41.0

## [0.5.9] (2025-04-26)

### Changed

- **Performance**: minor improvements
- **Dependencies**: update to golang.org/x/net v0.39.0
- **Tests**: minor improvements
- **Documentation**: minor improvements

## [0.5.8] (2025-04-03)

### Changed

- **Dependencies**: update to golang.org/x/net v0.38.0

## [0.5.7] (2025-03-13)

### Changed

- **Performance**: minor improvements
- **Dependencies**: update to golang.org/x/net v0.37.0

## [0.5.6] (2025-02-18)

### Changed

- **Performance**: Middleware initialization now requires less heap allocation.
- **Performance**: `*Middleware`'s `Config` method now requires less heap
  allocation.
- **Tests**: minor improvements
- **Documentation**: minor improvements

## [0.5.5] (2025-02-13)

### Changed

- **Performance**: Middleware initialization now requires less heap allocation.
- **Performance**: `*Middleware`'s `Config` method now requires less heap
  allocation.
- **Dependencies**: update to golang.org/x/net v0.35.0
- **Tests**: various improvements
- **Documentation**: minor improvements

## [0.5.4] (2025-02-04)

### Changed

- **Performance**: Middleware initialization now requires less heap allocation.
- **Performance**: `*Middleware`'s `Config` method now requires less heap
  allocation.

## [0.5.3] (2025-01-24)

### Changed

- **Performance**: Middleware initialization now requires less heap allocation.
- **Documentation**: minor fixes and improvements

## [0.5.2] (2025-01-15)

### Changed

- **Performance**: minor improvements
- **Dependencies**: update to golang.org/x/net v0.34.0
- **Documentation**: Emphasize the library's distinguishing features in the
  README.
- **Documentation**: minor improvements

## [0.5.1] (2025-01-13)

### Changed

- **Performance**: minor improvements
- **Tests**: various improvements
- **Documentation**: various improvements

## [0.5.0] (2025-01-05)

### Added

- **API**: Export concrete error types from a new `cfgerrors` package,
  thereby enabling programmatic handling of CORS-configuration errors.

### Changed
- **Behavior**: Error messages have been simplified.
- **Behavior**: Safelisted response-header names are now silently ignored.
- **Behavior**: Method names are now normalized (per the Fetch standard).
- **Behavior**: Discrete origin patterns in addition to * are now permitted.
- **Behavior**: Discrete methods in addition to * are now permitted.
- **Behavior**: Discrete request-header names in addition to * are now
  permitted.
- **Behavior**: Discrete response-header names in addition to * are now
  permitted.
- **Behavior**: The conjunct use of wildcard subdomains and wildcard ports
  in an origin pattern is now permitted.
- **Behavior**: `*Middleware`'s `Config` method now outputs header names in
  lower case rather than in their canonical form.
- **Tests**: various improvements
- **Documentation**: various improvements

### Removed

- **API**: Drop `SetPkgName` method from error types.
  Although this is (strictly speaking) a breaking change,
  it is unlikely to affect many (if any at all) users of this library.

## [0.4.0] (2024-12-19)

### Changed

- **Dependencies**: Go 1.23 (or above) is now required.
- **Dependencies**: update to golang.org/x/net v0.33.0
- **Tests**: various improvements
- **Documentation**: various improvements

## [0.3.1] (2024-09-05)

### Changed

- **Tests**: various improvements
- **Documentation**: various improvements

## [0.3.0] (2024-08-28)

### Security

- **Bug**: Due to a lack of synchronization, invocations of a middleware
  concurrent with calls to that middleware's SetDebug method could previously
  trigger data races.

### Fixed

- **Tests**: Benchmarks now set the debug mode of the middleware under test
  only when intended.

### Changed

- **Behavior**: Middleware now handle multiple Access-Control-Request-Headers
  field lines.
- **Behavior**: Middleware now tolerate a small amount of whitespace around the
  elements of Access-Control-Request-Headers field values; moreover, middleware
  now tolerate tolerate a modest number of empty elements in
  Access-Control-Request-Headers field values.
- **Behavior**: Non-HTTP(S) schemes (e.g. "connector") are now supported.
- **Performance**: various improvements of middleware invocations
- **Dependencies**: update to golang.org/x/net v0.28.0
- **Documentation**: various improvements

## [0.2.0] (2024-05-08)

### Added

- **API**: add a `Reconfigure` method on `*Middleware`
- **API**: add a `Config` method on `*Middleware`
- **Performance**: minor improvements
- **Documentation**: add a section about reasons for favoring rs/cors
  over jub0bs/cors

### Changed

- **API**: The zero value of `Middleware` is now ready to use,
  but is a mere "passthrough" middleware,
  i.e. a middleware that simply delegates to the handler(s) it wraps.
- **Dependencies**: update to golang.org/x/net v0.25.0
- **Documentation**: various improvements

## [0.1.3] (2024-05-02)

### Security

- **Vulnerability**: Some CORS middleware (more specifically those created by
  specifying two or more origin patterns whose hosts share a proper suffix)
  incorrectly allowed some untrusted origins, thereby opening the door to
  cross-origin attacks from the untrusted origins in question.
  For example, specifying origin patterns `https://foo.com` and
  `https://bar.com` (in that order) would yield a middleware that would
  incorrectly allow untrusted origin `https://barfoo.com`.
  See https://github.com/jub0bs/cors/security/advisories/GHSA-vhxv-fg4m-p2w8.

### Changed

- **Performance**: reduce heap allocations at initialization
- **Dependencies**: update to golang.org/x/net v0.24.0
- **Documentation**: clarify examples
- **Tests**: improve failure messages

## [0.1.2] (2024-04-04)

### Changed

- **Dependencies**: update to golang.org/x/net v0.23.0
- **Documentation**: fix bad link in changelog

## [0.1.1] (2024-04-03)

### Added

- **Tests**: augment test suite

### Changed

- **Performance**: As a side effect of a bug fix, CORS middleware now incur
  slightly more heap allocations than they used to when they handle requests
  that are not CORS-preflight requests.
- **Performance**: various micro-optimizations
- **Documentation**: simplify examples
- **Documentation**: various improvements

### Security

- **Bug**: A handler wrapped in a CORS middleware could compromise middleware's
  concurrency safety by mutating some internal package-level slices that are
  meant to be effectively constant.

## [0.1.0] (2024-03-23)

[1.4.0]: https://github.com/jub0bs/cors/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/jub0bs/cors/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/jub0bs/cors/compare/v1.1.3...v1.2.0
[1.1.3]: https://github.com/jub0bs/cors/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/jub0bs/cors/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/jub0bs/cors/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/jub0bs/cors/compare/v1.0.5...v1.1.0
[1.0.5]: https://github.com/jub0bs/cors/compare/v1.0.4...v1.0.5
[1.0.4]: https://github.com/jub0bs/cors/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/jub0bs/cors/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/jub0bs/cors/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/jub0bs/cors/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/jub0bs/cors/compare/v0.14.0...v1.0.0
[0.14.0]: https://github.com/jub0bs/cors/compare/v0.13.6...v0.14.0
[0.13.6]: https://github.com/jub0bs/cors/compare/v0.13.5...v0.13.6
[0.13.5]: https://github.com/jub0bs/cors/compare/v0.13.4...v0.13.5
[0.13.4]: https://github.com/jub0bs/cors/compare/v0.13.3...v0.13.4
[0.13.3]: https://github.com/jub0bs/cors/compare/v0.13.2...v0.13.3
[0.13.2]: https://github.com/jub0bs/cors/compare/v0.13.1...v0.13.2
[0.13.1]: https://github.com/jub0bs/cors/compare/v0.13.0...v0.13.1
[0.13.0]: https://github.com/jub0bs/cors/compare/v0.12.2...v0.13.0
[0.12.2]: https://github.com/jub0bs/cors/compare/v0.12.1...v0.12.2
[0.12.1]: https://github.com/jub0bs/cors/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/jub0bs/cors/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/jub0bs/cors/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/jub0bs/cors/compare/v0.9.2...v0.10.0
[0.9.2]: https://github.com/jub0bs/cors/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/jub0bs/cors/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/jub0bs/cors/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/jub0bs/cors/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/jub0bs/cors/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/jub0bs/cors/compare/v0.5.9...v0.6.0
[0.5.9]: https://github.com/jub0bs/cors/compare/v0.5.8...v0.5.9
[0.5.8]: https://github.com/jub0bs/cors/compare/v0.5.7...v0.5.8
[0.5.7]: https://github.com/jub0bs/cors/compare/v0.5.6...v0.5.7
[0.5.6]: https://github.com/jub0bs/cors/compare/v0.5.5...v0.5.6
[0.5.5]: https://github.com/jub0bs/cors/compare/v0.5.4...v0.5.5
[0.5.4]: https://github.com/jub0bs/cors/compare/v0.5.3...v0.5.4
[0.5.3]: https://github.com/jub0bs/cors/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/jub0bs/cors/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/jub0bs/cors/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/jub0bs/cors/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/jub0bs/cors/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/jub0bs/cors/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/jub0bs/cors/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/jub0bs/cors/compare/v0.1.3...v0.2.0
[0.1.3]: https://github.com/jub0bs/cors/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/jub0bs/cors/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/jub0bs/cors/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/jub0bs/cors/releases/tag/v0.1.0

[204 (No Content)]: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Status/204
[CORS request headers]: https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS#the_http_request_headers
[RFC 6761]: https://datatracker.ietf.org/doc/html/rfc6761
[RFC 8738]: https://datatracker.ietf.org/doc/html/rfc8738
[RFC 9110]: https://httpwg.org/specs/rfc9110.html
[Vary]: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Vary
[cache poisoning]: https://portswigger.net/web-security/web-cache-poisoning
[go1.27rc1]: https://groups.google.com/g/golang-announce/c/Cu9HkstbtpA
[issue76766]: https://go.dev/issue/76766
[lna]: https://developer.chrome.com/blog/local-network-access
[localhost names]: https://datatracker.ietf.org/doc/html/rfc6761#section-6.3
[pna-on-hold]: https://developer.chrome.com/blog/pna-on-hold
[pna]: https://wicg.github.io/private-network-access/
