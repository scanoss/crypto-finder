# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.14.0] - 2027-01-02
### Changed
- Each finding shows NIST's dates of December 30, 2026 for its own curve or key
  size, instead of the superseded 2030 and 2035 of its family: P-256 is
  disallowed after 2027, P-384 and RSA from 2048 bits are deprecated after 2028
  and disallowed after 2032. In `pqc.deadlines` the entry's `source` is
  `NIST Transition Timelines`, the soonest entry comes first, and `deadline` is
  the earliest current year. CNSA 2.0 dates and statuses do not change.
- The new optional `pqc.nist` object says how to read those dates: `status`
  (`approved`, `deprecated` or `disallowed` already, or `undated`, as X25519 is),
  `basis` (`exact`, or `inferred` with the unknown facts in `missing`) and `url`,
  NIST's page. The report format is now `1.13`. Upgrade readers that check the
  version, and validators that use `schemas/interim-report-schema.json`, before they
  receive `1.13` reports. Reports of older formats are still read. Read `nist.status`
  before `deadline`: what NIST disallows already has no NIST year.
- A reader that does not check the report version, such as one built with an older
  Crypto Finder or `github.com/scanoss/reach`, can drop `pqc.nist` without an error.
  It then shows the dates but not their `basis`, so an `inferred` date looks as
  certain as an `exact` one. Upgrade such readers too before they receive `1.13`
  reports.
- A CBOM carries the same as `scanoss:pqcNISTStatus`, `scanoss:pqcNISTBasis`,
  `scanoss:pqcNISTMissing` and `scanoss:pqcNISTURL`, beside the existing
  properties. `convert` and `cbom` date older reports again.
- A CBOM component that groups several findings, at least one of them
  `vulnerable`, shows the soonest NIST dates among them. When another finding has a
  different classification, in its dates, family, citation or anything else, or none,
  `scanoss:pqcDateScope` is `soonest-in-group` and the component no longer has a
  `parameterSetIdentifier`, a `scanoss:curve` or an OID for one parameter set. The
  optional `scanoss:pqcDateParameter` names the curve or key size that gives the
  dates, when one does. A component without a vulnerable finding has no dates and
  gets none of this.
- The PQC dataset is crypto-pqc-dataset v1.9.0 (`github.com/scanoss/reach`
  v0.91.0). A TLS finding that states a suite, curve or key size is no longer
  classified by its library's default groups, and one that states only a cipher
  suite is now classified by that suite.

## [1.13.0] - 2027-01-01
### Added
- Each frame of a Go call chain shows, in `conditions`, what the source checks
  before the call that leads on: `if`, `else`, `case`, `default` and an earlier
  exit, as written and with the line. The last frame shows those of the crypto
  call. An empty list means there is no condition; no list means the graph did
  not record them (another language, or a dependency whose stored graph is
  older). Conditions never drop a route or change a verdict.
- The default `--export-callgraph` schema is `6.19`
  (`schemas/callgraph-schema-6.19.json`), which adds `conditions`. The inlined
  schema stays `6.14`.
- Go graph fragments carry `go_guards` and the graph algorithm id is
  `graph-algo-go-24`: mine stored Go graphs again to get conditions on
  dependency frames. Older graphs keep working, without them.
- Use `scan --scan-dependencies --gradle-runtime-project :server` to inventory the selected Gradle project's runtime dependencies and transitives without mixing in versions from sibling classpaths.
### Fixed
- A Go route no longer stops at a call on an element of a variadic parameter
  (`for _, c := range codecs`, with `codecs ...Codec`), as in
  `gorilla/securecookie`. A finding behind such a call read `unreachable`.
- `scan --scan-dependencies` on a Gradle build with several projects now requests each package at the version the build's main application runs, with no option needed. It used to request the lowest version by text order (`1.15` before `1.21.0`), and could miss a version only the application's classpath selects. The versions left out are listed in `deps_skipped_list` with reason `other_version_requested`.
- `scan --scan-dependencies` on a Maven build whose modules resolve a package at several versions now requests the highest one instead of the first by text order, and lists the others with reason `other_version_requested`.
- Hybrid `--scan-dependencies` scans apply `--offline-memory-mb` during project analysis as well as local fallback. This reduces memory spikes before the first API request. An explicit `GOMEMLIMIT` still takes precedence.
- Dependency scans load larger cached graphs first and release the Java type index used for local dependency analysis before loading the graphs. This reduces overlap between temporary buffers and retained graphs on multi-dependency scans with `--offline` or the online fallback.
- Gradle dependency resolution now uses `--no-daemon` so the export does not leave a new JVM consuming memory during graph analysis. Repeated Gradle scans may take longer to start.
- With `--scan-dependencies`, a request-level `NO_INFO` with no package results now triggers local analysis of the pinned dependencies. `--no-offline-fallback` disables it. If no package can be recovered, `--progress` identifies the skipped ecosystem as `reachability_unavailable` when another ecosystem succeeds.

## [1.12.0] - 2026-12-30
### Added
- The classical assessment now names what decided its status in `decided_by`,
  such as `TLS 1.0` or `null-cipher`, and the CBOM carries it as
  `scanoss:classicalDecidedBy`.
- Certificates (PEM and DER) and private keys (PEM) are reported: a certificate with its signature algorithm and public key, a private key with its algorithm and size when the key is readable.
- In the CBOM, a certificate read from a file carries its subject, issuer, validity, serial number and SHA-256 fingerprint; one copied to several files is one component.
- `--no-config-files` turns off the configuration file, certificate and key findings and reports source code only. In the CBOM, a file finding's evidence technique is `other` instead of `source-code-analysis`, and a cipher suite read from a file is named and listed in `cipherSuites`.
- `pkg/configfiles.Reads` tells, from a path alone, whether a scan reads that file as configuration.
- A scan now reads deployment configuration files (nginx, Apache, PostgreSQL, OpenSSL `.cnf`) and reports the TLS protocol versions they declare (enabled lists and minimum/maximum bounds) as `origin: "config"` assets with rule ids under `config.`.
- Example and test data folders are skipped; a config asset has no call graph and is absent from `finding_graphs[]`.
- Configuration files now also report the TLS key exchange groups and curves, cipher suites and signature algorithms they enable, including values passed through `ssl_conf_command` and `SSLOpenSSLConfCmd`.
- A group the dataset knows as classical, offered beside a hybrid post-quantum group, carries `hybridOffered: "true"`: the fallback for peers without post-quantum support.
### Changed
- The interim report is format `1.12`: every asset carries `origin: "code"`, and the published schema describes `config_entry` for assets read from configuration files. Readers built on `github.com/scanoss/reach` v0.86.0 or older reject 1.12 reports.
- PQC and classical status come from crypto-pqc-dataset v1.8.0 (`github.com/scanoss/reach` v0.88.0): TLS cipher suites, protocol versions and ffdhe groups are classified, and static RSA suites read `deprecated`.

## [1.11.1] - 2026-12-30
### Fixed
- Offline dependency scans now account for Go, Python, JavaScript, TypeScript, Rust, Ruby and C# source sizes alongside Java when scheduling work under `--offline-memory-mb`. Each reservation lasts through graph processing and cache writes.
- Scans with multiple dependencies now load cached graphs one at a time after source analysis to reduce peak memory use. Re-analyzing cached graphs after a ruleset change still runs in parallel within the budget. Normalizing file paths also uses less memory.

## [1.11.0] - 2026-12-24
### Changed
- Call graphs recognize many more framework entry points (`github.com/scanoss/reach` v0.86.0), so more cryptography is traced back to the code that runs it.
### Fixed
- With `--export-callgraph`, cryptography in a C or C++ function called only from another directory, from the other of the two languages, or through a macro no longer reads `unreachable`: the call is followed when a single function of the project has that name.
- With `--export-callgraph`, a C or C++ function that no known call reaches reads `unknown` (`unresolved_dispatch`) instead of `unreachable` when it may be called through a function pointer or a virtual method, when several functions share its name, or when the project has no entry point.
- In a project with both C and C++, findings in the files of the language the scan did not pick as the main one are traced too. They had no containing function.

## [1.10.0] - 2026-12-23
### Changed
- A `--scan-dependencies` API request over 8 MiB is sent with `Content-Encoding: gzip` instead of being split into batches. Each batch repeated every dependency, so the API answered and counted the same dependencies several times, and a Python or Node finding no batch reached could only be reported `unknown`. A server that does not take gzip still gets the batches. A request is split by calls above 50,000, the server's limit, instead of 40,000.
- When the SCANOSS API refuses an ecosystem's `--scan-dependencies` request with HTTP 413, the `dependencies` progress event lists that ecosystem in `ecosystems_skipped` with reason `request_too_large` instead of `resolution_failed`. The `error_code` stays `dependency_resolution_failed`.

## [1.9.1] - 2026-12-22
### Fixed
- Compact and batch large `--scan-dependencies` API requests so projects with large call-site graphs no longer fail with HTTP 413.
- When such a request is split, a Python or Node dependency finding that no batch reaches is reported `unknown` with reason `search_capped`, not `unreachable`: only the whole project can rule it out in those ecosystems.
- `--scan-dependencies` with local analysis (`--offline`, or the fallback for dependencies the API has no data for) no longer runs for tens of minutes or more after the dependencies are analyzed, on large Go projects whose dependencies pass many callbacks to the standard library.
- Locally analyzed Python dependency graphs are rebuilt once after the upgrade (`graph-algo-py-51`).
- Resolve Gradle dependency source JARs using the resolving subproject's repositories (falling back to other projects declaring repositories) instead of failing when a dependency is first reached through a repository-less `java-platform` BOM module.

## [1.9.0] - 2026-12-21
### Added
- C and C++ cards may gate string-literal patterns on `#include` contexts, so a
  rule can report an algorithm name only in files that include a given library.
### Fixed
- C++ scans report the findings of the C rules again when the ruleset also has
  C++ rules. In C++-only projects, rule ids now carry the language prefix that
  mixed C/C++ scans already use, so their `finding_id` changes too; match
  findings across versions by `occurrence_key`. (#994)

## [1.8.0] - 2026-12-17
### Added
- `scan`, `convert` and `cbom` take `--format cyclonedx16` to write a CycloneDX 1.6
  CBOM, for tools that do not read 1.7 yet. Data 1.6 has no place for (algorithm family,
  the `key-wrap` primitive, protocol types such as `dtls`) goes to `scanoss:` properties,
  with a warning. (#992, #999)
### Fixed
- `scan` and `annotate` accept `--rules-dir` more than once again and detect with every
  directory; a rule found in several is reported once. (#993)
- `scan` prints an invalid-argument error once; it used to repeat its own text.

## [1.7.2] - 2026-12-16
### Fixed
- C# reachability now follows calls that omit trailing optional arguments when a single declaration matches and preserves the declaring type across conditional method signatures that share a body. Rebuild stored C# graphs for `graph-algo-cs-5`.

## [1.7.1] - 2026-12-16
### Fixed
- Fixed missing cryptography findings when `--scan-dependencies` analyzes NuGet packages with C# source locally. The next local scan rebuilds cached NuGet graphs automatically.

## [1.7.0] - 2026-12-15
### Added
- Go package `github.com/scanoss/crypto-finder/pkg/cryptokb` exposes the
  embedded library-contract YAML knowledge base and Java language hints (`FS`,
  `Hints`, `Install`, `Load`) for tools that build call graphs directly with
  `github.com/scanoss/reach`.
### Changed
- Crypto Finder now uses Reach v0.81.0 (previously v0.75.1). Rebuild stored
  graphs for Go (`graph-algo-go-23`), Python (`graph-algo-py-50`), Rust
  (`graph-algo-rs-17`), JavaScript and TypeScript (`graph-algo-node-23`),
  Ruby (`graph-algo-rb-11`) and C# (`graph-algo-cs-4`).
- Graph-fragment exports move from `graph-fragment-1.42` to `graph-fragment-1.43`.
  The CLI still sends `graph-fragment-1.42` to the application reachability endpoint.
- Dependency scans now identify the factory behind a method call in Go, Python and Rust when a local variable has a single binding. A compatible engine can use that evidence to distinguish implementations.
- Graph-fragment export now delegates structural graph construction and compact
  JSON streaming to `github.com/scanoss/reach/fragbuild`, bringing exported
  fragments in line with `reach` (`dead_if_uncalled` flags on uncalled
  application functions, `address_taken` external calls, C++ base supertypes,
  and compact JSON output).
### Fixed
- Online scans with `--scan-dependencies` now recover transitive reachability and call chains when local analysis fills a missing dependency graph and resolves a downstream finding the API marked as unknown.
- Reports retain key material separately when an encryption or key derivation algorithm is detected on the same call.
- The JavaScript call graph now follows method calls on instances created
  through a shared namespace or stored in a field of a local factory result.
  Rebuild stored Node.js graphs with `graph-algo-node-23` to include these calls.
- Resolve calls through unambiguous Go, Python and Rust factories in local dependency scans. Python scans preserve attribute aliases in memory and in graph fragment 1.43. Rust scans recognize qualified method patterns on known receiver types.
- Reduce repeated analysis of factory members in large JavaScript and TypeScript projects.

## [1.6.3] - 2026-12-11
### Fixed
- npm (`graph-algo-node-22`): a package that defines its exports in a loop of
  getters (body-parser 1.0-1.11) exposes each file as its own export, and a
  function used as a namespace (lodash `runInContext`) no longer links every
  function written onto it.
- Python (`graph-algo-py-47`): the `if __name__ == "__main__":` body is its own
  entry (`<main>`), and a property read (`@property`, `cached_property`,
  `@reify`) calls its getter.
- C (`graph-algo-c-6`): a function that reads a file-scope table of function
  pointers or structs references every function the table names.
- C++ (`graph-algo-cpp-10`): a file whose preprocessor conditionals split a
  statement is parsed again.
- Rust (`graph-algo-rs-16`): async clients reach their connection code
  (Future/Stream construction to `poll`/`poll_next`), plus match-arm typing,
  re-exports and fields behind `Arc`/`Box`.
- Links reach v0.75.1 (from v0.73.0). Graph algorithm ids move for C, C++,
  Node, Python and Rust; stored graphs of those languages are stale and are
  mined again. Go, Java, Ruby and C# ids are unchanged.

## [1.6.2] - 2026-12-11
### Fixed
- npm (`graph-algo-node-21`): a package whose `main` points at a built bundle
  (`dist/`, as in axios 1.x) takes its sources (`lib/`) as the entry, so
  `require('axios')` and `import axios from 'axios'` link the library's code.
- Links reach v0.73.0. The Node graph algorithm id is now `graph-algo-node-21`;
  stored JavaScript and TypeScript graphs are stale and are mined again. Other
  ids are unchanged.

## [1.6.1] - 2026-12-10
### Fixed
- C++ (`graph-algo-cpp-9`): a function handed to a constructor (`new T(f, d)`,
  `new T{f}`, `T{f}`, `T t(f, d)`) has a caller, so a handler a thread pool
  runs from `new Task(read_func, arg)` no longer reads unreachable.
- Links reach v0.72.0. The C++ graph algorithm id is now `graph-algo-cpp-9`;
  stored C++ graphs are stale and are mined again. Other ids are unchanged.

## [1.6.0] - 2026-12-09
### Fixed
- Go: a file that a `//go:build` line excludes for the module's Go version
  (`//go:build !go1.20` in a `go 1.23` module) is no longer scanned. Before,
  its findings were reported, and a function it declares with the same name as
  a built file was merged with that function: the finding carried the wrong
  rule and location, and the built file's own finding could be lost. Variants
  the scan cannot decide (GOOS, GOARCH, custom tags) now keep their own file,
  rule and location, and each is reachable through the function's name.
- C and C++: a function defined in both branches of an `#if` is reached in
  both bodies. Before, a call or a dispatch table reached only the first body
  (often an unsupported stub), and the findings of the real implementation in
  the `#else` branch read unreachable. A C++ overload with the same number of
  parameters is reached the same way.
- Java: a `static final` constant inherited from a superclass or interface in
  the scanned source resolves as an argument value (`new SecretKeySpec(b,
  KEY_ALG)` in a subclass now reads `"AES"`), like a constant the class
  declares itself.
- Java: a `java.lang` type used without an import (`new
  IllegalArgumentException(..)`, `Math.max`, `System.arraycopy`) resolves to
  `java.lang` instead of the file's own package or an on-demand import.
- Links reach v0.63.0. Graph algorithm ids are now `graph-algo-go-21`,
  `graph-algo-c-4`, `graph-algo-cpp-5` and `graph-algo-47` (Java); stored Go,
  C, C++ and Java graphs are stale and are mined again.
- Go (`graph-algo-go-22`): a package initializer runs only for packages the
  program imports, and a function value converted to a named function type
  (`gopacket.DecodeFunc(decodeARP)`) is no longer a call of the function that
  converts it, so findings reached only through such a conversion read as the
  code runs them.
- Go: the standard library can be scanned as its own component. A tree whose
  `go.mod` declares `module std` (GOROOT/src) names its packages as importers
  spell them (`net/mail`, not `std/net/mail`), and an import of vendored
  `golang.org/x` code resolves to `vendor/golang.org/x/...`. No stored graph
  changes for this.
- C and C++ (`graph-algo-c-5`, `graph-algo-cpp-6`, `graph-fragment-1.42`): a
  function whose address is taken (`static decoder_fn table[] = {
  LZ4_decompress_safe };`, a callback argument, `&f`, `&C::m`) is an external
  call from the function that names it, so a dependency reached only through
  a function table is reachable.
- Links reach v0.66.0. Graph algorithm ids are now `graph-algo-go-22`,
  `graph-algo-c-5` and `graph-algo-cpp-6`; stored Go, C and C++ graphs are
  stale and are mined again.
- JavaScript and TypeScript (`graph-algo-node-20`): a package whose
  `exports` sends Node's first condition to built output the scan skips
  (axios's `dist/node/axios.cjs`) now publishes its parsed entry, so
  `require('axios')(..)`, `axios.get(..)` and the ESM import join it; a
  package without `exports` publishes a deep module's renamed export; and a
  call of a member of a parameter (`conn._handle(p)`) reaches what the
  function writes into that member. Findings reached only through these read
  unreachable before.
- C++ (`graph-algo-cpp-8`): calls link through `using` declarations and
  directives, overloads of a different arity, overrides and destructors, and
  a receiver whose type is written as a type alias is typed.
- Links reach v0.69.0. Graph algorithm ids are now `graph-algo-node-20` and
  `graph-algo-cpp-8`; stored Node and C++ graphs are stale and are mined
  again.

## [1.5.5] - 2026-12-09
### Fixed
- JavaScript and TypeScript reachability: an express app that only routes with `app.get(...)`
  and reads `req.query` now reaches qs through express's query middleware. Objects named
  through assignment chains, `this` in functions written through a computed key, and mixins
  (merge-descriptors, utils-merge, setprototypeof, object-assign, `Object.assign`,
  `Object.setPrototypeOf`) now resolve. Links reach v0.62.0. Node graphs are now
  `graph-algo-node-19`; stored Node graphs are stale and are mined again.

## [1.5.4] - 2026-12-09
### Fixed
- JavaScript and TypeScript reachability: code reached through express and body-parser
  (`express.urlencoded()`, `bodyParser.urlencoded()`, `bodyParser()` into `qs.parse`) now reads
  reachable. A local keeps a known value when another path leaves it unknown, a computed getter
  export resolves to what its factory returns, depd and `util.deprecate` wrappers resolve to the
  wrapped function, foreign and whole re-exports are listed as exports, and an unresolved call
  into a dependency reads unknown instead of unreachable. Links reach v0.61.0. Node graphs are
  now `graph-algo-node-18`; stored Node graphs are stale and are mined again.

## [1.5.3] - 2026-12-09
### Fixed
- Go reachability: a dependency package's initializers (`func init()` and package variable
  initializers) now run when the application uses the package, a function or method value
  passed to any call reaches that function, and a local copied from a package variable or bound
  from named results is typed, so crypto reached only through those paths reads reachable. Links
  reach v0.60.1. Go graphs are now `graph-algo-go-20`; stored Go graphs are stale and are mined
  again.

## [1.5.2] - 2026-12-08
### Fixed
- JavaScript and TypeScript reachability: a function handed over through an array literal, or stored on an object that a host method call then triggers, now has its call-graph edge, so a vulnerable function reached only that way (the axios GHSA-cph5 case) reads reachable. Links reach `v0.59.1`; the Node graph algorithm id is `graph-algo-node-17`, so stored Node graphs from an earlier version are stale and are re-mined.
- A finding whose rule states no key size now carries the size the call graph
  resolves for it: an algorithm in its `keyLength` metadata, a key the
  generator creates in `materialSize`. For example the 2048 of
  `kpg.initialize(2048)` on the generator `KeyPairGenerator.getInstance("RSA")`
  returns now reaches both the RSA algorithm and the key pair, so their
  classical status is assessed instead of `unassessed` with `key_bits` missing,
  and the CBOM key component is named and sized after it. The size is written
  only when every call that sets a size on that object resolves to the same
  constant, never for a variable assigned more than once in its function, and
  only when the scan builds a call graph (`--export-callgraph`,
  `--export-graph-fragment` or `--scan-dependencies`) with the source at hand
  (`annotate` on a fragment without its source writes no size).
- Callgraph export `resolved_key_length` is now in bits for sizes a library
  takes in bytes: Java lazysodium `Key.generate(sodium, 32)` and
  `cryptoGenericHashKeygen(32)` and AWS KMS
  `GenerateDataKeyRequest.withNumberOfBytes(32)` / `setNumberOfBytes(32)`
  report 256, not 32. The key argument of Python `hmac`, `hashlib.blake2b` /
  `blake2s` and the pycryptodome cipher `new()` calls is measured as key
  material instead of being read as a byte count.

## [1.5.0] - 2026-12-08
### Added
- Every algorithm and key finding now carries its classical security status beside the PQC classification, so MD5 reads `broken` instead of only `not_applicable` to PQC. The interim report (schema `1.11`) adds `classical` to the asset: `status` (`broken`, `deprecated`, `acceptable` or `unassessed`), `family`, `reason`, `citations` (`document`, `section`, `url`; never empty on `broken` or `deprecated`), `missing` (`key_bits`, `curve` or `identity`, the facts the finding did not carry) and `dataset_version`. A CBOM carries the same values as `scanoss:classicalStatus`, `scanoss:classicalFamily`, `scanoss:classicalReason`, `scanoss:classicalCitation` (one per source), `scanoss:classicalMissing` and `scanoss:classicalDatasetVersion`; a component that groups several findings (an RSA key of 1024 bits in one file and 3072 in another) carries the most severe status among them. A key size is read from `keyLength` or `materialSize` and never guessed: an RSA finding without one is `unassessed` with `key_bits` missing. Data from the PQC dataset `1.6.0`.
### Changed
- A Java crypto call whose algorithm argument is one of a finite set of
  strings is now reported once per value: a getter whose field a subclass
  constructor passes up through `super(...)` from literals, including through
  overloaded constructors of the same arity, an enum accessor on a receiver
  that may be any constant (`alg.getJcaName()`), nested enums included, or a
  string concatenation of such a set with literals
  (`"PBKDF2With" + prf.getName()`). Each value is checked against the rule's
  argument condition like a literal, so these calls now carry an algorithm
  name instead of only a generic entry. The generic entry stays whenever a
  value of the set is not named by a rule, such as an enum constant that
  passes `null` (which never names an algorithm), or the analysis cannot
  bound the argument completely.
### Fixed
- In a scan that builds a call graph (`--scan-dependencies`,
  `--export-callgraph`, `--export-graph-fragment`), a call whose algorithm
  argument may hold several values no longer loses its generic entry when a
  rule matched one of them during the scan itself (a dynamic
  `Signature.getInstance(alg.getJcaName())` reported as ECDSA only): the
  generic entry is kept until every value is named, and a `null` value never
  names an algorithm. A call the call graph does not cover (a scan without
  one, another language, a call it cannot locate) is reported as before.
- In the scanned project's own code, an argument value resolved across files
  is no longer reported under a rule whose pattern passes a different number
  of arguments: a one-argument `Mac.getInstance(name)` is no longer also
  reported as the provider form `Mac.getInstance(name, "BC")`. Card files
  record each conditioned rule's argument counts (`conditioned.arities`); a
  card file exported before this keeps the previous behavior.

## [1.4.0] - 2026-12-08
### Changed
- Java graphs are now `graph-algo-43` (reach v0.55.0): the constructors of
  classes a dependency-injection container creates (Spring `@Component`,
  `@Service`, `@Controller` and the other stereotypes, CDI scopes, Micronaut,
  EJB, and any `@Inject` or `@Autowired` constructor) are framework entry
  points, together with their field initializers and initializer blocks.
  Crypto in such a constructor, which no application code calls directly, now
  reads `reachable` instead of `unreachable`. Stored Java graphs under
  `graph-algo-42` are re-mined.
- Linked reach v0.58.0. Graph algorithm ids are now `graph-algo-go-19` (Go)
  and `graph-algo-45` (Java, after `graph-algo-43` above); stored graphs of
  both ecosystems are mined again. Go: a call to a pointer-receiver method on
  an addressable value (`var p T; p.M()`), a method the standard library
  calls back through one of its interfaces (`io.Copy` into `Read`,
  `json.Unmarshal` into `UnmarshalJSON`, `sort.Sort` into `Less`, ...), and an
  interface call whose receiver only a producer's declared result types now
  reach their targets, so crypto behind them reads `reachable` or `unknown`
  instead of `unreachable`. Java: the algorithm name passed to a crypto call
  is now also resolved through a getter of a constructor-set field, an enum
  accessor (`alg.getJcaName()`), a concatenation of literals and constants
  (`"PBKDF2With" + prf.getName()`), overloaded constructors and nested enums,
  so more Java findings name their algorithm or values.
- Interim report format `1.11` (`schemas/interim-report-schema.json`): the
  report's `version` is `"1.11"`, and an asset may carry an optional
  `classical` object (`status`, `family`, `reason`, `citations`, `missing`,
  `dataset_version`), its classical security. This release does not fill it
  yet. Reusable graph fragments are `graph-fragment-1.41` (optional
  `dead_if_uncalled`).
### Fixed
- CycloneDX CBOM: a certificate found without a serial number, which source
  code never states, is now named by its type and format (for example
  `X.509 PEM certificate`) instead of an internal key holding its line
  numbers, rule metadata and API (`certificate:1072:1072:X.509:...`).

## [1.3.0] - 2026-12-08
### Changed
- Linked reach v0.49.0. AWS Lambda handlers are now entry points, so crypto in
  a handler is reachable from it:
  - Node and Python: functions that a `serverless.yml` or an AWS SAM template
    names as handlers, and the module body of their file.
  - Java: `RequestHandler.handleRequest`.
  - Go: functions passed to `lambda.Start`.
  - Python: Powertools for AWS Lambda routes and handlers.
- The graph algorithm ids are now `graph-algo-42` (Java),
  `graph-algo-py-45`, `graph-algo-node-16` and `graph-algo-go-17`, so stored
  graphs for those languages must be mined again.
- Linked reach v0.48.0, which widens framework entry-point coverage, so more
  call chains start at a route, handler, command or hook instead of at an
  uncalled function:
  - Python: Django management commands, template tags, checks, admin, forms
    and AppConfig; aiohttp routes; graphene resolvers; pydantic validators;
    SQLAlchemy event listeners; Alembic migration `upgrade`/`downgrade`;
    nested flat projects such as `backend/app`
  - Node: tsconfig/jsconfig path aliases (`@/...`) and Remix / React Router
    file conventions
  - Java: Netflix DGS, Spring for GraphQL and Android lifecycle methods
- `no_callers_only` now ignores roots that dispatch keeps live (overrides,
  module bodies), so fewer chains are flagged as starting in dead code.
- The graph algorithm ids are now `graph-algo-41` (Java),
  `graph-algo-py-44`, `graph-algo-node-15` and `graph-algo-go-16`, so stored
  graphs for those languages must be mined again.
- Go graphs are now `graph-algo-go-18` (reach v0.54.0): a module whose `go.mod` writes its path quoted (`module "gopkg.in/yaml.v3"`) is keyed without the quotes, so calls into it link. Stored Go graphs under `graph-algo-go-17` are re-mined.
### Fixed
- A Go module whose go.mod quotes its path, such as gopkg.in/yaml.v3
  (`module "gopkg.in/yaml.v3"`), or puts a comment after it, now gets keys
  with the unquoted path when scanned at its root. Before, keys carried the
  quotes (`"gopkg.in/yaml.v3".(*Decoder).Decode`), so vulnerability card
  targets and callers' imports, which spell `gopkg.in/yaml.v3.(*Decoder).Decode`,
  matched nothing in its graph. The same fix for modules nested below the
  scan root comes with the next reach link, which also moves the Go graph
  algorithm id to `graph-algo-go-18` so stored graphs of those modules are
  mined again.

## [1.2.0] - 2026-12-05
### Changed
- Python call chains now start at agent tools (LangChain, MCP, OpenAI Agents
  and CrewAI), so cryptography that a tool runs is reachable from that tool.
  The Python graph algorithm id is now `graph-algo-py-42`, so stored Python
  graphs must be mined again.
- A ruleset card crypto-finder cannot read (a card kind added after this
  release, a malformed card) no longer fails the whole language's scan: the
  card is skipped with one warning naming the rule, the card file and the
  reason, the rest of the language still scans, and the interim report counts
  the skipped cards in `rules.skipped_cards`. The interim report schema is now
  `1.10`. `cards verify` and `cards explain` stay strict.
- When the API reports, with a ruleset download, a `min_crypto_finder` above
  the running version, crypto-finder warns once per run that some cards are
  skipped and suggests upgrading.
### Removed
- The deprecated Go packages `pkg/appreach`, `pkg/conditioned`, `pkg/pqc` and
  `pkg/schema` are removed. Import `github.com/scanoss/reach/cryptoreach`,
  `github.com/scanoss/reach/cryptoreach/conditioned`,
  `github.com/scanoss/reach/cryptoreach/pqc` and
  `github.com/scanoss/reach/cryptoreach/schema` instead; the exported API is
  the same. The CLI, its outputs and the interim report format do not change.

## [1.1.1] - 2026-12-05
### Deprecated
- The Go packages `pkg/appreach`, `pkg/conditioned`, `pkg/pqc` and
  `pkg/schema` are deprecated. They moved to reach under MIT with the same
  exported API, and the paths here now only alias reach's packages. Import
  `github.com/scanoss/reach/cryptoreach` (was `pkg/appreach`),
  `github.com/scanoss/reach/cryptoreach/conditioned`,
  `github.com/scanoss/reach/cryptoreach/pqc` and
  `github.com/scanoss/reach/cryptoreach/schema` (reach v0.45.0 or later).
  The old paths will be removed in a later release. The CLI, its outputs and
  the interim report format do not change.

## [1.1.0] - 2026-12-04
### Added
- A cards directory (`--cards-dir`, or a ruleset's `cards/`) may hand-card a C,
  C++ or JavaScript/TypeScript rule with a `c:`, `cpp:` or `javascript:`
  formula card. Version 1.0.5 refused such a card (`bad card <rule> ['c']`).
### Changed
- Node graphs move to `graph-algo-node-14` and Python graphs to
  `graph-algo-py-41`: stored Node and Python graphs must be mined again. A
  Node relative import naming no file at the tree's root (`./crypto` with no
  `crypto.ts`) is no longer read as the `crypto` package. A Python call on a
  module-level object, through attributes of a call's result on the same line
  (`Client().chat.send()`), or on a field bound to a call chain's result is
  now typed.
- The embedded PQC dataset is `crypto-pqc-dataset` v1.5.0 (`pqc.dataset_version`
  reads `1.5.0`). Its `pqc_status` classification is unchanged; the release adds
  classification profiles that later versions can report.
- Breaking for custom cards: a DSL hand card (`match:`, `constant:`,
  `declaration:`, `store:`) on a Rust, C, C++ or JavaScript/TypeScript rule is
  now a `load cards` error that stops the scan, instead of a card that
  silently matched nothing. Published crypto-cards rulesets (v2.0.0, v2.0.1
  and `main`) hold no such card.

## [1.0.5] - 2026-12-01
### Fixed
- `scan --scan-dependencies` on a target with several dependency ecosystems
  no longer drops every ecosystem's dependency findings when one ecosystem's
  application reachability request fails (an API answer of 429 or 502, for
  example): the ecosystems that succeeded keep their findings and the scan
  completes. The completed `dependencies` progress event lists the failed
  ecosystem in `ecosystems_skipped` with reason `resolution_failed` and its
  failure code in the new optional `error_code`, and the scan logs a warning.
  `ecosystems_skipped` is now always written, empty when no ecosystem failed.
  A scan in which every ecosystem that sent a request fails still fails
  with `dependency_resolution_failed`, even beside an ecosystem with no
  pinned dependencies, and a canceled or timed-out scan still stops
  at once.

## [1.0.4] - 2026-11-27
### Changed
- `pkg/appreach` now runs its stitch core (closure parsing, dependency-graph
  splice, stitch policy, verdicts) from the reach module's `appreach` package.
  Its exported API and every `/reachability/application` response are
  unchanged; `Dependency`, `Limits`, `Pins` and `RunError` are now aliases of
  reach's types.
- `--scan-dependencies` resolves Maven dependencies in parallel: Maven runs with the breadth-first dependency collector and 8 download threads. On a cold local repository a 134-dependency project resolved in 20 s instead of 50 s. A value the user sets for one of these resolver properties in `MAVEN_ARGS`, `MAVEN_OPTS`, `.mvn/maven.config` or `.mvn/jvm.config` is kept; one set only in a `settings.xml` profile is overridden.

## [1.0.3] - 2026-11-26
### Added
- Graph fragments move to `graph-fragment-1.40`: a C# call into a dependency
  carries `external_calls[].candidate_owners`, the types its owner can be under
  the file's `using` directives (the caller's own namespace first). The stitch
  keeps the one owner a dependency declares, so a .NET application's call into
  a NuGet package is no longer always reported unreachable.
### Changed
- C# graphs move to `graph-algo-cs-3`: a receiver written with the name of a
  field, property or event the file declares reads as that value, not as a type
  a `using` could name. Stored `graph-algo-cs-2` C# (NuGet) graphs must be
  mined again.
### Fixed
- `crypto-finder scan --help` lists every language and dependency ecosystem 1.0 supports and describes the online offline fallback; `--offline` no longer says dependencies come only from Maven sources JARs.
- `--scan-dependencies` on a Maven project no longer drops every dependency that declares a Java module name when Maven prints in color (Maven 3.9 in a terminal, or a `MAVEN_ARGS`/`MAVEN_OPTS` that forces `-Dstyle.color=always`). crypto-finder now runs every `mvn` command in batch mode with color off (`-B -Dstyle.color=never`) and strips ANSI escape sequences from Maven's output before reading it, so the `MAVEN_ARGS=-B` workaround is no longer needed.
- A NuGet dependency's module is its package id (`pkg/appreach.PurlToModule`),
  and its chain frames read `pkg:nuget/<id>@<version>` instead of a purl
  prefixed twice (`pkg:nuget/pkg:nuget%2F<id>@<version>`).

## [1.0.2] - 2026-11-26
### Added
- `scan --scan-dependencies` online now answers locally the dependencies the
  SCANOSS API holds no reachability data for (`no_reachability_data`): it mines
  them with the `--offline` path (and the dependencies that lead to them in the
  resolved tree, so routes through those are in the stitch) and serves their
  findings and verdicts as `--offline` would. Dependencies without data for
  another reason (`unpinned`, `other_version_requested`, `under_other_version`)
  are not mined. `--no-offline-fallback` turns it off and keeps the API's answer
  as it is. The completed `dependencies` progress event adds
  `deps_answered_online`, `deps_answered_offline` and
  `deps_answered_offline_list` (`purl`, `version`); a dependency the fallback
  could not answer either stays in `deps_skipped_list` with reason
  `no_reachability_data` and a new `offline_fallback` field saying why. A failed
  or timed-out fallback never fails the scan. `--offline-cache-dir`,
  `--offline-memory-mb` and `--offline-python-packages` apply to the fallback.

## [1.0.1] - 2026-11-26
### Changed
- `scan` now detects cryptography in C, C++ and C# (the cards engine), with no environment variable. `CRYPTO_FINDER_CARDS_C` and `CRYPTO_FINDER_CARDS_CSHARP` are no longer needed and still accepted.

## [1.0.0] - 2026-11-26
### Added
- `annotate --scanner cards` re-detects a stored graph fragment
  (`graph-fragment-1.16` or later) without `--source`: the cards match the
  fragment's call sites and source lines, and the steps a scan runs after
  detection (rule entry points, conditioned findings, related material,
  finding ids, OID, PQC) run over the graph the fragment describes. The new
  `--findings-output` flag writes the findings report as `scan --output`
  does. Related material is not reported when the buffer's reuse sits on a
  line the fragment does not hold.
- A constant compared with a field (`polyType == Params.SIMPLE`) is reported
  when the field's class assigns that constant to it (an initializer,
  `this.f = X`, or `f = X` in a constructor or method with no local `f`).
  Cached graphs move to `graph-algo-31`.
- The cards matcher can compile its symbol index from the rule YAML itself,
  so the index can come from the served rules instead of shipping
  precompiled. The compiled index equals the one the earlier
  prototype compiler writes. The cards scanner still reads `--cards-index` for now.
- A constant card takes `at`: the position kinds it reports (`arg`, `array`,
  `dict`, `init`, `assign`, `return`, `compare`, `in`, `case`, `other`), so a
  rule written for algorithm tables (`{..., $K: $V, ...}`, `[..., $X, ...]`)
  reports a table entry and not the same constant passed to a call. A
  constant card's keys are now checked (`const`, `member`, `at`).
- The cards detector reports a rule that names a constant (`Owner.$C`,
  `constant:` cards) wherever the constant is written, as OpenGrep does: in a
  comparison, an `equals` call, a `case` label, a return, an assignment, an
  initializer or an array, not only as the argument of a call. The finding
  spans the constant. Fragments from before `graph-fragment-1.17` still match
  constants passed to a call only.
- The cards detector reports a rule that names a declared type
  (`X509Certificate $C = $E;`, a `declaration:` card with `type` and `init`)
  at the declaration, as OpenGrep does, whatever the initializer is: a call, a
  cast, `null`, a variable. A cast card (`cast: T`) reports the cast around
  its call wherever the value goes (returned, assigned, passed on), at the
  cast. `assigned_type` holds only for the initializer of a declaration, not
  for a later plain assignment. Fragments from before `graph-fragment-1.18`
  keep the earlier behaviour, and declaration cards find nothing in them.
- The hidden developer commands `cards-export` and `cards verify` accept
  `--lang javascript` (alias `typescript`): the rule compiler reads JavaScript
  and TypeScript rules into index entries keyed the way the call graph keys an
  imported call (`<module>.<member path>`, constructors as `<module>.x.(Y).<init>`,
  WebCrypto as `(SubtleCrypto).<method>`). Scanning JavaScript and TypeScript with
  the cards engine is not enabled yet.
- The cards detector resolves a parametric algorithm in place, as OpenGrep's
  taint does: a taint card reads the literals a parameter receives from
  callers in the same file, and the literals a variable written more than
  once is assigned (graph fragment `may_values`). A variable every write of
  which is a string literal (`may_values_exhaustive`) no longer fires the
  dynamic-selection rule.
- The rule compiler reads Python rules (a rule whose `languages` name
  python) with Python pattern shapes: a dotted callee (`a.b.f(...)`, a class
  instantiation included), a method on any receiver (`$X.m(...)`), a bare
  name, keyword arguments (`kw=$X`, `kw="lit"`, `kw=...`), single-quoted
  literals, and the Python spelling of the `$V = "..."` / `...` not-inside.
  A Python cards scan now matches the index compiled from
  `semgrep-rules/python` plus `cards/python` (a card replaces every compiled
  entry of its rule), as Java does; the scan command still refuses Python
  targets (developer test `TestDevPythonCardsScan`). An `index.json` written
  by the earlier prototype compiler loads too.
- The rule compiler reads more Python rule shapes than before: nested call arguments
  with metavariables (`hashes.Hash(hashes.$ALG(...))`), dotted constant
  references (`hashes.$ALG`, `ssl.PROTOCOL_TLSv1`) matched against the
  fragment's constant references, with table pattern-insides as position
  kinds; pattern-insides that say where an object comes from
  (`$X = F(...)`, `with F(...) as $X:`, `$X: T = ...`,
  `def $F(..., $X: T, ...):`); taint rules whose sources are factory calls,
  matched as a call on an object from one of them (the local's latest
  assignment before the call decides, or the fragment's resolved receiver
  class); pattern-not-inside a call; import pattern-insides that give the
  callee its module (`from jose import jwt` + `jwt.encode(...)`);
  `"=~/re/"` string arguments; `a.$C.m(...)` callees; metavariable-pattern
  alternatives that are dotted names. What a rule loses on the way is
  recorded on its entries.
- Card format additions for Python cards (any language may use them): a call
  pattern takes `object: {type, from, via}` (the receiver is an object of a
  class: typed by the fragment, or a local assigned from one of the `from`
  calls; expanded at load into `call: T.m` and `receiver: {from}`
  alternatives), `inside` / `not_inside` (the call is, or is not, written in
  the argument list of a matching call of the same function), and
  `flows_to: {arg, to}` (the call's result is passed, inline or through a
  later local, as argument `arg` of a matching call).
- The cards matcher reads a Python fragment (`scan_metadata.ecosystem`
  `python`) in a Python mode: callees are dotted names compared exactly (a
  class instantiation `a.b.(C).<init>` is the call `a.b.C`, a `name_only`
  call has no class), arguments are read by position among the positional
  arguments or by keyword (card keys `0`, `salt`, `"2|salt"`), single-quoted
  literals read double-quoted, redundant parentheses are dropped, and names
  are qualified through the file's `imports`. Compiled entries take keyword
  arguments (`keyword`). Java fragments are matched as before. The shipped
  scan still refuses Python targets.
- More Python rule shapes compile (1,527 of 1,823 rules): `"$X"` string
  metavariables (the content binds `$X`, a regex on it reads the content),
  dict and list display arguments holding a focused metavariable
  (`lib.sign({"kind": $K, ...}, ...)`, `Token([$K, ...])`),
  object-flow sources made of a factory minus `pattern-not` calls, and
  sources that are `self` fields assigned from a class instantiation. A
  Python taint value is also a string literal written inside the argument
  (a dict or list display, a call's arguments), as OpenGrep's taint
  propagates through containers and calls.
- A Python rule constraint on a dict entry's value in a display argument
  (`cryptographic_parameters={..., "cryptographic_algorithm": $ALG, ...}`)
  compiles: the value of that key is matched, qualified through the file's
  imports for dotted names.
- Python cards match constants, declarations, casts and attribute stores. A
  constant reference, a declared type and a cast type are qualified through
  the file's `imports` and compared exactly with the card's name. A
  reference in a dict, list, tuple or set display is a table entry and is
  always reported, as a Java array or initializer entry is; one read as an
  `in` operand or element is reported like a comparison: only when the
  compared value can be the constant (`CRYPTO_FINDER_CARDS_PY_MEMBERSHIP=all`
  reports every one, for debugging). A new card kind,
  `store: {attribute, operator, receiver, value}`, matches an assignment to
  an attribute (`ctx.verify_mode = ssl.CERT_NONE`) and reports it at the
  assignment; `with` / `without` / `optional` apply to it.
- `--scanner cards` reads its cards from the ruleset it scans with: the
  index is compiled from the ruleset's Java rules and the cards come from its
  `cards/` directory (`rules.cards` files), for a `--rules-dir` and for a
  leased ruleset alike. `--cards-index` and `--cards-dir` only override them.
  A ruleset's `cards/` directory is never passed to OpenGrep as rules.
- `scan --scan-dependencies` resolves the Cargo dependencies of a Rust target and
  runs application reachability for them, online and with `--offline`, as for Go
  and JavaScript/TypeScript. This restores the Rust dependency scan 0.54.0 had:
  a Rust target no longer skips the dependency phase with `ecosystem_not_supported`.
  The pinned closure is read with `cargo metadata --format-version 1 --locked`
  (`cargo` on the `PATH`; `Cargo.lock` is read as it is and never rewritten) at the
  scan root or at the module roots below it. Only production dependencies are
  requested: dev-dependencies and build-dependencies, and what only they require,
  are left out (0.54.0 included them). Workspace members are the project itself,
  and the request names each crate `pkg:cargo/name@version` with its direct flag
  and its requirements. A target with a `Cargo.toml` and no `Cargo.lock` skips the
  dependency phase with reason `manifest_absent`; a path crate is the project's own code (its
  registry dependencies are requested), and a git crate is listed in `deps_skipped_list` with
  reason `unpinned` while its registry dependencies are requested. A crate locked at several versions is
  requested once, at the version a workspace member declares (else the highest); the
  others are listed with reason `other_version_requested`, and a crate only such a
  version requires with reason `under_other_version`. With `--offline`, cargo runs with
  `--offline` too and each crate is mined from Cargo's registry cache
  (`$CARGO_HOME/registry/src`) or the project's `vendor/`: run `cargo fetch` or
  `cargo vendor` first, or the resolution fails with `dependency_resolution_failed`.
- Graph fragments (`graph-fragment-1.24`, Java) mark `abstract` every method
  declared without a body (an interface method that is not `default` or
  `static`, an `abstract` method) and say so in
  `scan_metadata.abstract_methods`, so a consumer can tell an empty concrete
  method from an abstract one. `annotate` keeps the metadata of the fragment it
  reads, and `graphfrag.EncodeFragment` re-encodes the marks.
- The graph algorithm version is `graph-algo-36`, so consumers that check it
  mine Java graphs stored without the marks again.
- Graph fragments (`graph-fragment-1.20`) carry `call_anchors`: for each
  call, in the order the parser recorded them, its syntax node kind, its path
  from the containing function and the fluent chain it is a link of, which a
  scan picks and keys an asset's occurrence by. `annotate --scanner cards` without
  `--source` then gives every asset the scan's `occurrence_key`. Readers of
  older schemas ignore the new section.
- Graph fragments (`graph-fragment-1.21`) carry what a scan's crypto export
  reads from its call graph beyond the edges: every call has an anchor, which
  adds the call's target as the parser named it, its text, its argument
  expressions and their untraced provenance; each function has its
  `parameter_names` and `return_sources`; and `external_signatures` holds the
  signatures read for the methods outside the graph that its calls target.
  They add about a quarter to a Java fragment. The graph algorithm version is
  `graph-algo-33`, so graphs stored without them are mined again.
- Graph fragments (`graph-fragment-1.19`) carry, for a constant reference in a
  comparison (`==`, `!=`, `equals`, a `case` label), the operand it is compared
  with: the other side, or the `switch` subject, traced like a call argument.
  A 1.18 fragment still reads, without operands. Cached graphs move to
  `graph-algo-29`.
- Graph fragments (`graph-fragment-1.17`) list every reference a Java function
  makes to a qualified constant (`Owner.NAME`, `a.b.Owner.NAME`, or a name
  brought in by `import static`), with its position, its text and where it
  stands: a comparison, an `equals` call, a `case` label, a return, an
  assignment, an initializer, an array initializer or a call argument.
  `source_lines` also holds the lines these references stand on. A 1.16
  fragment still reads, without references.
- Graph fragments (`graph-fragment-1.18`) list the local variable and field
  declarations of Java functions (declared type, name, the whole declaration's
  position and the kind of its initializer: a call, a cast, `null`, a literal,
  something else or none) and every cast of a call, with the position of the
  call it wraps. Declarations of a primitive type, `var`, `String` or `Object`
  are left out. `source_lines` also holds the lines they stand on. A 1.17
  fragment still reads, without them. Cached graphs move to `graph-algo-28`.
- Graph fragments (`graph-fragment-1.16`) carry the end line of a call
  written over several lines, the text of every line a call site covers
  (`source_lines`), and supertypes named through wildcard imports settled
  against the types the scan knows. The cards detector reads a finding's
  matched text from the fragment and reports a multi-line call with its end
  line and all of its lines, as OpenGrep does.
- Go graph fragments (`graph-fragment-1.36`, Go graph algorithm `graph-algo-go-15`) gain three facts:
  - `go_blocks`: the extent of every function-body block.
  - The `go_values` kind `assign`: every assignment's names, operator and value.
  - An `EXPRESSION` return source for a function that returns a composite literal.
- Go cards use these facts to match as OpenGrep does:
  - A producer `pattern-inside` (`$B, $E := blk.NewCipher(..) ... sink($B)`) holds in the rest of its block and in nested blocks, also after a reassignment in the same block, and never in a sibling `case` or `else`.
  - Object-flow taint follows a local copied from another (`u := t`), a struct field that a composite literal fills (`h.Thing.Seal()`), and an object that a function of the same file returns as a composite literal.
  - A `1.34` Go fragment still loads and matches as before.
- Go cards: a taint source written as a call of no arguments whose callee a `metavariable-regex` names (`$FUNC()` with `^(?<package>elliptic)\.P(?<curve>224|256|384|521)$`) now compiles and matches as OpenGrep `--taint-intrafile` reports it. It matches the call written in any argument of the sink, through a local, through a parameter that a caller in the same file fills, and through a call it is passed to. The regex's named groups fill the metadata (`algorithmName: ECDSA-P$curve`). Before, such rules were skipped.
- Go cards: taint rules whose sources are objects now compile and match, as OpenGrep `--taint-intrafile` reports them. A source can be a factory call (`blowfish.NewCipher(...)`), a typed metavariable (`($K : *otr.PrivateKey)`), a composite literal (`&acme.Client{...}`) or a `var` declaration, alone or after an import clause that names its package. The sink's receiver holds the object through a local, a chained call, a call it flows through, or a parameter that a caller in the same file fills. `pattern-propagators` are left out and recorded as a dropped clause. A rule with `pattern-sanitizers` is still skipped. Not yet followed: a local copied from another local (`u := t`), a struct field, and what a function of the same file returns as a composite literal.
- Go cards: a rule that says where a sink's argument or receiver comes from with a `pattern-inside` assignment (`$BLOCK, $ERR := $PKG.NewCipher($KEY) ... cipher.NewCBCEncrypter($BLOCK, ...)`, also `$V = call` or `var $V = call`) now compiles and matches as OpenGrep does: some earlier assignment of the variable in the same function comes from that call, even when the variable is reassigned later. The import idiom that binds `$PKG` to a package, whether or not the file aliases it, qualifies the call. Before, such rules were skipped, and so was a rule whose producer sits in a branch while its import clause is outside it.
- Go cards: rules written as a composite literal (`tls.Config{..., MinVersion: $V, ...}`, `&T{...}`), a `new(T)` or a field store (`$C.CipherSuites = $V`, typed or not) now match, at the spans OpenGrep reports. A store rule written inside an import clause matches only in files that import that path.
- Go graph fragments list `constant_refs`: every value read through an import
  outside a call (`crypto/tls.VersionTLS13`), with its position kind and, in a
  comparison or `case`, the compared operand.
- Go graph fragments list `declarations`: every `var` of an imported type
  (`var p dsa.Parameters`), with the type written through its import path.
- Go graph fragments carry the call data (`call_anchors`, `rebind_lines`), so
  `annotate` re-annotates a stored Go graph without its source.
- `scan` detects cryptography in Go, as in Java and Python. With
  `--scan-dependencies` a Go project's closure is read from its `go.mod`
  (a `go.mod` older than Go 1.17 warns that it may be partial), and
  `--offline` mines each dependency from the module cache.
- Go scans type calls from the standard library and from the modules every
  `go.mod` below the scan root requires (after `replace`) that the module
  cache holds, so a call such as `base64.StdEncoding.Strict()` names its method.
- `scan --scanner cards` builds the target's call graph once: the cards
  detector and `--export-graph-fragment` share it, so a mining scan parses
  and type-indexes the source a single time (about half the wall time).
- `scan --type-jars <jar>:<jar>...` indexes compiled dependency JARs for Java
  type resolution only, so calls into those dependencies carry exact targets
  without a build tool or a dependency scan.
- Inside a Java branch guarded by `v == X`, `X.equals(v)`, `v.equals(X)` (also
  as one `&&` condition) or `case X` of `switch (v)`, a call argument `v` is
  known to be `X`: `Mac.getInstance(alg)` under `case "HmacSHA256":` now
  reports HMAC-SHA256 instead of a dynamically selected Mac. A `case` group
  that can be entered by falling through, a label with several values,
  `default`, `equalsIgnoreCase`, a field, and a branch that writes `v` are not
  refined. Cached graphs move to `graph-algo-30`.
- `scan` of a target whose sources are only in languages this version does
  not detect cryptography in (C, C++, C#, Go, JavaScript, TypeScript, Python,
  Ruby, Rust: every one but Java) fails with the new failure code
  `language_not_supported` (stage `scan`, exit code 1, `details.languages`
  names them) instead of writing an empty report. A Java target with sources
  in those languages is scanned for its Java: a warning names the others,
  and the completed `detection` progress event carries them in
  `unsupported_languages`.
- JavaScript and TypeScript `mode: taint` rules are now matched: a sink reports when a value a source matches is passed to it, directly or through a parameter of a function in the same file. Taint rules with sanitizers or propagators are still skipped.
- `scan --scan-dependencies` resolves the npm dependencies of a JavaScript or
  TypeScript target and runs application reachability for them, online and with
  `--offline`, as for Python and Go. The pinned closure is read from the lock file
  at the scan root or at the module roots below it (`npm-shrinkwrap.json`,
  `package-lock.json` of lockfile version 2 or 3, `pnpm-lock.yaml`, `yarn.lock`;
  the first present decides), without running or downloading anything: dev-only
  packages are left out, workspace members are the project itself, and the request
  names each package as `pkg:npm/name@version` (scoped: `pkg:npm/%40scope/name@version`)
  with its direct flag and its requirements. A target with no lock file skips the
  dependency phase with reason `manifest_absent`; a package pinned to a git, tarball
  or path source is listed in `deps_skipped_list` with reason `unpinned`.
  A package the lock holds at several versions is requested once, at the version the project
  loads (top-level `node_modules`, else declared directly, else most depended on, else the highest
  semver; across the locks of a monorepo, an installed version, else the highest semver); the others are listed in `deps_skipped_list` with reason `other_version_requested`, and a package only such a version requires (nothing requested leads to it) with reason `under_other_version`, rather than being served as unreachable.
  An npm 6 lock (lockfileVersion 1) skips its own module root with a warning, and the other roots
  resolve; when every lock is version 1, the npm dependencies are skipped with reason
  `unsupported_lockfile` (a new `--progress` skip reason) and the scan and its other ecosystems go on. With `--offline`, each
  dependency is mined from its package under the project's `node_modules` (npm, yarn and
  pnpm layouts), and one that is not installed is reported with reason `no_reachability_data`.
- `scan --scan-dependencies --offline` decides dependency reachability without
  the SCANOSS API. Crypto Finder mines each pinned dependency itself, from the
  `-sources.jar` Maven or Gradle keeps beside its compiled JAR (Maven fetches
  a missing one), the way the SCANOSS miner mines it, caches the result in
  `~/.scanoss/crypto-finder/cache/mined` (`--offline-cache-dir`), and runs the
  reachability code the API runs. A later scan reads the cache; a new ruleset
  re-checks the cached graphs without their sources. `--offline-memory-mb`
  (default 10240) is the scan's soft memory limit; half of it bounds the
  dependencies mined at once. A dependency without a sources JAR is reported
  as one without data. On the PoC projects (36 and 132 dependencies) the
  first offline scan takes 42 s and 121 s, a later one 12 s and 26 s; the
  local dependency scan of 0.53.1 took 66 s and 254 s.
- Python graph fragments list the assignments to an attribute of an object
  (`attribute_stores`: `ctx.verify_mode = ssl.CERT_NONE`, `ctx.options |=
  ssl.OP_NO_TLSv1`) with the receiver, the attribute, the operator and the
  value traced as a call argument is. A Python local or module name written
  more than once carries the string literals it may hold (`may_values`,
  exhaustive when every write is one), as Java's do. Python graphs move to
  `graph-algo-py-24`; Java fragments are unchanged.
- A Python graph traces a variable to the value its branch fixes: inside the
  body of `if alg == "HS256":` (also as an `and` conjunct), of
  `if alg in ("HS384", "HS512"):` and of `case "HS256":` /
  `case "blake2b" | "blake2s":` of `match alg:`, a call's argument `alg` (and
  an operand compared with a constant) is that literal, or one of those
  literals; a dotted constant (`hashes.SHA256`, compared with `==` or `is`)
  is read the same way. An else branch, a negated or `or` condition and a
  body that binds the variable again refine nothing. Python graphs move to
  `graph-algo-py-28`.
- A Python constant compared with a field of the object
  (`self.mode == ssl.CERT_REQUIRED`, `cls.mode`, also in an `in` test or as a
  `match` subject) is reported when the class assigns that constant to the
  field: the compared operand carries the fixed values the class body
  (`mode = X`) and its methods (`self.mode = X`) write, so a field set to
  one constant by one method and to another by a second can be either. A
  field the class never assigns a fixed value, and a field of another
  object, stay unresolved. Python graphs move to `graph-algo-py-31`.
- Python graph fragments list the constants the code references outside a
  call (`constant_refs`): attribute chains rooted in an import
  (`ssl.PROTOCOL_TLSv1_1`, `hashes.SHA256`), from-imported names used as
  values and dotted `case` patterns, with their position (`compare`, `in`,
  `case`, `return`, `assign`, `init`, `array`, `dict`, `arg`, `other`), the
  operand a comparison, membership test or `match` compares them with, and a
  dict entry's key. A module or class body with such references and no call
  gets its `<module>` / `<clinit>` function. Python graphs move to
  `graph-algo-py-23`; Java fragments are unchanged.
- Python graph fragments list annotated assignments as `declarations` and
  `typing.cast(T, f(..))` as `casts`, and mark abstract methods
  (`@abstractmethod`, stubs of a `Protocol` class, bodies that only raise
  `NotImplementedError`) with `scan_metadata.abstract_methods` set, so the
  stitch's concrete-override rule (graph-fragment-1.24) applies to Python: a
  route only through an override of a method with a body is served
  `unknown` unless the receiver's type picks it. Python graphs move to
  `graph-algo-py-25`; Java fragments are unchanged.
- The Python dependency resolver reads a project's pinned closure from its
  files, never by running pip or Python: uv.lock, poetry.lock and
  Pipfile.lock (through scanoss.go's resolver, with their requirement
  edges); pdm.lock; pylock.toml (PEP 751); requirements files where every
  requirement is pinned with `==` (pip freeze, pip-compile with or without
  hashes, its `# via` annotations giving the edges); an installed
  environment (.venv, venv, VIRTUAL_ENV: each dist-info's METADATA and
  RECORD); or, with none of those, the requirements pyproject.toml, Pipfile and requirements files
  declare (an `==` pin is a dependency, any other is unpinned and has no
  closure). Every environment marker branch and every extra is in the
  closure; each dependency keeps its markers and extras for display.
  Development dependencies are left out. `scan` does not use it yet.
- A Python graph resolves a dispatch table read whose key is known:
  `{"HS256": hashlib.sha256, "HS512": hashlib.sha512}[alg]`, or the same
  through a name bound once to the dict display (`TABLE["HS512"]`,
  `TABLE[alg]`), traces to the value of the entry the key selects when the
  key is a literal or resolves to literals (an assigned constant, the values
  a variable may hold, the value a branch fixes). The cards scanner then
  reads the argument as that value: `hmac.new(key, msg, TABLE["HS512"])` is
  HMAC-SHA-512. A key that does not resolve, a table with a `**spread`, a
  computed key or written items resolve nothing. Python graphs move to
  `graph-algo-py-30`.
- Python graph fragments carry the call data a source-free
  `annotate --scanner cards` rebuilds the call graph from (call anchors with
  target, text, arguments and argument provenance, parameter names, return
  provenance; graph-fragment-1.21) and `rebind_lines` (1.23), as Java
  fragments do. The rebuilt graph of a Python fragment now names the
  parameters of a function none of whose parameters is annotated. Python
  graphs move to `graph-algo-py-26`; Java fragments are unchanged.
- A source-free annotate rebuilds a call from its own edge when the call has
  two edges at one site (a Python instantiation or a call through a
  re-export also has an edge to the declaration): the call keeps its
  receiver and assigned variables and its end line, and an exact edge that
  records no argument count no longer leaves the call without them.
- Python graph fragments carry `exports`: each public dotted name of the
  component that names a declaration made elsewhere in it, mapped to that
  declaration (a function key, or a class as `pkg.(Type)`). Re-exports
  (`from .api_jwt import encode`, absolute or aliased, through packages),
  star imports (by `__all__`, else every name without an underscore),
  `__all__` (which makes an underscore name public) and module-level aliases
  of a function, a method or a bound method of a module-level instance
  (`encode = _jwt_global_obj.encode`) give such names: pyjwt's `jwt.encode`
  maps to `jwt.api_jwt.(PyJWT).encode`, `jwt.PyJWT` to `jwt.api_jwt.(PyJWT)`.
  A package's own binding of a name shadows its submodule of that name
  (`github.GithubException` is the class `from github.GithubException import
  GithubException` binds). Optional section, no schema bump; Python graphs
  carry `graph-algo-py-21`.
- Python graph fragments carry `imports`: for each scanned file, the bindings
  of its import statements in source order (`module`, the `name` a
  from-import takes, the `alias`, `local` for an import inside a function or
  class body), relative modules resolved against the file's package and the
  project's own modules named as its function keys are. A rule that names an
  import, or reads an argument through an import alias, can be matched on a
  stored fragment without the source. Optional section, no schema bump;
  Python graphs carry `graph-algo-py-19`.
- Python graph fragments record a keyword argument with its keyword:
  `jwt.encode(p, k, algorithm="HS256")` exports its third argument as
  `keyword: "algorithm"`, `argument_expression: "\"HS256\""` at its place in
  the call, instead of the text `algorithm="HS256"`. Its type is the callee
  parameter it names, and its value resolves as a positional argument's does.
  A rule's `param[i|name]` condition reads the positional argument at `i`,
  else the keyword argument `name`; a keyword argument is no longer read by
  its place in the call. A keyword argument whose value spans lines is
  recorded the same way, and key-length and related-material reading of
  Python keyword arguments now accept one. Python graphs carry
  `graph-algo-py-22`.
- A Python name bound once to a list or tuple of string and integer literals
  (`algs = ["HS256"]`) traces to that display, so a card or the compiled
  index reads `jws.verify(t, k, algorithms=algs)` as written with the list in
  place: the named HMAC rule reports it, the dynamic one does not. A list the
  function changes or uses other than as a call argument, and a module list,
  stay without a value.
- A Python graph traces a local or module name bound once to a dotted
  constant (`variant = Type.ID`, `ALG = kenums.CryptographicAlgorithm.AES`)
  to that constant, as it traced one bound to an integer or a string
  literal: the argument's `resolved_value` is the name as written, and a
  str enum member folds into its string. A taint pattern then reads it as
  OpenGrep's taint does: `hash_secret_raw(.., variant)` after
  `variant = Type.ID` is Argon2id. A pattern on the argument's text still
  reads the local's name. Python graphs move to `graph-algo-py-32`.
- A Python graph traces an argument to the parameter it reads in a method
  and for a keyword-only parameter too: a method's parameters count from the
  one after `self` / `cls`, as a caller writes them (`self.digest("sha224",
  data)` fills `name` of `def digest(self, name, data)` at position 0), and
  a keyword-only parameter has no position (`parameter_index` -1), so it is
  read by its name. Before, only a plain function's positional parameters
  were traced. Python graphs move to `graph-algo-py-29`.
- The Python cards matcher follows an object into a function of the same
  file: a receiver that is a parameter has the origins of the arguments its
  same-file callers pass (a call written in place, a local of the caller, or
  a parameter of the caller in turn, up to four callers), as same-file
  parameter literals already were. `def sign_with(acct, t):
  acct.sign_message(t)` called as `sign_with(Account.from_key(k), t)` reports
  the signature. A parameter the body rebinds before the use, and a caller in
  another file, give none.
- Python dependency findings now carry reachability verdicts (reachable,
  unreachable, or `unknown` with a reason), online and with `--offline`. The
  hidden `--python-reachability` flag, the `python_reachability` request field
  and the `python_reachability_not_validated` reason are gone: there is no
  switch. A server receiving the old field ignores it.
- Python fragments list the bindings of each local a function binds more
  than once with a call among the values (`local_bindings`), and the cards
  matcher follows only the assignment of a local that reaches its use:
  `e = EVP.Cipher("aes_128_cbc", ..); e.update(x); e = EVP.Cipher("bf_cbc",
  ..); e.update(y)` gives each update its own cipher, an assignment in a
  branch adds its value to the earlier one, and a rebinding that is no call
  (`k = other`) ends the flow. Python graphs move to `graph-algo-py-35`.
- `scan` detects cryptography in Python targets (a target without Java; a
  target with Java is scanned for its Java as before), with the ruleset's
  Python rules and cards. `--scan-dependencies` on a Python target resolves
  its pinned closure (locks, pinned requirements, installed environment) and
  asks the API with `pkg:pypi` purls; `--offline` mines each dependency from
  its installed distribution (the project's `.venv`, `venv`, `VIRTUAL_ENV`,
  and `--offline-python-packages`). An unpinned requirement is listed in
  `deps_skipped_list` with reason `unpinned`. Python findings' `dependency_info`
  carries the dependency's `markers` and `extras` when it has any.
- Python graph fragments now carry `supertypes`: every class a component
  declares, keyed `<module>.<Class>`, with its bases resolved through the
  enclosing class bodies, the module, its imports (`from jwt.algorithms import
  Algorithm`, `import abc` then `abc.ABC`) and the builtins
  (`builtins.ValueError`; `object` is left out). The stitch builds the
  cross-component class hierarchy from them, as it does for Java. Python graphs
  carry `graph-algo-py-3`.
- A Python table read whose key is not known carries the values it may
  hold when the function itself writes or binds the table: after
  `names = {"a": "sha256", "b": "sha512"}`, `hashlib.new(names[alg])` is
  reported with the SHA-2 literals a taint pattern reads, next to the
  dynamic finding, as OpenGrep's taint reports it; so is a local bound to
  the read (`name = names[alg]` then `hashlib.new(name)`). A module-level
  table read with an unknown key stays dynamic. Python graphs move to
  `graph-algo-py-33`.
- Python fragments list every name of a tuple or list pattern assigned a
  call with the element it holds (`pub, priv = rsa.newkeys(..)`: priv is
  element 1, in `local_bindings`), and a card's `from: {call: rsa.newkeys,
  element: 1}` ties `priv.save_pkcs1()` to the call. A card without
  `element` does not read an element as the call's value.
- **C# call chains start at ASP.NET Core entry points** (`github.com/scanoss/reach` v0.35.0,
  `graph-algo-cs-2`). A controller action, a routing attribute, a view component's `Invoke`, a minimal-API
  method group and a hosted service's `ExecuteAsync`/`StartAsync` are `framework_entry` roots, where a chain
  started at `no_callers` or read `unreachable`. A call on a field, property or primary-constructor parameter
  now reaches the service behind it, and a project's implicit usings are read from its `.csproj`. Stored C#
  graphs of `graph-algo-cs-1` are rebuilt.
- `scan` detects cryptography in Ruby (`.rb`): its sources are matched against the ruleset's
  `ruby` cards over the Ruby call graph. A target holding only Ruby no longer fails with
  `language_not_supported`, and `CRYPTO_FINDER_CARDS_RUBY` is no longer needed. Ruby test files
  (`*_test.rb` and the RSpec `*_spec.rb`) are scanned only with `--include-tests`.
  `--scan-dependencies` resolves a project's gems from `Gemfile.lock`.
- A Ruby project's gems are resolved from its `Gemfile.lock`, at the scan root
  or in the modules below it, and asked for over application reachability. A
  project with no lock skips the phase with reason `manifest_absent`.
- `scan` detects cryptography in JavaScript and TypeScript (`.js`, `.mjs`, `.cjs`,
  `.jsx`, `.ts`, `.mts`, `.cts`, `.tsx`): both are matched against the ruleset's
  `javascript` cards over one call graph, in the `node` ecosystem. A target holding
  only JavaScript or TypeScript no longer fails with `language_not_supported`.
  A JavaScript or TypeScript target is never resolved as a Java project, even
  beside a `pom.xml`.
- `scan` detects cryptography in Rust (`.rs`): its sources are matched against the ruleset's
  `rust` cards over the Rust call graph. A target holding only Rust no longer fails with
  `language_not_supported`, and `CRYPTO_FINDER_CARDS_RUST` is no longer needed.
  Rust test code (the `tests/` directory, `tests.rs`, `*_test.rs` and inline `#[cfg(test)]`
  modules) is scanned only with `--include-tests`, as for the other languages; releases up to
  0.54.0 reported inline test modules and test files by default. Calls inside macro arguments
  are detected, which releases up to 0.54.0 missed. `--scan-dependencies` does not resolve Cargo
  crates: a Rust target reports the dependency phase skipped with reason `ecosystem_not_supported`.
- Graph fragments (`graph-fragment-1.25`, Java) carry `service_providers`: the
  classes a component registers for `java.util.ServiceLoader` in
  `META-INF/services/<service type>`, keyed by the service type. Project
  reachability (`--scan-dependencies`, online through `pkg/appreach` and
  `--offline`) dispatches a call on a service type to the registered
  implementations present in the dependency closure, so a finding behind a
  registered plugin (an Apache Tika parser in tika-parsers, reached from
  tika-core's `Parser.parse`) is no longer a false `unreachable`: it is
  `unknown` (`ambiguous_dispatch`) when several implementations are
  candidates, `reachable` when one is. The project's own registrations travel
  in the request's call sites. `graphfrag.StitchOptions.ServiceProviderDispatch`
  enables it for other stitch callers.
- `--offline` extracts the `META-INF/services` files of a dependency's sources
  JAR along with its `.java` files.
- The graph algorithm version is `graph-algo-39`: stored Java graphs of
  components that register service providers must be mined again to carry
  them.
- `graphfrag.StitchOptions.ClosureTargets`: a component's typed external
  calls that its dependency closure leaves without a target resolve against
  every other component of the stitched closure, as a Java runtime
  classpath holds them all (a Maven tree omits an edge whose artifact
  appears elsewhere). Declared dependencies are tried first and name-only
  calls never widen. Off by default, and off in application reachability.
- The stitch joins a Python client's call spelled with a dependency's public
  names through the dependency's `exports`: `jwt.encode(..)` reaches
  `jwt.api_jwt.(PyJWT).encode`, `requests.Session(..)` the `__init__` of
  `requests.sessions.Session`, and `urllib3.Retry` methods those of
  `urllib3.util.retry.Retry` (inherited ones through the class hierarchy).
  A Python class's instantiation at its own path joins its `__init__`.
  These calls read unreachable before. Java stitching is unchanged.
- The stitch's selector value walk reads Python keyword arguments: a value a
  component passes a dependency's parameter by keyword (`sign(p, k,
  alg="RS256")`, wherever the keyword is written) reaches the selector the
  dependency hands that parameter to, a keyword argument of another name is
  no longer read by its place in the call, and a keyword-only parameter
  (`parameter_index` -1) takes the value passed under its name. A rule whose
  `parameterCondition` names the selector with a keyword alternative
  (`param[2|algorithm]`) then specializes the dependency's generic finding
  over the closure, as it does for a positional argument. Calls without
  keywords (Java) resolve as before.
### Changed
- **Breaking:** the dependency reachability request goes to
  `POST /v3/cryptography/reachability/application`, which replaces
  `POST /v3/cryptography/reachability/project`. The endpoint is named after the
  subject of the analysis, the application, as `/component` and `/dep-tree` are.
  Request and response bodies are unchanged. The Go package `pkg/projectreach`
  is now `pkg/appreach`, and the `api` client and `engine` types named
  `Project*` are `Application*`. Flags and output are unchanged.
- `scan --scan-dependencies` has one pipeline: it resolves the Java (Maven,
  Gradle) project's pinned dependency closure to compiled JARs only (no
  dependency source is downloaded or scanned), builds the project's call
  graph once with those JARs as type-only packages, and asks the SCANOSS API
  in one request to `POST /v3/cryptography/reachability/application` for every
  finding of those dependencies and whether the project reaches it. The
  request carries the scan's conditioned rules, so the API specializes a
  dependency's generic finding by the values another dependency passes it.
  The report and the CycloneDX output keep their shape (a dependency finding
  carries `dependency_info` and no rule `purl`, and the `occurrence_key` the
  API serves for it); `--export-callgraph` carries the API's verdict in
  `finding_graphs[].reachability`, an unknown verdict's reason in
  `unresolved_reason`, and up to `--dependency-reachability-max-chains`
  (default 1) call chains per dependency finding. The scan needs the SCANOSS
  API (`--api-url`, `--api-key`).
- A target without a Java build manifest skips the dependency phase:
  `--progress` reports `dependencies` `skipped` with reason
  `ecosystem_not_supported` (and the ecosystem) when it declares Go, Python,
  Rust or Node dependencies, `manifest_absent` otherwise.
- A completed `dependencies` progress event counts as `deps_scanned` the
  dependencies the API answered for, as `deps_skipped` (with
  `deps_skipped_list`, reason `no_reachability_data`) those it holds no data
  for, and adds `dep_findings_reachable`, `dep_findings_unknown`,
  `dep_findings_unreachable`, `request_bytes`, `response_bytes`,
  `request_call_site_count`, `request_function_count`,
  `reachability_info_code` and `reachability_info_message`.
- The dependency reachability stitch (`pkg/appreach`, run by the SCANOSS
  API's `POST /v3/cryptography/reachability/application` and by
  `scan --scan-dependencies --offline`) no longer keeps a record of every call
  edge it refuses to traverse, only that it refused one, which is all its
  verdicts read: on a 131-dependency closure about a million records, 1 GB of
  live memory and 3 GB allocated per request. Responses are unchanged.
  `pkg/graphfrag.StitchOptions.SuppressedSummaryOnly` selects this.
- The stitch resolves inherited call targets once per target and sorts
  without building component strings: the stitch for an internal Java test
  project takes about a quarter less time. Where a call resolves to several inherited
  overloads, they are now listed in a fixed order instead of the order a map
  happened to yield.
- A decoded dependency graph (`pkg/graphfrag.ToFragment`) keeps one copy of
  each string it repeats and sizes its lists exactly: the 131 graphs of an
  internal Java test project's closure take 1.9 GB instead of 2.4 GB, in the SCANOSS API's
  component cache and in an offline scan.
- The verdicts of a `--scan-dependencies` scan are computed by one Go package,
  `pkg/appreach`, which the SCANOSS API runs for
  `POST /v3/cryptography/reachability/application` and which crypto-finder can run
  in process. It holds the request validation, the stitch policy, the
  verdicts and reasons, the conditioned expansion and the response, plus the
  post-quantum classification of served findings (`pkg/pqc`).
- The post-quantum dataset is now crypto-pqc-dataset 1.3.0 (was 1.1.0), so
  `pqc` blocks in scan output carry `dataset_version` 1.3.0. Its
  classifications are those of 1.2.2 (1.3.0 adds a migration priority API and
  changes no data); a finding the SCANOSS API classified with an older dataset
  is classified again with 1.3.0.
- C graphs move to `graph-algo-c-2`: a function used as a value (a callback
  argument, a struct field or a handler table) now has a caller, so crypto
  reached only through a function pointer no longer reads `unreachable`.
  Stored C graphs will be mined again. Requires reach v0.21.0.
- C and C++ graph fragments list each file's `#include` directives in `imports`
  (the header as `module`, with the directive's text and span).
- C and C++ graphs have their own graph algorithm ids, `graph-algo-c-1` and
  `graph-algo-cpp-1`, instead of sharing Java's. Stored C and C++ fragments
  stamped with the shared id are stale and re-generate; other ids are unchanged.
- C graph fragments list the `#include` directives written inside a function
  body too (marked `local`), each function's local declarations and its
  assignments to a field of an object (`attribute_stores`), with the lines of
  all of them in `source_lines`. Needs reach `feat/c-scope-facts`.
- C and C++ graph fragments are `graph-fragment-1.37`. A C function that a
  preprocessor conditional splits mid-statement (an `#ifdef` around one
  `else if` arm) keeps its calls past the conditional, and a function a macro
  declares (`PHP_FUNCTION(name) { ... }`, `ZEND_METHOD(Cls, name) { ... }`)
  keeps its calls.
- C and C++ graph fragments list each file's string literals (`strings`, by
  file: the literal as written and its span, each piece of a concatenation
  on its own, literals over 256 bytes left out), with their lines in
  `source_lines`. Needs reach `feat/c-strings`.
- C and C++ graph fragments list each function's parameter names, and a C
  taint rule follows a parameter to the calls of its function written in the
  same file, as OpenGrep's `--taint-intrafile` does (locals and callers
  together, four deep).
- The cards detector reports a constant written in a comparison (`==`, `!=`,
  `equals`) or a `case` label only when the value compared with it can be that
  constant: a value the variable is assigned, or one a caller in the same file
  passes for the parameter. A comparison against a value that cannot be
  resolved is no longer reported (OpenGrep reports every such constant).
  Fragments older than `graph-fragment-1.19` keep reporting every one.
  `CRYPTO_FINDER_CARDS_CONSTANT_COMPARISONS=all` restores reporting every one,
  `=off` reports none.
- The cards scanner reads a language's cards from `cards/<language>/` of a
  ruleset (Java: `cards/java/`, as releases ship them); a `cards/` with no
  language directory still holds Java cards, and the cards of other
  languages are never loaded into a Java scan. A Python cards scan (cards of
  `cards/python/`, no compiled index: the rule compiler reads Java rules
  only) runs from the developer test `TestDevPythonCardsScan`; the shipped
  scan still refuses Python targets.
- A scan whose rules are all local files (`--no-remote-rules` with `--rules`
  or `--rules-dir`) keeps what it parsed from each v3 card file in memo files
  under `~/.scanoss/crypto-finder/cache/` (`cards-rules.memo`, and one
  `cards-match-<language>.memo` per language scanned), and later scans by the
  same binary reuse them instead of parsing the ruleset again. Every check and
  detection reads the same data as before; a card file whose content changed
  is parsed again, and a memo written by another build is ignored. A remote
  (leased) ruleset is never written to the memo. On standard library
  fixtures, a small scan takes 0.7 to 0.8 CPU-s instead of
  2.7 to 3.1 for Go, Java and Python, and 1.6 to 2.0 instead of 4.5 to 5.0
  for Rust and JavaScript, with identical findings and call graph.
- A scan with a v3 cards ruleset parses each card file once instead of once per
  pass over the rules (rule filter, parameter condition validation, crypto
  metadata, entry-point synthesis). On a small target, where reading the
  ruleset dominated, a scan takes about a third of the time: a Go standard
  library fixture goes from 3.6 s to 1.2 s and 4.9 to
  1.9 CPU-s, with identical findings and call graph.
- A scan with a v3 cards ruleset reads each card file once instead of once per
  pass over the rules; a later pass reads a file again only when its size or
  modification time changed. On Go and Python standard
  library fixtures this saves about 0.12 CPU-s per scan, with identical
  findings and call graph.
- The cards engine compiles and matches the C++ rule shapes (C++ scanning is
  still gated by `CRYPTO_FINDER_CARDS_C=1`): qualified names (through
  `using` directives too) and templates, member calls, constructions
  (`T $X(...);`, `T $X;`, `T $X = ...;`, `new T(...)`, `T{...}`), typed
  metavariables `(T $X)`, function contexts with typed parameters,
  initializer lists, and `pattern-regex` / `pattern-not-regex` searched in the
  calls, constructions and string literals they can match in. A rule outside
  these shapes is skipped whole, with a precise reason. A C++ scan also
  matches the C rules that name C++ (`languages: [c, cpp]`), as OpenGrep runs
  them on C++ files.
- C++ graph fragments carry each function's parameters as written
  (`written_parameters`). The C++ graph algorithm id moves to
  `graph-algo-cpp-3` with reach v0.30.0, which records construction sites,
  using directives, local declarations and calls of calls: stored C++ graphs
  are mined again.
- `ToFindingsEnvelope`, `FindingsEnvelope`, `FindingFile`, `FindingAsset` and `FindingsSchemaVersion` moved from `pkg/graphfrag` to `pkg/appreach` (which already re-exported them); `pkg/graphfrag` gains `DependencyClosure` and `BuildDependencyInfo`. The findings.json envelope it renders is unchanged.
- Graph fragments (`graph-fragment-1.22`) write once what they repeated: the
  argument provenance of a call to several targets goes on one of its edges,
  a source location in its function's file leaves the file out, and a
  function or an external call leaves out the names its key gives.
  `scan_metadata` says which (`shared_entry_calls`, `implicit_source_files`,
  `derived_function_names`, `derived_target_names`). `pkg/graphfrag`
  restores them (`GraphFragmentExport.RestoreElided`, which `ToFragment` and
  `DecodeFragment` run), so readers built on this version see the same graph;
  a reader of a decoded document's sections calls it first. An older reader
  must not be given a 1.22 fragment. The call data added in 1.21 (anchored
  calls, parameter names, return provenance, external signatures) is written
  for Java only, the one language `annotate --scanner cards` re-annotates
  without source. Over 162 Maven components the stored graph is 36% smaller
  raw, 24% smaller gzipped and 14% smaller with zstd; a Go and a Python
  fragment are about 25% smaller raw and gzipped. The graph algorithm version
  is unchanged: 1.21 fragments still read as before.
- A Go call on an untyped receiver is now `name_only` rather than `exact`, so
  what it reaches reads `unknown` instead of `unreachable`.
- The graph algorithm version is `graph-algo-32`: graphs stored before
  `graph-fragment-1.20` have no call anchors, so a source-free cards
  re-annotation of them would give other occurrence keys; consumers that
  check the version mine them again.
- A graph fragment's `scan_metadata.graph_algo_version` is now the graph
  algorithm id of its ecosystem. Python graphs carry `graph-algo-py-1`; Java
  and every other ecosystem keep `graph-algo-37`, so stored Java graphs stay
  current. A consumer that checks a stored graph compares it with the id of
  the graph's ecosystem (`graphfrag.GraphAlgoVersionFor`,
  `graphfrag.GraphAlgoVersionForPurl`); a fragment without an ecosystem is
  read as Java.
- Graph fragments are `graph-fragment-1.39`. A Java function carries
  `constructs`, the one class every `return` of it builds with a plain
  `new T(...)`, as `package.(Type)` (`"org.acme.liba.(Standard)"`); it is left
  out when a return yields anything else (a call result, a field, an
  anonymous class, another class, an expression the parser cannot read). A
  call site of an application reachability request may carry
  `receiver_producer`, the dependency function whose result its receiver
  holds; a stored fragment never carries it. A `graph-fragment-1.38` fragment
  still loads, without `constructs`.
- The Java graph algorithm id is `graph-algo-40`: stored Java dependency
  fragments must be mined again for a call on a dependency factory's result
  to reach only the class the factory builds. Other ecosystems keep their ids.
- A scan that finds cryptography builds the project's call graph once. The
  occurrence keys of the findings used to parse the whole project a second
  time, without type resolution, to find the function around each finding;
  they now take it from the graph the cards scan already built. Findings,
  occurrence keys and exported call graphs are byte-identical; a default scan
  of a 1,100-file Go project goes from 10.3 s and 43 CPU-s to 8.0 s and 27 CPU-s.
- A pre-release tag (`v1.0.0-rc.1`) publishes only the versioned
  `ghcr.io/scanoss/crypto-finder` images (`1.0.0-rc.1`, `1.0.0-rc.1-deps`) and
  never moves `latest` or `latest-deps`. Its GitHub release is published as a
  pre-release, never as the latest release.
- A Python fragment no longer lists `self.f = g(..)` (or `cls.f`) as an
  attribute store: the call's `assigned_var` already names the field, and
  the store repeated the call's text and provenance for most fields of a
  class (PyGithub: 3,847 stores, 1,046 KB -> 1,979, 374 KB). Python graphs move
  to `graph-algo-py-27`.
- The Python cards matcher reads a name whose value the graph knows for
  certain as that value, as it already read a resolved dispatch table read:
  a local or module name bound once to a literal or a constant
  (`alg = "sha384"`, `variant = Type.ID`), bound to a resolved table read,
  or fixed by a branch. `hmac.new(key, msg, digestmod=alg)` after
  `alg = "sha384"` is HMAC-SHA-384 instead of the unnamed finding, and a
  name that may hold one of a few values and nothing else (every write a
  string literal, or `if alg in ("sha256", "sha384"):`) is reported with
  each of them. A parameter, and a name written after its binding, stay as written.
- Python application reachability no longer reads a finding `unknown` because
  of an untyped call whose only candidates are methods of classes nothing the
  project reaches instantiates, calls through or hands around (`.close()`,
  `.sign()` matched every installed method of that name). Such a finding is
  `unreachable`. Classes of a dependency the project never imports (a plugin
  loaded by name) are kept.
- A JavaScript or TypeScript package's graph fragment now lists in `exports` each key a caller spells through the
  package's specifier (`acme.sign`, `@acme/sign.sign`) mapped to the function the package declares
  (`graph-algo-node-7`, no schema bump), so an application's `require("acme")` call stitches into the package's mined
  graph. With reach's node-7 graphs, two functions with the same name in one module no longer share a key, and calls
  through local aliases of the WebCrypto object, project re-exports of `node:crypto`, functions nested in class
  methods, default parameter values, `this` fields and `||` / `??` fallbacks are found.
- Requires reach v0.18.0. JavaScript and TypeScript graphs move to `graph-algo-node-8` (stored Node graphs are
  rebuilt). More crypto calls are found: on a variable captured from an enclosing function (`const ecdh =
  createECDH(c); return () => ecdh.computeSecret(k)`), on a member call whose name a function of the same file
  shares (`signer.sign(...)` in a module that declares `sign`), and a rule written on `crypto.getRandomValues` now
  also matches that call when the file binds `crypto` to `require("crypto")`. On 160 real npm packages, the
  findings crypto-finder 0.54.0 reported and this version missed go from 95 to 1.
- Rust graphs carry each call argument's value sources (literals, constants, `let` bindings, parameters, call results), so detection can follow a value or a constructed object to a crypto call within the file.
- Graph fragments are `graph-fragment-1.29`, built with reach v0.7.0. Rust
  graphs carry their own graph algorithm id `graph-algo-rs-6`, JavaScript and
  TypeScript graphs `graph-algo-node-6` and Go graphs `graph-algo-go-11`, where
  they carried `graph-algo-39`: stored Rust, Node and Go graphs are mined again.
  Java, C and C++ keep `graph-algo-39`.
- JavaScript and TypeScript graph fragments carry `object_literals`: for each
  scanned file, every outermost object expression with its span, its source
  text and the key of the function that holds it.
- JavaScript and TypeScript graph fragments carry `imports`: for each scanned
  file, every `import`, `require`, dynamic `import()` and `export ... from`, with
  the specifier as written (`module`), the export taken (`name`), the local name
  (`alias`), the form (`kind`: `type`, `require`, `dynamic`, `export`, or empty
  for an ES import) and `local` for one inside a function or class body.
- A JavaScript or TypeScript call or `new` of a module binding
  (`const h = require('keccak'); h('keccak256')`) is keyed by the module's
  default export (`keccak.default`), whatever the binding is named, where it was
  keyed by the binding's name. The keccak, jwa, jwk-to-pem, node-seal, node-ssh,
  web3 and js-sha256 knowledge-base contracts are keyed the same way, so their
  supporting calls and return types resolve under any local name.
- A JavaScript or TypeScript call through a name that holds a module without
  being its import is keyed by the module, as a call on the import is: an alias
  (`const s = sodium`), a `require` or destructuring inside a function, a
  dynamic `import()` binding, a bundler interop helper
  (`_interopNamespaceDefault(m)`) and an inline `require('m').a.b()`. A
  parameter or reassigned variable of the same name stays caller-local.
- JavaScript and TypeScript graph fragments carry `property_reads` (every
  outermost member read, keyed as a call of the property would be), and
  object literals assigned to a variable carry `assigned_var`. A call on an
  `Object.assign` of several requires carries the modules it may come from
  (`candidate_modules`).
- JavaScript and TypeScript calls through a string index (`hash["sha256"]()`),
  a `var` destructuring of a module binding, a member of `new X(...)` and
  Rollup's `_interopDefaultLegacy` are keyed by their module where they were
  keyed by the calling file, and a call a contract re-keys no longer leaves a
  second, caller-local copy behind.
- Graph fragments are `graph-fragment-1.30`, built with reach v0.8.0. Rust
  graphs carry graph algorithm id `graph-algo-rs-7`, where they carried
  `graph-algo-rs-6`: stored Rust graphs are mined again. Other ecosystems keep
  their ids.
- Rust graph fragments carry `binary_exprs`: for each scanned file, every
  binary expression of its function bodies with its operator, both operands as
  written, their spans and the key of the function that holds it. A `fn` item
  of `items` carries its parameters, each with its pattern and type as written
  and whether it is a `self` receiver.
- Requires reach v0.12.0. Rust graphs carry graph algorithm id
  `graph-algo-rs-9`, where they carried `graph-algo-rs-8`: stored Rust graphs
  are mined again. Other ecosystems keep their ids, and fragments stay
  `graph-fragment-1.34`.
- Rust graph fragments list more `constant_refs`: a one-segment name read as a
  value whose name starts with an upper-case letter (`&X25519` after
  `use ring::agreement::X25519`), wherever it is read but in a pattern, and
  the path of every struct literal, with the new position kind `struct`.
- Requires reach v0.11.0: graph fragments are `graph-fragment-1.34`. Go fragments carry `go_values` (composite literals, `new(T)` expressions and field stores) and the Go graph algorithm id is `graph-algo-go-13`. Reach v0.10.0's Rust changes come with it (`graph-algo-rs-8`).
- Requires reach v0.14.0: graph fragments are `graph-fragment-1.35` and Rust
  graphs carry graph algorithm id `graph-algo-rs-10`, where they carried
  `graph-algo-rs-9`: stored Rust graphs are mined again. Other ecosystems keep
  their ids.
- Rust graph fragments list more `constant_refs`: each path written as a type
  (`rng: SysRng`, `-> acme::Key`, `Vec<acme::Key>`), with the new position
  kind `type`.
- JavaScript and TypeScript files over 1,000,000 bytes are no longer parsed or scanned (`github.com/scanoss/reach` v0.36.0,
  `graph-algo-node-13`), as in 0.54.x, which skipped every target over that size. Each skipped file is logged as a warning
  with its size. Minified or generated bundles such as emscripten output made a single npm package take half an hour and
  19 GB; such packages now scan in seconds. Stored npm graphs of `graph-algo-node-12` are rebuilt.
- Requires reach v0.9.0: Go graph fragments are `graph-fragment-1.32` and carry each file's import specs under `imports`, and the Go graph algorithm id is `graph-algo-go-12`. A Go call through an import whose last path element is not an identifier (`go-jose/v4` declares `package jose`), or through a file's only dot import, now resolves to that package.
- `scan` and `annotate` fetch the remote `crypto-cards` ruleset by default instead of `dca`.
  The new `--ruleset <name>` flag fetches another ruleset; it cannot be combined with
  `--no-remote-rules`. `--ruleset-version` picks a release of the ruleset `--ruleset`
  selects, so a version pinned to a `dca` release is not a `crypto-cards` release. A remote
  ruleset without card files, such as `dca`, still loads, with a warning that its findings
  may be incomplete.
- Graph fragment exports are now `graph-fragment-1.26`. A Rust fragment carries
  the file's `use` and `extern crate` bindings (`imports`, each with its span and
  use tree), the items each file declares (`items`), and its `constant_refs` and
  `declarations`. A `1.25` fragment still loads, without them.
- Rust graphs have their own graph algorithm id, `graph-algo-rs-4`, instead of
  sharing Java's. Stored Rust fragments stamped with an older id are stale and
  re-generate; Java and Python ids are unchanged.
- Building several Java call graphs in one process can now index the Java
  platform and each type JAR once and reuse the result for every graph,
  instead of paying several seconds of type resolution per graph. Each graph
  still gets exactly the types a separate run would give it. A single scan is
  unchanged.
### Removed
- OpenGrep and Semgrep as detectors. `scan` and `annotate` detect with the
  cards engine only: it builds the target's typed Java call graph and matches
  the ruleset's cards against its call sites. Removed with them: `--scanner`,
  `--interfile`, `--opengrep-mode` (`SCANOSS_OPENGREP_MODE`),
  `--rule-prefilter` (`SCANOSS_RULE_PREFILTER`), `--scanner-jobs`
  (`SCANOSS_SCANNER_JOBS`), `--detect-paths-from`, and the OpenGrep
  probe cache. `annotate` no longer needs `--source`: it re-detects the
  stored graph's call sites (graph-fragment-1.16 or later); `--source` only
  supplies the source lines an older fragment lacks. Neither `opengrep` nor
  `semgrep` needs to be installed. Compare with a released crypto-finder
  (0.54.0 or earlier) for OpenGrep detection.
- Breaking cleanup for 1.0.0. The reports and the API requests are unchanged:
  the interim JSON, the CBOM, the graph fragment and call graph exports, and
  the SCANOSS API contract are byte for byte what 0.55 wrote.
- The flags that 0.54.0 accepted and this version ignored with a warning are
  unknown flags now, and a command that passes one fails: on `scan`,
  `--dep-ecosystem`, `--dep-workers`, `--detect-paths-from`,
  `--findings-cache`, `--include-dev-dependencies`, `--install-dependencies`,
  `--interfile`, `--no-dependency-findings-api`, `--opengrep-mode`,
  `--rule-prefilter`, `--scanner` and `--scanner-jobs`; on `annotate`,
  `--opengrep-mode`, `--scanner` and `--scanner-jobs`. Drop them from your
  invocations; none changed the report. The `flag_no_effect` warning goes with
  them.
- The `-slim` Docker image tags (`<version>-slim`, `latest-slim`). The standard
  image holds the binary and CA certificates only, as the slim image did, so
  `latest` replaces `latest-slim`. The standard and `-deps` images no longer
  ship OpenGrep or Semgrep, which nothing in a scan used.
- The public packages `pkg/graphfrag` (with `pkg/graphfrag/equiv`), `pkg/graphwalk`, `pkg/paramcondition` and `pkg/purl` moved to the MIT-licensed engine module `github.com/scanoss/reach` as `graphfrag`, `graphfrag/equiv`, `graphwalk`, `paramcondition` and `purl`, with the same identifiers. Go consumers change their import paths; the graph-fragment and callgraph JSON (keys, schema versions, graph algorithm ids) and every CLI output are unchanged.
- The local dependency pipeline: `scan --scan-dependencies` no longer
  downloads, installs or scans dependency source, asks `/component` per
  dependency, or computes dependency reachability over local dependency
  graphs. Removed with it: `--no-dependency-findings-api`,
  `--dependency-reachability-api` (the project pipeline is the only one),
  `--dep-ecosystem`, `--dep-workers`, `--install-dependencies`,
  `--include-dev-dependencies`, `--findings-cache` and the
  `SCANOSS_FINDINGS_CACHE_BACKEND`, `SCANOSS_FINDINGS_CACHE_DSN` and
  `SCANOSS_FINDINGS_CACHE_TABLE` settings (the disk and Postgres findings
  caches), and dependency resolution for Go, Python, Rust and Node. The
  `dependencies` progress skip reasons `ecosystem_unknown`,
  `resolver_unavailable`, `parser_unavailable`, `callgraph_unavailable` and
  `lockfile_absent` are no longer emitted. Compare with a released
  crypto-finder (0.54.0 or earlier) for the old behavior.
### Fixed
- Extracting a downloaded ruleset skips entries with an absolute path, as it
  already skipped `..` paths, so every file lands under the ruleset directory.
- `schemas/scan-progress-schema.json` accepts the `specifier` and `markers` a
  `deps_skipped_list` entry carries for a declared dependency the scan could
  not pin; the schema rejected those progress events. The `ecosystems` and
  `unsupported_languages` descriptions no longer say that only Java is
  resolved and detected.
- `annotate` of a stored C graph fragment drops the findings inside `#if 0`
  blocks (and the other statically false `#if` forms), as `scan` does. A
  fragment written by `scan --export-graph-fragment` now holds, in
  `source_lines`, the preprocessor conditionals of each C or C++ file's
  dead blocks, and `annotate` reads the blocks from them. Before, `annotate`
  reported the findings of dead code a scan had left out (nettle: a
  `{ "dsa", ... }` table row and multi-line `ASSERT (dsa_sign(...))` calls
  under `#if 0`), with the occurrence keys of the findings after them in the
  same function shifted. Fragments stored before this change keep those
  findings on annotate; scan the component again to get the fix.
- `annotate` of a stored C graph fragment writes the supporting calls, crypto
  operations and entry points a fresh `scan` writes. A C fragment written by
  `scan --export-graph-fragment` now carries the parser's calls (the call
  anchors' callee, text and arguments, with function return provenance), as
  Java, Python, Go and Node fragments do, and `annotate` restores the linkage
  of each C callee from them. Before, an annotated supporting call had an
  empty `matched_operation.expression`, and a call of an externally linked
  function in a subdirectory lost the `category` and `parameter_roles` the C
  KB gives it, with the operations' `supporting_call_ids` and the entry
  points that list them. The C graph algorithm id moves to `graph-algo-c-3`
  with the reach release that carries it: stored C graphs are mined again.
- `annotate --scanner cards` writes the crypto sections a scan's
  `--export-graph-fragment` writes for the same graph and ruleset, built by
  the same code from the call graph rebuilt out of the fragment: typed
  `crypto_call`s and symbols, the scan's `supporting_calls`, and
  `crypto_entry_points`. Before, it wrote untyped calls, other supporting
  calls and no entry points. The opengrep and semgrep annotate path is
  unchanged.
- `annotate` of a stored C++ graph fragment writes the findings, crypto
  operations, supporting calls and entry points a fresh `scan` writes:
  - A C++ fragment written by `scan --export-graph-fragment` now carries the
    parser's calls (each call anchor's callee, text and arguments, with
    function return provenance and rebind lines), as C, Java, Python, Go,
    Node, Rust and Ruby fragments do, and `annotate` links a call of a type
    or method the project declares internally, as the scan's graph does.
    Before, a supporting call the graph resolved to a project function had an
    empty `matched_operation.expression`, and a call of a project type the C++
    KB also describes (Qt's `QCryptographicHash` in qtbase) took a KB
    `category` the scan does not give it.
  - A `--languages cpp` scan keys a finding of a C rule on the C++ graph
    alone, the graph its fragment stores: a finding in a header no longer
    takes the occurrence key of a C parse of the header, which annotate fell
    back from to a file-only key. A `--languages c` scan is unchanged.
  - The crypto call of `std::make_unique<T>(...)` / `std::make_shared<T>(...)`
    is the construction of `T` (`T.T`), the call the graph's reachability
    follows, whichever of the two calls at that span the function lists
    first; it was `std.make_unique` in a scan and `T.T` in annotate.
  - A call through a base reference (`const Base& pk = sk; pk.write()`) keeps
    its own receiver in annotate when a dispatch edge of it to an override
    the function also calls directly is listed first: it no longer joins the
    lifecycle of the object the override is called on.
  C++ graphs keep the id `graph-algo-cpp-4`: no C++ graph is mined in
  production yet, so none is cached under it.
- `annotate` matches a stored graph with the cards of the graph's own
  ecosystem (its `scan_metadata.ecosystem`, else a `graph-algo-py` id), and
  `--languages` defaults to it. A Python graph was matched with the Java
  cards before, unless `--languages python` was given. Java annotate is
  unchanged.
- `annotate` of a stored JavaScript or TypeScript graph fragment attributes a crypto call written on the line where a
  callback argument starts (`crypto.randomBytes(16, function (err, buf) {...})`) to the function that writes the call,
  as `scan` does, not to the callback. Requires reach v0.19.0: Node fragments (`graph-fragment-1.38`,
  `graph-algo-node-9`) carry each function's columns; stored Node graphs are rebuilt.
- `annotate` of a stored JavaScript or TypeScript graph fragment attributes a
  chained call such as `createHash(a).update(d).digest()` to the same terminal
  call a fresh `scan` does. A Node fragment written by `scan
  --export-graph-fragment` now carries the parser's calls (the call anchors'
  callee, text and arguments, with function parameter names and return
  provenance), as Java, Python and Go fragments do. Before, a chain link that
  resolves to a function of the module itself, with no graph edge, was lost
  from the fragment, so annotate picked another link and wrote other
  `crypto_call`s, supporting calls, entry points and occurrence keys. Node
  fragments grow by about 15%. Fragments stored before this change still
  annotate as before; scan the package again to get the fix.
- Python fragments carry `public_paths` (the names a package's `__init__.py`
  imports, mapped to the modules that declare them), and `annotate` restores
  them, so a library's own API declared behind a re-export
  (`cryptography.x509.CertificateBuilder`, `Cipher.__init__`,
  `random_serial_number`) surfaces as an entry point without the source, as a
  scan does. Python graphs are now `graph-algo-py-39` and need a re-mine;
  Java graphs are unchanged.
- `annotate` of a stored Ruby graph fragment writes the crypto operations and
  supporting calls a fresh `scan` writes. A Ruby fragment written by
  `scan --export-graph-fragment` now carries the parser's calls (the call
  anchors' callee, text and arguments, with each argument's provenance), as
  Java, Python, Go, Node, C and Rust fragments do. Before, an annotated
  operation had an empty `matched_operation.expression` and an argument's
  provenance could name a same-named parameter of another method in the file.
  The Ruby graph algorithm id moves to `graph-algo-rb-10` with the reach
  release that carries it: stored Ruby graphs are mined again.
- `annotate` of a stored Rust graph writes the findings and crypto sections a
  scan of the crate writes. Rust fragments now carry `public_type_paths` (the
  public paths a crate's `pub use` items re-export its types under) and the
  parser's calls in `call_anchors` (their text, arguments and argument
  provenance), as Java, Python, Go and Node fragments do. `annotate` restores
  both, so an api a rule names by its public path
  (`rsa::pkcs1v15::SigningKey::new`) surfaces as a
  `crypto-finder.api-entry-point` without the source, and supporting calls keep
  their expressions and every hop of their parameter provenance. Rust graphs
  are now `graph-algo-rs-13` and need a re-mine; other ecosystems are unchanged.
- `annotate --findings-output` names a finding's language after the cards
  that matched it when the source file cannot be read: Rust findings read
  `"language": "rust"` as in a scan, no longer `"xml"`.
- A C target is no longer scanned as C++ because a header says `namespace`,
  `class` or `::` in a comment or a string, holds an inline asm clobber list
  (`::: "memory"`), or carries C++ code behind a `__cplusplus` test. Only
  C++ code a C compiler reads makes a header C++. curl and openssh-portable
  were built as C++ graphs of a few dozen functions, and every C finding read
  `not_applicable`.
- `scan --languages c` of a C tree that also holds C++ headers (a C++
  wrapper such as `gnutlsxx.h`, C++ tests or tools, a namespace a macro opts
  into) exports the C graph of its `.c` units, the graph its C findings were
  matched against. Before, one header read as C++ switched the exported
  graph fragment and call graph to the C++ ecosystem, which leaves out the
  `.c` files, so `annotate` of the stored fragment found nothing and the
  graph held no C function. A `c` target now reads as C++ only when it has no
  `.c` file (a header-only C++ library, or a C++ header scanned alone), and
  occurrence keys of a C target are computed on the C graph alone, as
  `annotate` computes them.
- A JavaScript or TypeScript scan no longer slows down quadratically on long
  lines: matching a call's result to a destructuring declaration
  (`const { a, b } = f()`) reads at most the 1,024 bytes before the call
  instead of the whole line up to it. On a one-line minified bundle each call
  took time proportional to its column; findings are unchanged, except that a
  destructuring declaration longer than 1,024 bytes on one line no longer
  names its variables.
- `scan` no longer crashes with `panic: int("0|algorithm")` when a cards
  directory holding several languages (`--cards-dir` pointed at a whole
  `cards/` tree) is matched against a Java, Go or other non-Python project.
  A card argument key of the `"i|name"` form now reads as position `i` in a
  language without keyword arguments, and a keyword-only key matches no
  argument there. A card the cards engine still cannot evaluate now stops the
  scan with an error naming the card and its file, instead of a panic.
- A leased ruleset that holds only v3 card files (`.cards`), such as
  `crypto-cards`, now records its languages in the cache metadata: each card
  file adds the language of its `cards/<language>/` directory. Before, such a
  ruleset was stored with no languages.
- The cards scanner compiles a Go rule whose `pattern-not` sub-rule starts with
  an import clause binding a metavariable alias (`import $B "example.com/lib"`).
  OpenGrep needs that sub-rule to tell apart two imported packages that share a
  name. The cards scanner resolves each call to its import path, so it drops the
  clause and records it as `pattern-not scoped by an import alias` in the rule's
  dropped clauses. Before, it skipped the whole rule.
- `crypto-finder annotate` on a stored graph of an ecosystem the cards engine does not scan
  (C and C++) now fails with `language_not_supported` instead of matching the graph against the
  Java rules and cards; Java and Python graphs, and graphs from before scan metadata named an
  ecosystem (read as Java), annotate as before.
- Cards: a numbered capture group of a `metavariable-regex` (`$1`, `$2`, ...) now fills rule metadata, as it does under OpenGrep. Groups are numbered left to right, named groups included. Before, such fields came out empty.
- `scan --rules-dir` on a ruleset of v3 card files no longer fails with "not a scanoss-cards/3 card file" when the tree also holds earlier card files (no `format:` key, such as hand cards kept beside rule YAML). Those files carry no rules and are skipped, as the cards scanner already skipped them.
- `scan` of JavaScript/TypeScript against a ruleset of v3 card files alone found nothing when the tree held other languages' card files: the language filter compared the `node` ecosystem with the `cards/javascript/` directory. It now hints the language names rule files and card directories use (`javascript`, `typescript`), and reads the short ids `js` and `ts` in a rule's `languages:` as those.
- In such a ruleset, rule ids no longer gain the card language directory as a prefix (they read `lib.rule`, as from the rule YAML, not `javascript.lib.rule`): earlier card files no longer count among the scan's rule files.
- `scan` of a target holding Java beside JavaScript or TypeScript with a cards-only ruleset (the remote `crypto-cards` bundle, or `--rules-dir` of card files) reports the JavaScript and TypeScript findings again: the language filter compared the detector's names (`typescript`, `tsx`) with the card directory's (`javascript`) only when Java was present, and dropped every JavaScript card file. Language names now compare by one canonical name everywhere (`ts`, `tsx`, `jsx`, `mjs` and `cjs` are JavaScript; `c++`, `cxx` and `hpp` are C++; `cs` is C#; `golang`, `py`, `rs` and `rb` name their languages), for `scan`, `annotate` and `--languages`.
- The cards detector no longer reports matches OpenGrep does not make for the
  same rules. A typed receiver (`(AESEngine $E).init(...)`, `call: T.m`)
  matches a call on a receiver declared as that type, not one the call graph
  links to the type by expanding an interface or matching a method name. A
  pattern written with a receiver does not match a call written without one
  (`sha256(data)` inside the library's own class). `new T(...)` does not match
  a `this(...)` or `super(...)` constructor delegation. Two calls of one rule
  on one line are two findings. Cards that cover a rule's
  `pattern-inside: class T { ... }` alternative need their own
  `caller_type: T` card.
- A Python constant reference inside a builtin call the fragment does not
  export (`isinstance(x, (hashes.MD5, ...))`, `issubclass`, `type`,
  `getattr`, `hasattr`) is recognised from the source line, so a rule or
  card that excludes constants inside them does.
- The cards matcher reads the method of a Python call on an untyped chain
  whose receiver holds calls (`ec.EllipticCurvePublicNumbers(x, y,
  ec.SECP256R1()).public_key().verify(..)`): the callee key's receiver text
  holds `).` itself and was split there, so the call read as a method named
  `public_key()).verify` and no `verify` pattern, `not_inside` or `inside`
  saw it.
- Python cards match a chained call the contracts typed
  (`key.public_key().encapsulate()`, target `...(MLKEM1024PublicKey).encapsulate#-1`:
  the arity suffix is dropped from the method), and follow an object stored
  in an attribute or a dotted local in the same function
  (`b.c = Fernet(k); b.c.encrypt(d)`, `self.f = Fernet(k); self.f.encrypt(d)`)
  to the call it was assigned from.
- A Python card that excludes a call when its argument comes from a call
  (`cbc-iv` and the other IV, nonce and salt cards: not when the value is a
  random draw) excluded it when one same-file caller of the function passed a
  draw, also when another caller passed a fixed value. It now excludes the
  call only when every same-file caller passes a value the exclusion matches;
  `def lock(key, iv): Cipher(algorithms.AES(key), modes.CBC(iv))` called with
  `os.urandom(16)` and with a literal reports `cbc-iv` again, as 0.53.1 did.
- The cards matcher reads how a call inside a scanned Python package is
  written, which an internal edge does not record: a `super().__init__(..)`,
  `Base.__init__(self, ..)` or the instantiation of a subclass without its own
  `__init__` is no instantiation of the base class (`cls(..)` is one); a
  pattern written as the call is (`SHA512.new(..)` after a relative import)
  matches; a pattern written without a receiver matches only where that name
  is written (not `self.m(..)`, `super(C, cls).m(..)`, `cls(..)` or an
  alias). A Python name imported in a `try` and again in its `except
  ImportError` is read as either module's. A callee's annotated parameters
  that the call does not pass are no arguments. A receiver the graph typed as
  the class holds a compiled object flow from its constructor although its
  local was assigned from a factory.
- Cards: loading a v3 cards directory now fails when a card sits under one language's directory (`cards/python/...`) but names a rule that another language's card file defines (`cards/go/...`). Before, such a card was accepted when both directories were loaded together (`--cards-dir` pointing at the cards root): it dropped the rule's entries from its own language and ran in the other one.
- `scan --scan-dependencies` on a Rust project reports `dependency_info.module` as the crate's package name (`aes-gcm`), the name its `purl` carries, instead of its library name (`aes_gcm`), as 0.54.0 did. Library names stay in the call graph, where source paths need them. Finding ids of Rust dependency findings follow the package name again.
- C and C++ scans spend about 40 percent less CPU matching rules (qtbase
  5.15.2: 1370 to 785 CPU seconds, 14 to 10 minutes); findings are
  unchanged.
- A C++ scan no longer panics on a call site whose text ends at `new` (seen in Apache Arrow): the C++ reader treats it as unreadable.
- C and C++ scans use about half the peak memory: the matcher no longer keeps
  every site regex's matches until the scan ends, and the call graph's
  fragment is released once the matcher has its copy (qtbase 5.15.2: 14.1 GB
  to 7.2 GB RSS; botan: 2.7 GB to 1.4 GB). Findings are unchanged.
- `scan --scan-dependencies` (with the API and with `--offline`) no longer
  reports a dependency finding as `reachable` when the project calls the
  dependency only from dead code. The request now carries a call into a
  dependency only when the function making it is reachable from the project's
  entry points, by the rules that decide a first-party finding's
  `reachability` (the roots `docs/OUTPUT_FORMATS.md` describes under
  `root_kind`). A project with no recognized entry point keeps every function
  nothing calls as a root, as before. Dependency findings that were
  `reachable` only through such a function now read `unreachable`.
- `scan --scan-dependencies` on a Java project (with the API and with
  `--offline`) now decides a dependency finding behind a method called on the
  object a dependency's factory returns, as in
  `Hasher h = Hashers.standard(); h.sum(data);`. The project sees only the
  interface the factory declares, so every finding behind an implementation
  of it read `unknown` with `unresolved_reason` `ambiguous_dispatch`. The
  request now names, on such a call, the factory that produced the receiver
  (`receiver_producer` on the call site), when the receiver is a local
  variable assigned once, by that one call. When every `return` of the
  factory builds the same class with `new`, the call reaches that class's
  method only: the finding behind it reads `reachable`, the findings behind
  the other implementations `unreachable`. A factory that may return several
  classes, an anonymous class or anything else, a variable assigned again and
  a parameter keep the `unknown` verdict. With the API, the answer needs an
  API version that reads `receiver_producer`; an older one ignores it and
  answers as before. The class a factory builds is read from the
  dependency's graph fragment (`constructs`, `graph-fragment-1.39`), so a
  Java dependency mined before `graph-algo-40` keeps the `unknown` verdict
  until it is mined again.
- Library entry-point findings (`crypto-finder.api-entry-point`) a file holds
  come in source order, by declaration line, on every run; with several
  declarations of one api in a file (overloads), the order could change
  between runs of the same scan.
- `scan --export-graph-fragment` no longer takes time quadratic in the size of
  a target whose functions have thousands of call sites, such as a large
  generated SDK. On 160 services of `github.com/aws/aws-sdk-go` v1.54.19 the
  scan uses 148 CPU seconds instead of 3,646. The fragment and the findings
  are unchanged.
- Graph fragments list every call a function makes, each with its line,
  columns, method name and arity. A caller that called one function several
  times, or several times on one line, could be exported with a single site
  and without method name or arity, so the cards detector missed the other
  calls and any rule that checks the arity. `graph_algo_version` is now
  `graph-algo-27`.
- `annotate --scanner cards` without `--source` (and the offline cache's
  re-annotation) reports the related material (iv, salt, nonce) a random fill
  such as `random.nextBytes(iv)` reaches, as a scan does, also when lines that
  are no call site stand between the fill and the use. Graph fragments
  (`graph-fragment-1.23`, Java) carry `rebind_lines`: for each variable a
  function passes to a call, the lines that may rebind it, so the pass needs
  no source to tell the buffer was not overwritten.
- The graph algorithm version is `graph-algo-35`, so consumers that check it
  mine Java graphs stored without these lines again.
- Go call arguments holding a shift or a comparison (`scrypt.Key(p, s,
  1<<15, 8, 1, 32)`) keep their count, and a Go call a scan retypes is no
  longer reported a second time on the next line.
- Go cards: a rule with a `focus-metavariable` on the call's receiver (`$K.Sign(...)` with focus `$K`, typed or not) is now compiled. Its finding is reported at the receiver's span, as OpenGrep reports it. Before, the rule was skipped.
- Go cards: a rule that binds its receiver with `pattern-inside: import $P "p" ...` now matches only calls through an aliased import of `p`, as OpenGrep does. An import `pattern-inside` without a following `...` now matches no call, as under OpenGrep.
- Go cards: a rule whose `pattern-not` is written as a sub-rule (`pattern:` or a `pattern-either` of plain patterns) now subtracts each call, as OpenGrep does. Any other `pattern-not` sub-rule skips that rule. Before, either case aborted the whole scan.
- Go cards: a taint rule now reaches a value source through a local variable, through a parameter that a caller in the same file fills (up to four calls deep), and through a call's result, as OpenGrep `--taint-intrafile` reports it. Before, only a literal or a constant written in the sink call itself was reached. Requires reach v0.13.0; the Go graph algorithm id is now `graph-algo-go-14`.
- Go cards: a value rule written inside an import clause (`tls.Config{...}`, `&ssh.ServerConfig{...}`, `new(ssh.Key)` under `import "crypto/tls"`) now keeps its type when the clause qualifies the package (`crypto/tls.Config`), and matches as OpenGrep does. Before, the type was dropped and the rule matched nothing.
- A Go call on an interface value (`aead.Seal` on a `cipher.AEAD`), or on a
  type of a module missing from the module cache, is matched by name, so the
  dependency code it may run reads `unknown` instead of `unreachable`.
- `scan --scan-dependencies --offline` analyzes a Go module that a `replace`
  directive points at a directory outside the scanned project, mined from that
  directory at its required version and mined again when its files change.
  Before, it was reported `unpinned` and its crypto was never found. Online
  it is still listed in `deps_skipped_list` with reason `unpinned`, now with
  the specifier `path <dir>` and a warning to scan with `--offline`, as the
  SCANOSS API knows only published versions. A replacement inside the scanned
  project, such as a sibling module of a monorepo, is the project's own code,
  as before.
- When another module root of the same scan takes that module at the same
  version from the registry, the registry version is analyzed, with a
  warning, and the local directory is not.
- `crypto-finder --help` names the languages this version scans, Java and
  Python. It said Java only.
- The call graph's return type inference statistics are a debug log entry
  instead of a plain-text line on stderr, so `--progress` and
  `--error-format json` keep stderr to JSON.
- Java method chains on a value a dependency or the JDK returns are typed from
  the bytecode return types (`--type-jars`, the platform signatures): in
  `holder.getObjectDigestInfo().getDigestAlgorithm()`, with `holder` a
  dependency type, every link now names its owner instead of a bare
  `name#arity` exported as `name_only`. On bcpkix-jdk18on 1.78.1 with its
  dependency JARs, `name_only` external calls drop from 1,227 to 322. A
  retyped call site keeps its edge in the export: before, a chain rewrite could
  drop another call of the same name from the export.
- The graph algorithm version is `graph-algo-34`, so consumers that check it
  mine Java graphs stored without these links again.
- A Java scan whose JDK has no `jmods/` directory (a JRE or a jlink'd runtime image) now logs one warning naming the JDK path it tried (`JAVA_HOME`, or the `--java-jdk-home` of `--java-jdk-major`) and saying that full Java dispatch needs a JDK 21 with `jmods/`. Without it, calls dispatched on JDK types resolve by name only and can end `unknown`; that degradation was silent before. Findings and verdicts are unchanged.
- Java call graphs link a call to the one overload its arguments select in
  more cases: an argument that is an enum constant or a field
  (`Purpose.ANY`, `cell.image`), or the result of a JDK or dependency method
  (`key.getEncoded()`), now narrows the overloads, so `this(...)` delegation
  between constructors no longer links every same-arity constructor. A
  method called on an unimported `java.lang` type (`String`) now names
  `java.lang` instead of the caller's package. Cached structural graphs are
  invalidated (`graph-algo-26`).
- `--scan-dependencies` on a Maven project now resolves `runtime`-scope dependencies (and what they pull in) alongside `compile`, `provided` and `system`, and on a Gradle project walks `runtimeClasspath` as well as `compileClasspath`, so a `runtimeOnly` dependency is included. These JARs are on the application's runtime classpath, so their cryptography is now requested from the SCANOSS API and, with `--offline`, mined. Test-scope dependencies stay out. The 1.0.0 release candidates and 0.54.0 left runtime-only dependencies out (for example `slf4j-api`, `saaj-impl` and `stax-ex` in a SOAP client).
- The application reachability request names the dependency edges Maven's tree
  omits as duplicates or conflict losers (bcpkix -> bcprov when the project
  pins bcprov), so a dependency's calls into such a dependency resolve:
  `NamedJcaJceHelper.createCipher` is served unknown (ambiguous dispatch)
  instead of unreachable.
- `scan` scans a target holding both Java and Python source for both (it
  scanned only the Java), each against its own rules, cards and call graph;
  the detection progress event no longer names Python unsupported there.
  `--scan-dependencies` resolves every scanned ecosystem with something to
  resolve, in one `dependencies` phase whose details list each ecosystem and
  add up the counters, as auto mode resolves every ecosystem with a manifest
  since 0.53.0. Python projects below a scan root that is not one (a
  monorepo's `services/<name>`) are resolution roots, as Maven and Gradle
  modules are: each is resolved and the closures merged.
- `scan --scan-dependencies --offline` on a JavaScript or TypeScript project
  no longer reports API entry points (`crypto-finder.api-entry-point`) that the
  SCANOSS API does not: a package method whose body already holds a crypto
  finding (ssh2 `Client.connect`, jsonwebtoken `sign` and `verify`) was
  surfaced once per algorithm its rule lists. The same held for `scan` of an
  npm package given by a relative path.
- An offline scan that re-annotates a cached npm dependency with a new
  ruleset reads the installed package for its API entry points, as the
  SCANOSS miner does, instead of losing them.
- The `occurrence_key` of a finding inside a `static` function of a C header
  is the same on every scan. When the scan also read the target as C++, the
  function was declared by both the C and the C++ graph, and the key hashed
  whichever declaration came first, with or without its return type.
- `scan --scan-dependencies --offline` with a remote ruleset (for example
  `--ruleset dca`) no longer fails with `offline: hash
  .../.crypto-finder-filtered/<version>/run-...: is a directory`. The
  mined-dependency cache is keyed by the content of the ruleset, whatever
  per-run directory it was decrypted into, so a second run reuses what the
  first one mined; the per-run copies a ruleset cache keeps under
  `.crypto-finder-filtered/` are never part of that key.
- `scan --scan-dependencies --offline` now mines a Maven dependency with the
  compiled JARs of its whole closure, including the dependencies Maven's tree
  omits under it as duplicates or conflict losers. A dependency the project
  also declares (bcprov under bcpkix and bcutil) was left off the classpath,
  so calls into it were exported untyped, and offline verdicts differed from
  the API's for the same project: `unknown` where the API proves
  `unreachable`, and findings the API reports were missing. Offline caches
  re-mine the affected dependencies once.
- `scan --scan-dependencies --offline` on a JavaScript or TypeScript project
  reports a dependency's findings with the rule ids and `finding_id`s the
  SCANOSS API reports for them. Offline mining loaded the whole ruleset for
  the `node` ecosystem instead of the JavaScript and TypeScript rules a mined
  package is scanned with, so rule ids gained a `javascript.` prefix and every
  `finding_id` differed from the online answer.
- `scan --scan-dependencies --offline` fails as soon as `--timeout` runs out
  while it mines dependencies, with `scanner_timeout` (stage `dependency`,
  retryable), instead of mining on past the deadline and then failing with
  `dependency_resolution_failed` (`context deadline exceeded`) after the
  last mine. The dependencies mined by then stay cached, so a run with a
  larger `--timeout` continues from them. `--timeout` bounds the whole scan,
  mining included, as documented.
- `scan --export-callgraph` marks `analysis.call_chains` `partial` again on a
  finding whose selector value enumeration hit its depth cap or value bound.
  The OID preparation every scan export reads from lost that state, so those
  findings read their chains as complete.
- Graph fragments name the same overload for a call reached through a
  library's own method on every run. A call such as log4j's
  `isEnabled(level, marker, (Object) null, null)` now binds the overload its
  cast names, as the Java compiler does; when the argument types leave two
  overloads equally likely, the call stays an ambiguous dispatch instead of
  taking whichever came first in an order that changed between runs.
- A Java call with a cast argument binds the overload the cast names wherever
  the graph picks an overload by argument types: pdfbox's
  `setItem(COSName.DESTS, (COSObjectable) null)` now reaches
  `setItem(COSName, COSObjectable)`, not the `COSBase` overload. The graph
  algorithm version is `graph-algo-37`, so consumers that check it mine Java
  graphs again.
- Graph fragments place a call reached through a library's own method on the
  same line on every run. When a method calls that library method from
  several lines, the edge one hop further now sits on the first of them; it
  could sit on any of them depending on the run.
- A Python call on a parameter or local with a declared annotation is typed
  with the class the annotation names where it is written: a class of the
  module or of the enclosing class bodies, an imported class (`from m import
  C`, `mod.C`, `a.b.C`, also inside `Optional[..]`, `C | None` and string
  forward references), a builtin class (`data: bytes` gives
  `builtins.(bytes).decode`). Typing constructs, aliases and names neither
  declared nor imported type nothing. Such a call is spelled `m.(C).method`;
  it was `m.C.method` for a from-imported class, and untyped otherwise.
- A function's return annotation is resolved the same way, so a local
  assigned from a call of a function returning an imported class is typed
  with that class; an annotation naming no class no longer types the local
  with a made-up class of the function's module. A call of an `async def`
  types no local (it returns a coroutine).
- A class, function or method named through another module's import (`from
  app.views import Signer` where app.views imports Signer from
  app.signer), not only through a package's `__init__.py`, links to its
  declaration; a typed call reaches an inherited method through the class's
  method resolution order. Python graphs carry `graph-algo-py-15`.
- A comment inside a Python call's argument list (`f(a,  # note\n b)`) is no
  longer glued onto the next argument, and a comment holding a comma or a
  quote no longer shifts the arguments after it. Python graphs carry
  `graph-algo-py-9`.
- Python call graphs now hold the functions and classes defined inside
  module-level `if` / `try` / `with` blocks, and the classes nested in a class
  body (keyed `Outer.Inner`). pyjwt defines all of its RSA, EC, RSA-PSS and
  EdDSA algorithms under `if has_crypto:`, and none of their methods or calls
  were in its graph. A name defined twice in one file (the two branches of a
  `try` / `except ImportError`, a property's getter and setter) keeps the
  calls of both bodies. Python graphs carry `graph-algo-py-2`.
- Python graph fragments no longer export calls of builtins as calls of the
  caller's module: `len(x)`, `isinstance(..)` or `raise ValueError(..)` read
  as `<module>.len`, a package function no component declares (cryptography:
  889 sites). A name the module or the function rebinds (a def, a class, an
  assignment such as requests' `str = str`, an import, a parameter) is not the
  builtin and keeps its call, and `sorted(key=f)` and its kin still register
  their callbacks. A parameter's annotation (`data: bytes`) no longer counts
  as a binding of the annotation's names. Python graphs carry
  `graph-algo-py-6`.
- A Python call on a chain whose receiver holds a call with arguments
  (`base64.b64encode(x).decode("utf-8").replace("\n", "")`) keeps its text and
  arguments in the graph fragment and reads `name_only` like other untyped
  calls; the fragment export did not find the call behind such a site and
  wrote it without them, as `exact`. Python graphs carry `graph-algo-py-12`.
- A Python method called on a class object imported from another module
  (`from app.signer import Signer` then `Signer.default()`, or
  `signer.Signer.tool()`, also through a package's re-export) is now an edge to
  the classmethod or staticmethod the class's method resolution order
  declares. The call keeps its spelling. A project keyed under a root module
  now requalifies such a callee's class path like a module path. Python graphs
  carry `graph-algo-py-7`.
- A Python class handed around as a value (stored in a table, passed,
  returned, raised) may be instantiated by whatever holds it: the graph now
  records the reference (a `name_only` edge to the class object,
  `pkg.(K).<class>`), and application reachability reads a finding in that
  class's `__init__` as `unknown` instead of `unreachable`. Python graphs move
  to `graph-algo-py-38`.
- Python dunder methods whose body makes a call (`__eq__`, `__repr__`,
  `__getstate__`, `__copy__`, ...) are now graph functions with their calls.
  Only `__init__`, `__call__`, `__enter__` and `__exit__` were kept before, so
  requests lost 48 calls and cryptography 180. A dunder without a call (an
  abstract stub, an attribute read) is still left out. Python graphs carry
  `graph-algo-py-5`.
- Python field typing reads further: a field's own annotation (`x: C` in
  the class body, `self.x: C = ..`, a property's return annotation) decides
  its class over writes that tell none; a field assigned an attribute of a
  typed value (`self.store = hs.get_datastores().main`, `self.x =
  self.y.z`), `self` or `cast(C, v)` is typed with that attribute's class;
  a receiver `self.a.b` is typed field by field. `x = cast(C, v)` types the
  local like an annotation. A write on a receiver annotated or cast to a
  class (`p = cast(Sub, p); p.hs = ..`) counts as a write of that class's
  field and no longer blocks the typing of every class's field of that
  name. Python graphs carry `graph-algo-py-17`.
- A Python call whose only argument is a generator expression without
  parentheses of its own (`users.update(k for k, _ in items)`,
  `any(x for x in xs)`) now has that argument in the call graph; it had none.
  Python graphs carry `graph-algo-py-13`.
- Python graph fragments no longer call every call site `exact`. A call
  nothing typed is `name_only`, with its method name and argument count: a
  method on a parameter or a value of unknown type (`sink.write(data)`,
  `self.hasher.update(..)`, `make().run(..)`) and a call of a parameter
  (`fn(data)`). Such a call into a dependency used to find no target and read
  as unreachable; it now matches by method name and reads as unknown. Calls
  through imports, on a class, and on locals typed from their assignment stay
  `exact`. A base method's call that reaches subclass overrides is exported
  `interface_dispatch` instead of `python_subclass_dispatch`, a kind the
  stitch treated as untrusted and dropped. Python graphs carry
  `graph-algo-py-10`.
- Python module-level code is no longer unreachable when the project imports
  its module: importing a module runs its top level, and the graph now says so
  (a module's `<module>` calls the `<module>` of each module it imports and the
  `<clinit>` of each class it defines; a function the modules it imports in its
  body). Imports under `if TYPE_CHECKING:`, in stubs and of the standard
  library add nothing. Python graphs move to `graph-algo-py-37`.
- A Python local built from a class that declares no method of its own
  (`fast = Fast()` with `class Fast(Base): pass`, also imported or named
  through another module) is typed with that class, and its calls reach the
  methods the class inherits; it stayed `name_only`. Python graphs carry
  `graph-algo-py-16`.
- Python: a field a module statement also writes on a module-level object
  (pyjwt's `_jwt_global_obj._jws = _jws_global_obj`) is typed when that write
  and the class's own writes agree on a class, so calls on it (`self._jws.encode`)
  link to the method instead of guessing by name. A module-level object is a
  name the module binds once, to a call; a write on any other object still
  leaves the field untyped. Python graphs move to `graph-algo-py-40`.
- Python calls on the caller's own class are now internal edges. `self.m()`
  and `cls.m()` reach the method of the caller's class, or of the first class
  of its method resolution order (C3, across the project's modules) that
  declares it; `super().m()` starts after the caller's class; `cls(...)` and
  every instantiation of a class the graph declares (`Leaf(..)`,
  `keys.Leaf(..)`, `Outer.Inner(..)`, a re-exported class) reach the nearest
  `__init__`. Before, `self._check()` was exported as the external call
  `<module>._check` and a class instantiation linked to nothing. An
  instantiation keeps its own callee spelling, which contracts key on. A
  method no class of the graph declares is typed with the caller's class
  (`(Leaf).m`), and a `super()` call with no declaration in the graph names
  the first base (`builtins.(ValueError).<init>`). Python graphs carry
  `graph-algo-py-4`.
- `scan --scan-dependencies` on a Python project whose requirements files pin
  every requirement with `==` completes the closure from the installed
  environment (`.venv`, `venv` or `VIRTUAL_ENV`) when one is present: the
  pins give the versions of what they list, and the environment adds what
  they require, transitively. Before, such a requirements file was taken as
  the whole closure, so the transitive dependencies of a file that pins only
  direct ones were dropped with their findings. A pin the environment holds
  at another version keeps its version, with a warning. Without an
  environment, the pins are the closure, as before.
- A Python method called on a local whose type is learned from its
  assignment (`key = ec.generate_private_key(..)` then `key.sign(data, ..)`,
  `aesgcm = AESGCM(k)` then `aesgcm.encrypt(nonce, data, aad)`, an own class's
  constructor) is now one call site at the typed method, with the call's text,
  receiver and arguments (keyword arguments as `k=v`). The graph fragment used
  to export the call under the local's name (`<module>.(key).sign`) with none
  of them, and no edge to the typed method. A method the class inherits links
  to the base class's declaration. Python graphs carry `graph-algo-py-8`.
- A Python call on `self.<field>` (`self._requester.request(..)`) is typed
  with the class the field holds when every write of the field that can
  reach `self` names one class: `self.x = C(..)`, a typed parameter stored as
  is, a call of a function annotated to return the class or with a contract
  return type, an awaited `async def`, `x: C` in the class body (dataclass
  and attrs fields), `self.x: C`, a property's return annotation. Writes are
  read across the methods of the caller's class, its bases and its
  subclasses; None is ignored. The call stays `name_only` when a write names
  no class or another class, when a class of that hierarchy has a base
  outside the graph or sets attributes by computed name or customizes
  attribute access, or when code writes the attribute on another object.
  Bases and classes named through another module's import resolve to their
  declaration. Python graphs carry `graph-algo-py-14`.
- A Python call on a parameter or local named like an imported module
  (`import rsa` + `def f(rsa): rsa.encrypt(..)`) no longer matches a card
  written for the module: the calling function's own binding hides the
  import. The module itself, and the optional-import idiom at module level
  (`try: import rsa` / `except ImportError: rsa = None`), still match.
- A Python `super().m()` call and a class instantiation (`Signer(..)`,
  `super().__init__()`) no longer reach the overrides of the callee's
  subclasses, siblings of the caller's class included: `super().__init__()`
  in one exception class linked to the `__init__` of every other subclass of
  the base. `self.m()`, `cls(..)` and methods on typed locals keep reaching
  subclass overrides. Python graphs carry `graph-algo-py-11`.
- A Python dispatch table handed to other code (passed as an argument,
  aliased, returned, put in a list, tuple, set or dict) is no longer read
  as fixed: that code may write its items, so `hmac.new(k, m, T["HS512"])`
  after `register(T)` stays the dynamic finding, as it already did after
  `T["HS512"] = ...`, `T.update(..)`, `del T[..]` or a rebinding through
  `global`. Python graphs move to `graph-algo-py-34`.
- A Python constant reference tested by `isinstance` / `issubclass` (the
  class argument, or an element of its tuple of classes) has the position
  `type_check`, however the call is laid out over lines. Rules that exclude
  constants inside these builtins no longer report the classes of a
  multi-line `isinstance(x, (hashes.SHA256, ...))` as a table of algorithms
  (the matcher read the builtin call only from the reference's own line).
  Python graphs move to `graph-algo-py-36`.
- **JavaScript and TypeScript dependency reachability follows values** (`github.com/scanoss/reach` v0.26.0,
  `graph-algo-node-10`). A dependency call through a class instance, a factory's result, `this`, a
  function table, a function passed as an argument or a lazy `require` is now joined to the function it
  reaches, as are exports taken from an instance (`exports.f = i.f`), from another module's property, or
  written by tsc (`Object.defineProperty` getters) and esbuild (`__export`). Calls that were reported
  `unreachable` although the application reaches them now come out `reachable`. Stored npm graphs of
  `graph-algo-node-9` are rebuilt.
- **npm packages built to `dist/` or `build/` are scanned again** when their `main`, `module`, `browser`
  or `exports` load from there, even if they ship another source file outside it (liquidjs, socket.io,
  engine.io): those packages reported no findings.
- **Mining a package whose modules `export *` from each other no longer runs for minutes**
  (@redis/client 5.11.0: 22.5 min to 24 s).
- **Rust graphs move to `graph-algo-rs-14`** with the same reach: the call graph exports the paths a crate's
  `pub use` items make public. Stored Rust graphs of `graph-algo-rs-13` are rebuilt.
- **JavaScript and TypeScript dependency reachability resolves more calls and says `unknown` when it cannot**
  (`github.com/scanoss/reach` v0.33.0, `graph-algo-node-11`). A module named by a string constant that reaches
  `import()` or `require()` through calls is loaded; a parameter's methods resolve to what its function's callers
  pass; an HTTP agent class (one whose bases reach `http.Agent`, `https.Agent` or agent-base) reaches the
  `addRequest`, `createSocket` and `connect` the Node runtime calls; members of runtime modules and of what their
  calls return resolve to the runtime. A call whose receiver stays unknown no longer reports the findings behind it
  `unreachable`: they read `unknown` with `unresolved_reason` `unresolved_dispatch`, as for Python. Stored npm graphs
  of `graph-algo-node-10` are rebuilt.
- **A JavaScript name assigned a `require` binds to the module** (`github.com/scanoss/reach` v0.34.0,
  `graph-algo-node-12`). Babel compiles a conditional require to `let AES; AES = require('crypto-js/aes');`;
  calls through such a name were not matched, so crypto findings crypto-finder 0.54.0 reports were lost (the
  parse SDK's `CryptoController` AES encrypt and decrypt). Stored npm graphs of `graph-algo-node-11` are rebuilt.
- Exporting a graph fragment or call graph no longer changes the scanned
  code's return-value provenance while it reads it. Inlining a callee's
  returns marked the callee's own return sources as return values, so what a
  later call site exported depended on the order the parallel edge build ran
  in, and the build raced on them.
- `scan --scan-dependencies` on a Rust project no longer reports every
  dependency finding as unreachable. A call written with the public path a
  crate gives a function or type now reaches the function the crate
  declares, from the project and from one dependency to another. This covers
  a `pub use` re-export (`jsonwebtoken::decode`,
  `ring::signature::RsaKeyPair`), a re-exported module
  (`age::scrypt::Identity`), a `pub type` alias (`MlKem768::generate`),
  another crate's re-exported item (`rand::rngs::OsRng`) and a call through
  an imported module (`use ring::hmac; hmac::sign(..)`). Rust graph fragments
  now carry `exports`, and the Rust graph algorithm id is `graph-algo-rs-14`,
  so cached and stored Rust dependency graphs are mined again. On jwt-cli
  6.2.0, 81 dependency findings that an LLVM-IR call-graph oracle proves
  reachable now read reachable instead of unreachable.
- `scan --scan-dependencies` on a Rust project now follows calls through a
  crate's traits, so fewer dependency findings read unreachable when the
  code runs. A method a type gets from a trait's default body or a blanket
  `impl<T: Bound> Trait for T` (`ChaCha20Poly1305::encrypt` from `aead`)
  reaches that body, and a trait method a default body calls dispatches to
  the implementations: one is followed, several read `unknown`. A call
  through an associated type (`<MlKem768 as KemCore>::EncapsulationKey::from_bytes`)
  resolves through the crate's own `impl` or the knowledge base, `s.parse::<T>()`
  reaches `T::from_str`, a function passed as a value is reached by the
  function that passes it, and a crate's call to its own item through a
  `pub use` path reaches the declaration. Rust graph fragments now carry
  `supertypes` and `abstract` trait methods, and the Rust graph algorithm id
  is `graph-algo-rs-15`, so cached and stored Rust dependency graphs are
  mined again. On rage 0.12.1, of the 11 dependency findings an LLVM-IR
  call-graph oracle proves reachable and the scan read unreachable, 8 now
  read reachable and 3 unknown (an `aead` dispatch with several
  implementations); none reads unreachable.
- `scan --scan-dependencies --offline` analyzes a Cargo path dependency that
  lies outside the scanned project, mined from its directory at the version
  its `Cargo.toml` names (and mined again when its files change), with its
  registry dependencies as transitive ones. Before, it was dropped silently:
  neither analyzed nor listed. Online it is listed in `deps_skipped_list`
  with reason `unpinned` and the specifier `path <dir>`, with a warning to
  scan with `--offline`. A path dependency inside the project is its own
  code, as before.
- When another crate root of the same scan takes that crate at the same
  version from the registry, the registry version is analyzed, with a
  warning, and the local directory is not.
- Rust scans report the findings crypto-finder 0.54.0 reports in four more
  shapes of real code: functions of one name defined more than once in one
  file under mutually exclusive `#[cfg]` attributes (every body is scanned,
  not only the last one); a glob `use a::*;` in scope of a rule that excludes
  receivers through `use $CRATE::$TYPE`; a use group with a `self` leaf
  (`use a::{self, B};`) anywhere in the file; and a `use` declared in one
  block of a function (a match arm, an if branch), which no longer applies
  to later sibling blocks or the else branch. Rust graph fragments carry
  graph algorithm id `graph-algo-rs-12`.
- `scan --languages rust` with the cards engine no longer slows down sharply on
  large crates and generated files: matching a file now grows with its size
  instead of with its size squared. Findings and the exported graph fragment
  are unchanged. Measured on tfhe 1.6.2, p521 0.13.3 and lalrpop 0.22.2, which
  took minutes each before.
- Rust graph fragments carry each type alias's aliased type and the column of
  its `type` keyword in `items`, the two trailing fields of
  `graph-fragment-1.27`, which the export left out.
- Dependency findings specialized by values passed from another dependency
  (conditioned assets) come in the same order on every run; the order could
  change between runs of the same scan or request.
- A Java type name a file imports by a single-type import stays certain when
  dependency type JARs bring other top-level classes of the same simple name:
  sshj 0.27.0 mined with bcprov and eddsa JARs reports
  `SecurityUtils.getKeyFactory(..).generatePrivate(..)` as key-factory-parse
  again. The graph algorithm version is `graph-algo-38`, so consumers that
  check it mine Java graphs again.
- The stitch no longer takes a call on a class to the only override of the
  method as a definite route. A method with a body of its own (read from a
  `graph-fragment-1.24` fragment's `abstract` marks) is itself a dispatch
  candidate, so a call that may run it or an override is ambiguous dispatch:
  the routes through the override are served `unknown` (`ambiguous_dispatch`)
  and the routes through the declared method stay reachable, unless the
  receiver's resolved type picks one. In iText, `PdfDocument.close()` called
  `writer.flushAcroFields()` on a `PdfWriter` and was taken into `PdfCopy`'s
  override, which decrypts with PdfReader. Fragments without the marks stitch
  as before.
- The stitch matches a Python `name_only` call (a method on a duck-typed
  receiver) by method name against the dependencies' Python functions, whose
  keys carry no arity; it looked them up by `name#arity` and found none, so
  the dependency's method it may call read without a candidate instead of
  unknown for unresolved dispatch. Java keys are never matched by the bare
  name.
### Security
- The `-deps` images turn off the JVM's Base64 decode intrinsic
  (`-XX:-UseBASE64Intrinsics` through `JDK_JAVA_OPTIONS`) for the bundled
  JDK 17 and 21, which mitigates Java4Shell (CVE-2026-114938) while Temurin
  has not shipped the fixed builds. Maven and Gradle runs print a
  `NOTE: Picked up JDK_JAVA_OPTIONS` line on stderr.
- A ruleset release check or download that the SCANOSS API refuses with HTTP 401 or 403
  (an invalid or revoked API key, or one without ruleset access) now fails the scan with
  `rules_load_failed` and never falls back to the cached ruleset. A network error or a 5xx
  answer still uses the stale cache until its lease expires. Leases are short (24 hours by
  default), so a machine must reach the API at least once a day to keep using remote rules.

## [0.55.1] - 2026-11-18
### Changed
- The API notice header is now `SCANOSS-Notice`, without the deprecated `X-` prefix
  (RFC 6648). crypto-finder 0.55.0 read `X-SCANOSS-Notice`; this version ignores that name.

## [0.55.0] - 2026-11-17
### Added
- Scans that build a call graph (`--export-callgraph`, `--export-graph-fragment`,
  `--scan-dependencies`) now report a salt, nonce or iv written as a constant in the source.
  When an argument the knowledge base marks as related crypto material is a constant, such as
  `createCipheriv("aes-128-cbc", key, Buffer.alloc(16))`, or a parameter whose caller passes a
  constant, such as `derive(password, salt=b'saltysalt')` into a helper that calls
  `hashlib.pbkdf2_hmac`, or whose default value is a constant, a `related-crypto-material`
  asset with that `materialType` is added at the constant, with the crypto call's rule. Callers
  are followed up to three calls deep; a parameter the function may rebind before the call is
  not followed. Constants recognized: Python bytes literals (also repeated, as `b' ' * 16`),
  `'text'.encode()`, `bytes(n)`, `bytearray(n)` and `bytes.fromhex(...)`; JavaScript and
  TypeScript string literals, `Buffer.alloc(n)`, `Buffer.from('...')` and `new Uint8Array(n)`.
- The Python `hashlib.pbkdf2_hmac` and `hashlib.scrypt` contracts mark their `salt` argument as
  salt material, so a random draw that reaches it is reported as a salt too.
- crypto-finder shows a notice the SCANOSS API sends in the `X-SCANOSS-Notice` response
  header, such as the date a version stops working, without failing the request. The first
  notice of a run is shown once, however many API requests carry it: in a box on a terminal,
  as one `NOTICE: <text>` line on stderr otherwise, and not at all while stderr carries JSON
  (`--error-format json` or `--progress`).
- A TLS protocol finding whose project never configures key-exchange groups is classified
  from the library's defaults: the version the dependency phase resolved for the finding's
  library answers `tls_default_groups` in the PQC dataset, and the verdict is the worst
  status among the groups that version offers, because the server picks the group. rustls
  0.23.44 offers `X25519MLKEM768` first and then `x25519`, `secp256r1` and `secp384r1`, so a
  project that only builds a `ServerConfig` is now `vulnerable` (ECDH, deadline 2030) where
  it carried no classification at all: offering the hybrid first does not help when the
  classical groups are still on the table and the server is the one choosing. A library version the scan does not resolve — the Go toolchain, a
  system OpenSSL — is still classified from nothing, and so is SSH.
- Protocol components in a CBOM carry the `scanoss:pqc*` properties algorithm components
  already carry, so a classified TLS finding reaches the CBOM. A protocol the dataset cannot
  speak for writes none, as before.
### Changed
- The PQC dataset moves to v1.4.0. Every existing verdict is unchanged — the family and
  alias tables are identical to v1.1.0's — and findings carry `dataset_version: 1.4.0`.
### Fixed
- Scans that build a call graph now report the `nonce` of a Rust AEAD whose buffer a random
  fill writes in place and the statement then unwraps or `?`s, as in
  `getrandom::fill(&mut nonce).unwrap()` or `getrandom::fill(&mut nonce)?`, and whose buffer
  reaches the cipher converted with `.into()`, as in `cipher.encrypt((&nonce).into(), data)`.
  Before, the draw stayed a `drbg` finding alone: the fill was looked up on the chain's last
  call (`unwrap`), and an argument written `(&nonce).into()` was not taken as the buffer.
- On Windows, scans run OpenGrep's core mode again: `opengrep-core.exe` is found
  in the OpenGrep cache. Before, every Windows scan fell back to the OpenGrep CLI
  and logged "no opengrep-core 1.22.0 found".
- OpenGrep runs with a temporary directory of its own that is removed when the
  scan ends. On Windows the OpenGrep CLI used to leave copies of the decrypted
  rules (`semgrep-*.rules`, `tmp*.json`) in `%TEMP%` after every scan.
- The "Using stale cache" warning shows the cache age in days and hours and the
  download time as a date, instead of milliseconds and a Unix timestamp.
- The Windows release archive (`crypto-finder_<version>_windows_amd64.zip`) now
  holds an Authenticode-signed, timestamped `crypto-finder.exe`. Earlier
  releases shipped the exe unsigned. A release whose Windows binary cannot be
  signed stays a draft instead of being published.

## [0.54.0] - 2026-11-12
### Added
- The cache metadata (`.cache-meta.json`) of a downloaded ruleset
  carries `languages`: the languages its rules cover (each rule's
  `languages` lowercased and trimmed, `generic` for a rule that names none,
  deduplicated and sorted), so integrations can read them without the rule
  files the cache keeps encrypted.
- Remote rulesets are downloaded only from
  `/v3/cryptography/rulesets/{name}/{version}/download`, with a signed lease
  (`SCANOSS-Ruleset-Lease`). An API key without access to
  `/v3/cryptography/rulesets` gets no remote rules: the scan fails with the
  API's 403, or, when the API does not serve `/v3/cryptography/rulesets`,
  with `ruleset dca@latest not found: the SCANOSS API has no such ruleset or
  does not serve /v3/cryptography/rulesets`; scan with
  `--no-remote-rules --rules-dir` instead. An answer without a lease is
  rejected. The lease's signature, expiry and bundle hash are checked on
  download and on every scan, the cache keeps the ruleset encrypted with the
  API key (`bundle.enc` and `lease.json`, no plain rule files), and each
  scan extracts it into a per-run directory that is removed when the scan
  ends. An expired lease is never used, not even as stale cache; the error
  names the expiry date and asks to download the ruleset again. When the TTL
  of a cached `latest` elapses, the ruleset is downloaded again only if
  `GET /v3/cryptography/rulesets/{name}/{version}` reports a new release or
  the lease expires within 7 days. The production signing key
  `srv-2026-11` is built in; `SCANOSS_RULESET_PUBKEYS` (`id:base64pub,...`)
  adds trusted signing keys.
- Interim report format 1.9: for a remote ruleset, `rules.checksum_sha256`
  is the release payload hash from the lease (`payload_sha256`), the same for
  every tenant, and `rules` carries an optional `lease` object (`expires_at`,
  `signing_key_id`). The report never names the key or tenant the ruleset was
  issued to. `pkg/graphfrag.FindingsSchemaVersion` follows to 1.9.
- A ruleset download answered with HTTP 410 Gone or 426 Upgrade Required
  fails the scan with the new failure code `upgrade_required` and prints
  the server's message as
  `ERROR: <message>`, taken from `error.message` of the API's JSON error body
  or from a plain-text body, without control characters and capped at 10
  lines and 1000 characters. That answer is not retried and never replaced
  by a stale cached ruleset.
- A refused API key (HTTP 401/403) on a ruleset download now reads
  `the SCANOSS API refused the ruleset download (HTTP 403): <server message>`
  instead of the raw response body, and an error from a download that was
  not retried no longer says it failed "after 3 retries".
### Changed
- Every request to the SCANOSS API (ruleset downloads from
  `/v3/cryptography/rulesets`, the release check, and the
  `/v3/cryptography/reachability/component` lookups of `scan` and `cbom`)
  sends `User-Agent: crypto-finder/<version>` instead of
  `scanoss-crypto-finder`, so the API gateway reports the client as
  `crypto-finder` with its version.
- Rulesets cached as plain rule files by earlier crypto-finder versions are
  never loaded as rules, not even as stale cache. On the first run
  crypto-finder warns `Ignoring a ruleset cached by an older crypto-finder;
  downloading it again`, downloads the ruleset from
  `/v3/cryptography/rulesets` and, only once that download succeeds,
  replaces the old cache directory. When the download fails, the old
  directory is left as it is, unused, and the scan fails with the download
  error. Only the remote ruleset cache
  (`~/.scanoss/crypto-finder/cache/rulesets`) is affected; `--rules-dir`
  directories are never touched. The `/v2/cryptography/rulesets` endpoint is
  no longer used.

## [0.53.1] - 2026-11-12
### Fixed
- A finding that names no algorithm is no longer folded into a finding of a
  different kind of algorithm on the same call. When its rule states a
  primitive of another class (a symmetric `ae` or `block-cipher` beside a
  `pke` or `signature`, a `hash` beside a cipher), both findings are reported,
  so a call such as Apache Santuario `XMLCipher.doFinal` that decrypts the
  content and unwraps its key with RSA keeps both algorithms. A finding with no
  stated primitive (`unknown`, `other`) is still merged into the named one, and
  a call nested inside another finding's call stays part of it.
- Reachability: a method called on a variable that holds what a factory
  function returns now reaches the method of the class that factory builds,
  when every return of the factory builds that one class (`return new
  Standard()` in Java and JavaScript, `return _Standard()` in Python, `return
  standard{}` or `&standard{}` in Go, `Box::new(Standard)` behind a
  `Box<dyn Trait>` in Rust). Go, Python, JavaScript and Rust used to leave such
  a call on an interface, trait or base-class result unlinked, so crypto behind
  it read unreachable; Java linked it to every implementation, so a factory
  that builds a harmless implementation read as reaching a crypto one. The
  call is now an `exact` edge to that class's method. Call-graph exports stamp
  `graph_algo_version` `graph-algo-25`; cached structural graphs from
  `graph-algo-24` are rebuilt.
- Rust: a crypto operation written as a binary operator is no longer dropped when
  one of its operands is a call to the scanned program's own function. A
  curve25519-dalek ristretto255 key agreement such as `secret * decode(&peer)`
  now reports its key agreement and shared secret: the filter that drops a crate
  rule's match on the program's own type no longer takes `decode` for the matched
  operation, because the call starts after the match does.

## [0.53.0] - 2026-11-11
### Added
- An unresolved Java, Python, JavaScript or TypeScript finding whose algorithm
  argument is read at run time now names that input in the new metadata key
  `algorithmSource`: `env:NAME` for an environment variable
  (`System.getenv("NAME")`, `os.environ["NAME"]`, `os.environ.get`,
  `os.getenv`, `process.env.NAME`, `process.env["NAME"]`), `property:KEY` for
  `System.getProperty("KEY")` or `getProperty("KEY")` on a
  `java.util.Properties`, and `argv:N` for a program argument (`args[N]` of a
  Java `main`, `sys.argv[N]`, `process.argv[N]`). The input is followed
  through a local bound once to the read and through function parameters in
  any project file; a key held in a constant, also of another file, resolves
  to its value. Several routes give a sorted, comma-joined list, at most 16.
  The key is set only on the generic asset the scan keeps when the algorithm
  stays unresolved, when the scan builds a call graph and a rule states a
  `parameterCondition` for the call. It is not added to the CBOM, and the
  report format version is unchanged.
- The name, key or default of such a read is no longer taken as the algorithm:
  `Signature.getInstance(System.getenv("SHA256withECDSA"))` or
  `hashlib.new(os.getenv("sha256"))` stays an unresolved finding instead of
  matching a rule for that algorithm, and `process.env.HASH_ALG` is no longer
  exported as the `resolved_value` of the argument. Call-graph exports stamp
  `graph_algo_version` `graph-algo-24`; cached Python and Node structural
  graphs from `graph-algo-23` are rebuilt.
### Changed
- `--scan-dependencies` with `--dep-ecosystem auto` now resolves the
  dependencies of every ecosystem the target has a manifest for, not only the
  first. A repository with a `package.json` and `package-lock.json` beside a
  `requirements.txt` reports the dependency findings of both Node and Python.
  The first ecosystem, the dominant language by file count first, stays the
  primary one that `scan_metadata.ecosystem` of the call-graph export names;
  each other resolved ecosystem gets a dependency-aware call graph, its
  dependency findings carry their `dependency` block, chains and reachability
  in the export as the primary ecosystem's do, and its entry in
  `scan_metadata.ecosystems` counts its dependencies' functions and edges.
  The export schema version is unchanged. An ecosystem whose call graph
  cannot be set up is skipped and the others are still resolved; a failed
  resolution or dependency scan fails the scan for the primary ecosystem
  and for an explicit `--dep-ecosystem`, while for any other ecosystem it is
  reported in `ecosystems_skipped` as `resolution_failed` and the other
  ecosystems' results are kept. An explicit
  `--dep-ecosystem` resolves that ecosystem alone, as before. The graph
  fragment (`--export-graph-fragment`) still covers the primary ecosystem
  only.
- The completed `dependencies` event of `--progress` sums its counters and
  outcome lists over every resolved ecosystem, and carries two new fields:
  `ecosystems`, the resolved ecosystems with the primary first, and
  `ecosystems_skipped`, the ecosystems the target has something to resolve
  for that were not resolved (a language with no manifest is not listed), each as
  `{"ecosystem": "node", "reason": "lockfile_absent"}`, written `[]` when
  there are none. The nested `callgraph` events repeat once per resolved
  ecosystem that has dependencies. The progress schema stays at version `1`.
- An explicit `--languages` still bounds auto mode: a manifest adds an
  ecosystem only for a requested language, so `--languages java` on a root
  that also has a `package.json` and a `requirements.txt` resolves Java alone.
  The rule graph passes (synthesized entry points, conditioned findings and
  related material) run on every resolved ecosystem's graph, not only the
  primary one.
### Fixed
- Java and Python scans now resolve an algorithm read through a getter of a
  field the constructor sets: `Signature.getInstance(new Holder("SHA256withECDSA").getAlg())`
  and `hashlib.new(Holder("sha256").get_alg())` are reported with the
  constructor's argument, also when the class is declared in another file or
  module, when the receiver is a local bound once to the construction, and
  through a helper's parameter. A Java enum constant's getter or `toString()`
  that returns such a field gives the constant's argument:
  `AlgoName.ECDSA.getValue()` for `ECDSA("SHA256withECDSA")`. The getter must
  have one return statement, returning the field itself; in Python that
  statement is the whole body, and the class must be imported into the calling
  module. The value is dropped when anything other than one constructor
  assignment writes the field: a setter, another method, a second constructor,
  an initializer block, a nested, inner or anonymous class or a lambda, or a
  write through another reference such as `h.alg = "MD5"` or
  `Holder.this.alg = ...` anywhere in the declaring Java file; a Java field
  that is neither `private` nor `final`; `setattr` in the Python class. A
  Python class with a base other than `object`, a decorator, a class attribute
  or property named like the field, its own `__new__`, `__setattr__`,
  `__delattr__` or `__getattribute__`, or a method that passes, returns or
  stores `self` gives no value either. A Python receiver local resolves only
  when every use of it in the function is a direct method call such as
  `h.get_alg()`: passed to a helper, aliased, returned, stored, captured by a
  nested function or lambda, or used in `with`, it gives no value. The value is
  also dropped when the receiver local is rebound, when the constructed class
  overrides or only inherits the getter, or when the enum constant's body
  overrides it. A Python `@property` and a direct attribute read such as
  `h.alg` stay unresolved. Not covered: a class patched from another module
  (`Holder.get_alg = ...` or a replaced `__init__`), or a field written by
  reflection (Java `Field.set`, Python `gc` or `ctypes`), still reads as the
  constructor's argument. Call-graph
  exports stamp `graph_algo_version` `graph-algo-22`; cached Java and Python
  structural graphs from `graph-algo-21` are rebuilt.
- Java scans now resolve an algorithm written as an enum constant's name:
  `KeyPairGenerator.getInstance(AlgoName.EC.name())` is reported as `EC`, also
  when the enum is declared in another file or package, and so is
  `AlgoName.EC.toString()` when neither the enum nor the constant overrides
  `toString`. A bare `AlgoName.EC` argument is reported as before.
- Python scans now resolve an algorithm named by a module string constant of
  another module, through `from app.cfg.settings import ALG` (also with
  `as`), `import app.cfg.settings as s; s.ALG` or `from app.cfg import
  settings; settings.ALG`, and by a member of an `Enum` class: `Alg.SHA.value`
  gives the member's string and `Alg.SHA.name` its name. A bare `Alg.SHA` is
  resolved only for a `StrEnum` or `(str, Enum)` class. A name the module
  binds more than once, or a name the calling function rebinds, stays
  unresolved. So does a constant another module may write at runtime, such
  as `settings.ALG = os.environ["HASH_ALG"]`, `del settings.ALG` or
  `setattr(settings, ...)`, or whose module object another module passes,
  aliases or returns; an `Enum` member stays resolved, since it cannot be
  reassigned, unless another module rebinds its class. Call-graph exports
  stamp `graph_algo_version` `graph-algo-21`; cached Java and Python
  structural graphs from `graph-algo-20` are rebuilt.
- `--scan-dependencies` with `--dep-ecosystem auto` (the default) now resolves
  dependencies for an ecosystem that has a manifest, instead of always taking
  the language with the most files. A Flask application with a
  `requirements.txt`, whose browser JavaScript outnumbers its Python and that
  has no `package.json`, used to pick Node and skip the dependency phase with
  `manifest_absent`; it now resolves its Python dependencies. The ecosystems
  of the detected languages, dominant first, are tried before the other
  ecosystems whose manifest sits at the target, and the first one whose
  resolver can read the target or a module root below it is the primary one;
  the others that can be read are resolved beside it (see Changed). Python,
  which reads the interpreter's installed packages rather than a manifest, is
  resolved beside or ahead of the dominant language only when the target has
  a Python manifest (`pyproject.toml`, `requirements.txt`, `Pipfile` or
  `setup.py`).
  When no ecosystem can be resolved the scan skips the phase exactly as
  before. An explicit `--dep-ecosystem` is unchanged.
- The skipped `dependencies` event of `--progress` now names the ecosystem it
  skipped in the new optional `details.ecosystem` (for example
  `{"reason": "lockfile_absent", "ecosystem": "node"}`). It is absent for
  `ecosystem_unknown` and `not_requested`. The progress schema stays at
  version `1`, and `schemas/scan-progress-schema.json` declares the field.
- JavaScript and TypeScript scans now resolve an algorithm passed as a
  variable: `crypto.createHash(alg)` is reported with the value when `alg` is a
  string literal bound by a `const`, a never reassigned `let`, or a `var`
  declared earlier in the same function; a module constant of the same file;
  an `export const` of another project module, imported by name (also with
  `as`), as a namespace (`import * as cfg`; `cfg.ALG`) or through `require`
  (`const { ALG } = require("./cfg")`, `cfg.ALG`, with `module.exports = {..}`
  or `exports.ALG = ..` in the declaring module); a member of a TypeScript
  `enum` initialized with a string, or of a `const` bound to
  `Object.freeze({..})` or to a plain object literal; and a plain parameter of
  a function whose callers, in any project module, all pass one of these. A
  value is dropped when the binding is reassigned, shadowed or exported with
  `let`; when the parameter has a default value, is destructured or a rest
  parameter, is reassigned or aliased through `arguments`; when the object is
  mutated, passed elsewhere, or holds a spread, computed key, method or
  accessor; when the enum member is numeric; for a package import, a default
  import, `import()`, a re-export from another module or a template literal
  with a substitution; and when a caller passes the argument after a spread.
  An exported value is also dropped when any project module may write it at
  runtime: `config.hashAlgorithm = process.env.HASH_ALG` through a `require`,
  a named, namespace or default import, or `require("./config")` itself; a
  computed-key write, `delete`, `+=`, `Object.assign` or
  `Object.defineProperty`; or the imported object passed, aliased, returned or
  re-exported. A member of an `Object.freeze({..})` object stays resolved,
  since no write can change it.
  Call-graph exports stamp `graph_algo_version` `graph-algo-23`; cached Node
  structural graphs from `graph-algo-22` are rebuilt.
- JavaScript and TypeScript scans now resolve an algorithm read through a
  getter of a field the constructor sets from a parameter:
  `crypto.createHash(new Holder("sha256").getAlg())` is reported as `sha256`,
  also for a `#private` field, when the receiver is a local bound once to the
  construction, when the class is imported by name from another project
  module, and through a helper's parameter. The getter's body must be
  `return this.field`. The value is dropped when the class extends another,
  when another method, a field initializer or `Object.assign(this, ..)`
  writes the field, when the file reassigns a member of the class, when a
  static or accessor member shares the getter's name, and when the receiver
  local is rebound or has a member written. It is also dropped when any code
  in the declaring file writes a property of that name through another
  reference (`h.alg = ..` or `h["alg"] = ..`, a static method's parameter or
  a static block's local included), and when the class uses `this` other than
  to reach a member, for example `return this` or `registry.push(this)`. A
  receiver local resolves only when every use of it in the function is a
  direct method call such as `h.getAlg()`: passed to a helper, aliased,
  returned, stored, captured by a closure, or a method taken as a value, it
  gives no value. A property read such as `h.alg` and a `get` accessor stay
  unresolved. Not covered: a computed write such as `o[key] = v` on an object
  reached through a module-level binding, or a class patched from another
  module, still reads as the constructor's argument.
- Python scans now resolve an algorithm passed through a function parameter, a
  string local variable or a module-level string constant. A helper such as
  `def digest(data, alg): return hashlib.new(alg, data)` is reported with the
  algorithm each caller passes, also from another module and by keyword
  (`digest(alg="sha256", data=d)`), and a caller passing a dynamic value keeps
  the generic finding. Methods (`self`/`cls`) and keyword-only parameters are
  not resolved yet. Call-graph exports stamp `graph_algo_version`
  `graph-algo-20`; cached Python structural graphs from `graph-algo-19` are
  rebuilt.

## [0.52.1] - 2026-11-10
### Fixed
- A hybrid KEM such as `X25519MLKEM768` now gets `pqc.status: hybrid` (PQC dataset
  1.1.0). It was `safe`, because its findings name `ML-KEM` as the family.

## [0.52.0] - 2026-11-09
### Added
- Each finding that names an algorithm now carries a `pqc` field with its post-quantum status,
  family, cited CNSA 2.0 and NIST IR 8547 deadlines, and dataset version; CBOMs carry it as
  `scanoss:pqc*` properties. The scan format moves to 1.8; graph fragments are unchanged.

## [0.51.0] - 2026-11-09
### Added
- Scans that build a call graph (`--export-callgraph`, `--export-graph-fragment`,
  `--scan-dependencies`) now report a salt, nonce or iv drawn from a random source in one
  function and used in another. The drawn value of a `drbg` finding (`os.urandom`, `rand.Read`,
  `SecureRandom.nextBytes`, `fill_bytes`, `crypto.randomBytes`, ...) is followed through up to
  three application functions; when it reaches an argument the knowledge base marks as related
  crypto material, a `related-crypto-material` asset with that `materialType` is added at the draw
  line with the draw's rule, and it appears in the CBOM. Seeded for Python `cryptography` and
  PyCryptodome, Go `crypto/cipher`, `pbkdf2`, `hkdf`, `scrypt` and `argon2`, Java JCA parameter
  specs, Rust OpenSSL, `pbkdf2`, `hkdf` and `aes-gcm`, and Node `crypto`. A value that may be
  reassigned or overwritten before use is not reported, and a material a rule already reports at
  the draw is not duplicated.
- Contract knowledge bases accept an optional `material_roles` list per contract, mapping an
  argument position or keyword to a CycloneDX relatedCryptoMaterial type. The schema stays `"2"`.
### Changed
- Graph fragments and call-graph exports stamp `graph_algo_version` `graph-algo-19`. A Rust
  function whose parameters name a lifetime (`fn f<'a>(key: &'a [u8], iv: &'a [u8])`) now has one
  parameter per declaration in `parameter_types`; the lifetime used to swallow the rest of the
  list into a single parameter. Go and Rust parameters also carry their names, so a Go wrapper
  that forwards its parameter to an interface call can gain the pass-through dispatch edge Java
  and Python graphs already had. Structural graphs cached under `graph-algo-18` should be rebuilt.
- Reachability with application code known (`scan --scan-dependencies`,
  `--export-callgraph-project-reachability`): in a Java module with an entry point, an uncalled
  instance method is no longer a `no_callers` root when its class can have no instance. That is
  when the application never creates or names the class (no `new C(..)`, `C::new`, `C.class`,
  `C` in a created type's type arguments, `C` in a string literal or in a configuration file such
  as Spring XML, `META-INF/services` or `spring.factories`), no annotation other than
  `@Deprecated`, `@SuppressWarnings`, `@SafeVarargs` or `@Override` sits on the class, the class
  is a plain class or record that extends and implements only application types, and no subclass
  of it is live. Crypto reached only from such a method now reads `unreachable` instead of
  `reachable` with `analysis.no_callers_only: true`. Enum, interface and framework-annotated
  classes, classes with an outside supertype, and instance methods in Python, TypeScript,
  JavaScript, Go and Rust keep the old rule.
### Fixed
- A related-crypto-material asset (for example `materialType: private-key`) reported on the
  same call as an algorithm asset specialized for its resolved argument value is no longer
  dropped when a call graph is built (`--export-callgraph`, `--export-graph-fragment`,
  `--scan-dependencies`). Scans with and without a call graph now report the same material.
- Reachability with application code known: in a module with an entry point, an uncalled
  application function no longer stays a `no_callers` root because of an inert built-in marker.
  Rust lint, codegen and conditional-compilation attributes (`#[allow(dead_code)]`, `warn`,
  `deny`, `forbid`, `expect`, `inline`, `cold`, `track_caller`, `must_use`, `deprecated`, `doc`,
  `cfg`, `target_feature`, `rustfmt::*`, `clippy::*`, and a `cfg_attr` applying only those),
  Python standard-library decorators (`functools.cache`, `functools.lru_cache`, `functools.wraps`,
  `contextlib.contextmanager`, `typing.overload`, `typing.override`, `abc.abstractmethod`,
  `staticmethod`, `classmethod`, ...) and Java `@Deprecated`, `@SuppressWarnings`, `@SafeVarargs`
  and `@Override` register nothing. Crypto reached only from such a function now reads
  `unreachable`. Any other decorator, attribute or annotation (a framework's, a procedural
  macro, `#[no_mangle]`, `#[export_name]`) still keeps it a root, and every marker on a line is
  now read, not only the first.
- Reachability with application code known (`scan --scan-dependencies`,
  `--export-callgraph-project-reachability`): in a module with an entry point, an application
  function nothing calls no longer stays a `no_callers` root just because its name occurs in a
  comment, inside a longer string literal (a route path such as `"/fingerprint?data=hello"`, a
  log message), or as the member of a qualified name whose qualifier the file imports from
  another module (`liba.fingerprint(...)`, `liba::fingerprint`). Source references are now read
  with the language parser for Go, Python, Java, JavaScript, TypeScript and Rust (C and C++ skip
  strings and comments only). A string literal that is exactly the name (`getattr(m, "f")`,
  `getMethod("f")`) and a member of the function's own module still count, and configuration
  files are still read word by word. Crypto reached only from such a never-registered handler or
  callback now reads `unreachable` instead of `reachable` with `analysis.no_callers_only: true`.

## [0.50.1] - 2026-11-06
### Fixed
- The call graph of an npm package no longer panics when one of the modules it
  resolves cannot be loaded; the scan used to exit with status 2. (#877)
- Scanning an npm package that ships a large bundle (`dist/*.min.js`, asm.js or
  WASM builds) no longer spends minutes to hours building the call graph: since
  0.46.0 each call inside a bundle re-read the whole bundle to find what it
  exports. Each module is now read once. web3@4.0.0-alpha.0 takes about 10 s
  instead of 24 min. Findings and the exported graph fragment are unchanged.

## [0.50.0] - 2026-11-06
### Changed
- `scan_metadata.graph_algo_version` is `graph-algo-18`: Python functions
  registered as handlers by a Flask, FastAPI or Starlette call carry
  `entry_kind: framework_entry` in the structural graph and graph fragment. A
  Python structural graph cached under `graph-algo-17` lacks it.
- Reachability with application code known (`scan --scan-dependencies`,
  `--export-callgraph-project-reachability`) no longer takes an application function nothing
  calls as a chain root when its module has a recognized entry point: `main`, a Python
  `if __name__ == "__main__":` module or console script, a `package.json` `main` or `bin`
  target, `require.main === module`, or a framework entry from the entry-point catalog. Crypto
  that only such dead code reaches now reads `unreachable` instead of `reachable` with a
  `no_callers` root. A module is the directory of the nearest build manifest (`go.mod`,
  `package.json`, `pom.xml`, `build.gradle`, `Cargo.toml`, `pyproject.toml`, `setup.py`,
  `setup.cfg`), so one application in a monorepo does not affect its siblings. A module with
  no entry point (a library scanned alone, or an application whose framework the catalog does
  not know) keeps `no_callers` roots as before. An uncalled function stays a root when it is
  an instance method, when its name appears anywhere else in the application's source or in
  its module's configuration files (a handler passed to a router, a callback, a value in a
  table, a handler named in `template.yaml` or a Spring XML file), or when a decorator,
  attribute or annotation other than a test marker sits on it (`#[get("/")]`,
  `@app.on_event`). Go `init` functions,
  Java static initializers and module bodies stay roots. Test code nothing calls is no longer
  a root in a module with an entry point. The `root_kind` values are unchanged.
### Fixed
- Python handlers registered by a call are framework entry points
  (`root_kind: framework_entry`), like their decorated counterparts: Flask and
  Blueprint `add_url_rule`, FastAPI and `APIRouter` `add_api_route`,
  `add_api_websocket_route`, `add_route` and `add_websocket_route`, and
  Starlette `add_route` and `add_websocket_route`. The handler may be passed
  positionally after the path or as the `view_func=`, `endpoint=` or `route=`
  keyword argument. The receiver must come from the framework (`app = Flask(__name__)`,
  `router = APIRouter()`); the same method on another object is not an entry
  point. Crypto written directly in such a handler now reads `reachable`, and a
  chain through it starts at the handler with `entry_rule`
  `python/flask:registration_call:add_url_rule`,
  `python/fastapi:registration_call:add_api_route` or
  `python/starlette:registration_call:add_route`, instead of `no_callers`.

## [0.49.0] - 2026-11-05
### Added
- `scan --scan-dependencies` accepts `--install-dependencies` to install Node and Python
  dependencies that are not installed yet, instead of finding none. For Node, a lockfile
  whose production packages are missing from `node_modules` gets
  `npm ci --ignore-scripts --no-audit --no-fund` (with `--omit=dev` unless
  `--include-dev-dependencies` is set) when there is no `node_modules`, and
  `npm install --no-save --ignore-scripts --no-audit --no-fund` when there is one, which
  keeps the installed packages the lockfile lists instead of deleting the directory. For Python without an activated or project-local
  virtual environment, the dependencies declared in `requirements.txt`, in the
  `[project]` table of `pyproject.toml` (installed without building the project), or
  through `pyproject.toml`/`setup.py`/`setup.cfg` (a project that cannot be built
  yields no Python dependencies with a warning), are installed with the ambient pip (22.3 or
  later) into a virtual environment outside the scanned tree, reused by later scans unless
  a local project directory had to be built; if
  `requirements.txt` fails as a whole, each requirement is retried on its own. With the
  flag, the ambient interpreter's own packages are never reported as dependencies. The
  flag needs network access, is off by default, and building a Python source distribution
  runs its build backend.
- Rust framework handlers are now entry points in the callgraph export, so a chain into crypto they reach starts at the handler with `root_kind` `framework_entry` and an `entry_rule` such as `rust/axum:registration_call:get`, instead of at `no_callers`, and crypto written directly in a handler reads `reachable` instead of `unreachable`. Recognized: actix-web 4 route attributes (`#[get("/")]` and the other methods, `#[route]`, `#[routes]`) and handlers passed to `to()` (`web::get().to(h)`, `web::resource(..).to(h)`, `web::to(h)`); axum 0.8 handlers passed to `axum::routing` `get`, `post` and the other method routers, chained (`get(a).post(b)`), or to `fallback`; Rocket 0.5 route, `#[catch]` and `#[launch]` attributes, imported, qualified or brought in by `#[macro_use] extern crate rocket`; warp 0.4 handlers passed to `map`, `then`, `and_then`, `or_else` or `recover` on a filter from the crate; every method of a `#[tonic::async_trait]` impl (tonic 0.14 services); poem 3 `#[handler]` functions and poem-openapi 5 `#[OpenApi]` impls; and AWS Lambda handlers passed to `service_fn` from `lambda_runtime` or `lambda_http` 1. An attribute or call counts only when it comes from the framework's crate. `#[tokio::main]` and `#[actix_web::main]` functions are `main`, as any `fn main` is.
### Changed
- The graph algorithm version is now `graph-algo-17` (from `graph-algo-16`), so cached structural graphs are rebuilt: Rust functions the entry-point catalog recognizes now carry `entry_kind` `framework_entry` in graph fragments (under Added). Re-mine Rust components, or the stitched export keeps rooting their handlers at `no_callers`.
- `scan --scan-dependencies`: every PyPI dependency finding's `file_path`, in the findings
  report and in the callgraph export (`functions[].file_path`, chain frames), is now relative
  to the environment's package directory (site-packages) and starts with the top-level
  package, as the wheel `RECORD` names the file: `libb/codec.py`. Before, a distribution with
  one top-level package, or a share of a namespace package such as `google/`, was reported
  relative to that package directory (`codec.py`, `protobuf/message.py`), so two packages of
  one distribution could report the same path. Such a distribution is still scanned from
  its package directory, and findings the SCANOSS API publishes for it are read as before;
  only the reported path changes. Dependency identity, callgraph symbols and the graph
  algorithm version are unchanged; `finding_id` and occurrence keys of those findings change
  with the path.
### Fixed
- `--scan-dependencies` on Maven and Gradle projects scans the sources of a
  library rebuilt at the same version (a `-SNAPSHOT`, or a module reinstalled
  with `mvn install`). Before, crypto-finder kept scanning the sources it had
  extracted into `~/.scanoss/crypto-finder/cache/sources` from the earlier
  sources JAR until the cache was deleted by hand. Deleting a cache entry
  while another scan used it made that scan fail with opengrep
  `File not found` and drop the dependency's findings.
- An interrupted extraction of a sources JAR (a killed scan, a full disk) no
  longer leaves a partial cache entry that later scans read as the
  dependency's complete sources, and scans running side by side on one host
  no longer read an entry another scan is still extracting.

## [0.48.0] - 2026-11-05
### Added
- With `--progress` and `--scan-dependencies`, the completed `dependencies` phase now names the dependencies behind three of its counts: `deps_skipped_list` (no local source), `deps_failed_list` and `deps_incomplete_list` (scan stopped at a time or memory limit). Each is as long as its count, sorted by module, version and purl, and empty when the count is zero. An entry carries `module`, `version`, `reason` (`no_local_source`, `scan_failed` or `time_or_memory_limit`), the `purl` the dependency's findings carry in `cryptographic_assets[].dependency_info.purl` when the module has one, and on a failed scan its failure `error_code` when the error has one. The fields are optional within scan-progress schema v1, published in `schemas/scan-progress-schema.json`.
### Changed
- The `-deps` container image no longer installs Debian's `openjdk-21-jre-headless`, which
  apt pulled in only to satisfy the Java dependency of Debian's `gradle` and `maven`. Both
  already ran on the Temurin JDK under `/opt/jdks` through `JAVA_HOME`, so the Debian
  runtime was never used. The image is about 210 MB smaller unpacked and about 70 MB smaller
  to download (amd64). `/usr/lib/jvm` is now empty; Gradle 4.4.1, Maven 3.9.9 and the four
  Temurin JDKs are unchanged.
- The `-deps` container image is about 880 MB smaller unpacked and about 310 MB smaller to
  download (0.46.2-deps: 3.9 GB to 3.0 GB unpacked, 1.5 GB to 1.2 GB compressed, amd64).
  Rust and OpenGrep are now installed straight into `/home/crypto` instead of being moved
  there from `/root` in a later layer, which stored a second copy of both. Tools, versions,
  paths and the `crypto` user's ownership of `/home/crypto`, `/opt/target-venv` and
  `/workspace` are unchanged.
### Removed
- The `-deps` container image no longer bundles Semgrep. Dependency scanning runs OpenGrep,
  the default scanner, so `scan --scan-dependencies` is unchanged. `scan --scanner semgrep`
  in the `-deps` image now fails because `semgrep` is not on PATH; use the standard image
  (`latest`), which still ships Semgrep, or install it into the container. The image is
  about 290 MB smaller unpacked and about 70 MB smaller to download (amd64).
### Fixed
- `scan` with a call graph (`--export-callgraph`, `--export-callgraph-project-reachability`,
  `--scan-dependencies`) no longer reports a related-crypto-material asset twice on one call,
  once as the rule's own match (with its `parameterCondition` pattern) and once as the
  per-value asset with `conditioned_value` (for example `param[0]=="RSA"` on
  `KeyPairGenerator.getInstance("RSA", "BC")`). As for algorithm assets, the per-value asset
  now replaces the rule's match when both name the same material type and algorithm, also
  when the rule file sits at the rules root and the match carries the bare rule id.
- `scan` no longer merges two calls on one line into one asset when the same rule matches
  both, side by side (`a = f(x); b = f(y)`) or nested
  (`bcrypt.hashpw(pw, bcrypt.gensalt())`). The deduplicator now reads the match columns:
  matches merge only when their spans overlap and no rule matched them at two different
  spans. Matches without columns are still grouped by line, and different rules that
  report one call are still merged into one asset.
- `finding_id` is now unique within a file's findings. When one rule reports two assets on one
  line, the first in source order keeps the id it always had. The others get an id that also
  hashes their columns. Before, every such asset shared one id, so joins on `finding_id`
  (callgraph and graph-fragment exports, `annotate`) mixed them up. Ids that were already
  unique do not change.
- `scan --scan-dependencies`: a Go dependency's `dependency.path` in the callgraph export now
  follows imports. Each step is the module whose packages import the next one. Before, the
  path followed the module requirement graph, where a `go.mod` lists, `// indirect`, modules
  only its dependencies import, so for app -> liba -> libb -> libc the path to libc read
  `[liba, libc]` (distance 2) instead of `[liba, libb, libc]`.
- `occurrence_key` no longer gives two calls the same key when one rule matched both and the
  call graph could not tell the matches apart, for example the two `SSLContext.getInstance`
  calls of `provider == null ? SSLContext.getInstance(p) : SSLContext.getInstance(p, provider)`
  in a dependency report whose lines do not hold those calls in the local source. The first
  match in source order keeps the key it had; each later match of that rule gets the next
  `-N` suffix. Consumers that key findings on `occurrence_key` and the rule id no longer drop
  one of the calls. Keys that were not shared by two matches of one rule do not change.
- `scan --scan-dependencies`: a Python dependency the project declares now gets its
  `relationship` (`direct`) and `path` in the callgraph export even when it requires nothing
  itself. Without a Python lockfile, the direct dependencies are the installed distributions
  the target's `requirements.txt` (and the files it includes through `-r`) and
  `pyproject.toml` (`[project]` `dependencies`, `[tool.poetry.dependencies]`) declare. A
  distribution installed next to them that the project does not declare, such as `pip` or a
  tool, is no longer labeled `direct` and has no path unless a declared one requires it.
  A target that declares no requirements takes every installed distribution no other one
  requires as direct, including one that requires nothing; before, such a distribution got
  no relationship, path or depth.
- `scan --scan-dependencies` now links Rust calls into a crate whose package name holds a
  dash, or whose manifest sets `[lib] name`. Callgraph symbols of a Cargo dependency or
  workspace member are keyed by the crate's library name, the name source code writes
  (`demo_lib_b.digest` for package `demo-lib-b`), so a call such as
  `demo_lib_b::digest(..)` from another crate resolves. Before, every finding in
  such a crate read `unreachable` with a one-frame chain. Dependency identity
  (`dependency_info.module`, `purl`, `dependency.path`) keeps the package name.
- The graph algorithm version is now `graph-algo-16`, so structural graphs cached under
  `graph-algo-15` are rebuilt: their Rust crates with a dashed package name or a `[lib] name`
  carry the old keys and none of the calls into those crates. Re-mine such Rust components.
- `scan` no longer reports a truncated algorithm name such as `ECDH-`, `ML-KEM-` or
  `PBKDF2---32` when a rule's metadata template references a metavariable or capture
  group that did not bind on the match. The field whose template stayed unresolved is
  left out of the asset instead (the rest of the rule metadata, such as
  `algorithmFamily`, is kept), and a `parameterCondition` keeps a `$` reference that
  does not bind as written instead of losing it.
### Security
- `scan`, `annotate`, `cbom` and `configure` now refuse a plain-HTTP SCANOSS API URL
  on a remote host, wherever it comes from (`--api-url`, `SCANOSS_API_URL` or the
  config file), and refuse a redirect from HTTPS to plain HTTP. Plain HTTP would send
  the API key and the downloaded ruleset unencrypted. HTTP to `localhost` or a loopback
  address still works. **Migration:** an on-premises API that only serves HTTP needs the
  new opt-in: pass `--allow-http`, set `SCANOSS_ALLOW_HTTP=true`, or save it once with
  `crypto-finder configure --api-url http://<host> --allow-http`
  (`configure --allow-http=false` clears it). Each run that uses
  plain HTTP logs a warning. The command fails with `invalid_arguments` before any
  request, so a refused URL no longer falls back to a stale cached ruleset.
- `pkg/sbomcbom`: `Options.AllowHTTP` is new, and `Generate` returns `ErrInsecureURL`
  for a plain-HTTP `APIURL` on a remote host unless it is set.

## [0.47.0] - 2026-11-04
### Added
- C contracts for GmSSL, including its generic digest and block-cipher API, and
  for the Tongsuo-only APIs, so SM2, SM3, SM4, SM9 and ZUC findings in code that
  uses them carry call context.
- Go contracts for `github.com/tjfoc/gmsm` and `github.com/emmansun/gmsm` (SM2,
  SM3, SM4 with its cipher modes, and SM9 including its key exchange), so
  findings in code that uses them carry call context.
- Contracts for the GM/T libraries sm-crypto (npm), gmssl, gmssl-python and
  snowland-smx (PyPI), so their SM2, SM3, SM4, SM9 and ZUC findings carry call
  context.
- OpenSSL contracts for the SM4, Camellia, ARIA and SEED cipher constructors
  (`EVP_sm4_cbc`, `EVP_aria_256_gcm`, ...), so their findings carry the same
  call context as AES.
- OpenSSL `SSL_CTX_set_cipher_list`, `SSL_set_cipher_list`,
  `SSL_CTX_set_ciphersuites` and `SSL_set_ciphersuites` now report their list
  argument as the configured cipher suites, including Tongsuo's SM suites.
- `scan` and `annotate` accept `--ruleset-version` to fetch a specific release of the
  remote ruleset (for example `--ruleset-version v1.39.0`) instead of `latest`, so a scan
  can be rerun later with identical rules. The default stays `latest`. The version in the
  report's `rules` block is still the concrete release that was used. The flag cannot be
  combined with `--no-remote-rules`, and anything other than `latest` or a release
  version is rejected.
- Contracts for the RustCrypto `sm2`, `sm3`, `sm4`, `aria` and `camellia` crates,
  so their findings carry call context and the block ciphers report the key size.
### Changed
- `scan --rule-prefilter` now defaults to `imports`: for the project and each
  dependency batch, the rules for libraries its sources never import are
  skipped before the scanner runs. Rules whose import requirement is unknown
  and rules declaring `metadata.imports: ["*"]` are always kept. Pass
  `--rule-prefilter off` or set `SCANOSS_RULE_PREFILTER=off` to run every
  rule. The prefilter is part of the dependency findings cache identity, so
  the first dependency scan after upgrading does not reuse cached results.

## [0.46.3] - 2026-11-04
### Fixed
- Library entry points now take their crypto metadata only from rules of the
  scanned package's language. Previously a Rust rule could tag npm
  `jsonwebtoken` findings with `pkg:cargo/jsonwebtoken`.
- Mining an npm package that ships only minified builds and no `exports` map
  (openpgp 5.x) now surfaces its public crypto API as entry points. Previously
  such a package yielded no findings.

## [0.46.2] - 2026-11-04
### Fixed
- A library API entry point now keeps its rule's `parameterCondition` when the
  condition holds a `$`: a regex anchor (`param[0]:type~=^...AESEngine$`) or a
  literal (`"$y$"`). It was dropped as if it were an unbound Semgrep
  metavariable, so the entry point had no condition and every route to the API
  counted for every variant: the AES-CBC and Serpent-CBC entry points of
  BouncyCastle's `CBCBlockCipher` were both reachable through any CBC cipher.

## [0.46.1] - 2026-11-03
### Fixed
- A library API entry point whose rule carries a `parameterCondition` (the
  3DES-CBC variant of BouncyCastle's `CBCBlockCipher(BlockCipher)`, for
  example) now keeps only the routes whose call into the API passes a matching
  argument. Before, every route to the API counted, so a CBC cipher built over
  AES in one library made the 3DES variant reachable. A type condition is read
  from the class the argument was constructed as (`new DESedeEngine()`); an
  argument whose class is not known still never drops a route.

## [0.46.0] - 2026-11-03
### Added
- Graph fragments are now `graph-fragment-1.15`: each function may carry
  `returns_calls`, the callee keys of the calls whose result it returns. `annotate
  --import-fragment` reads it to follow a key generator a helper returns
  (`KeyPairGenerator kpg = newKpg(); kpg.initialize(2048)`) into its callers, so
  the callers' configuration calls and their `resolved_key_length` are supporting
  calls of the finding, as in a scan, through at most three helpers. A fragment
  exported before 1.15 still loads, and `annotate` follows no returned object
  for it; re-export the fragment to get them.
### Changed
- The graph algorithm version is now `graph-algo-15` (from `graph-algo-12`), so cached
  structural graphs are rebuilt. Calls inside Rust macro arguments are call edges; npm
  dependency sources, Python packages in a virtualenv named `venv` and projects checked out
  under a directory named like a default exclusion enter the call graph, and Node calls made
  through a package name link to the package's exported function (all under Fixed); functions
  carry `returns_calls` (under Added). Re-mine Rust, npm and Python components, and re-mine
  components to let `annotate` follow returned objects in them.
- Scans build call graphs faster: each language's built-in knowledge base of
  crypto library types is now parsed once per run instead of once per call
  graph, and a dependency scan builds a call graph for every dependency it
  analyzes.
### Fixed
- The call graph matched the default exclusions (`node_modules`, `venv`,
  `build`, `dist`, `target`, `docs`, `vendor`, ...) against every directory
  above a source file, not only those inside the scanned project or
  dependency. npm dependency sources, all of which sit in `node_modules`, never
  entered the call graph, so every JavaScript dependency finding read
  reachability `not_applicable`; Python packages installed in a virtualenv
  named `venv` were left out the same way; and a project checked out under a
  directory with one of those names (for example `/ci/build/myrepo`) got
  `not_applicable` for its own findings too. The exclusions now apply only
  inside the project or dependency being graphed, so these findings get real
  reachability verdicts.
- JavaScript and TypeScript calls made through an npm package name
  (`require('pkg')`, `import { fn } from 'pkg'`, `import fn from 'pkg'`,
  scoped `@scope/pkg` and subpaths such as `pkg/sub`) now reach the function
  the package's entry module exports, resolved from its package.json
  `exports`, `main` or `index.js`. Crypto in an npm dependency that the
  application calls, directly or through other packages, now reads
  `reachable` with a call chain into the dependency. Calls the KB models under the package name (such as
  `jsonwebtoken.sign`) and Node built-ins keep their current handling.
- `convert` now reports an input file it cannot open or parse, such as malformed
  findings JSON, as `invalid_arguments` at stage `input` instead of
  `unknown_error` / `unknown`, so CI parsers can tell bad input from internal
  failures. The exit code stays `1`.
- A Java dependency that shares the application's Maven groupId, such as an
  in-house library, was treated as application code: its functions the
  application never calls became chain roots, so crypto behind them read
  `reachable` in the callgraph export. Application code is now the packages the
  project's own sources declare, every reactor module included, so such a
  dependency gets its real verdict. A dependency package under an application
  package is a dependency for every ecosystem.
- The callgraph export lost the key size or curve when a key generator was
  created in one method and configured in another. A size passed as an
  argument (`genKey("RSA", 4096)` into `kpg.initialize(size)`, or a curve name
  into `new ECGenParameterSpec(curve)`) now resolves as `resolved_key_length`
  when every call site passes the same literal or constant; call sites that
  disagree still report no size. A generator returned by a helper
  (`KeyPairGenerator kpg = newKpg(); kpg.initialize(2048)`) now gets the
  caller's configuration calls as supporting calls of the finding that created
  it, with their resolved size. Parameters are followed through at most four
  calls and returned objects through at most three helpers.
- Java dependency scanning of Maven projects now uses the Maven local repository
  configured in `settings.xml`, `MAVEN_OPTS` or `.mvn/maven.config` to find
  dependency sources, instead of always using `~/.m2/repository`. Before, every
  Maven command the scan ran was pointed at `~/.m2/repository`, so artifacts were
  downloaded again and a dependency installed only in the configured repository
  could not be resolved or scanned. Crypto Finder now asks Maven for the
  repository once per scan and passes it to every Maven command it runs; when
  Maven cannot report it, the scan logs a warning and uses `~/.m2/repository`.
- `scan` no longer fails with `scanner_initialization_failed` when
  `XDG_CONFIG_HOME` names a directory that does not exist, as in a fresh or
  sandboxed environment. crypto-finder now creates that directory before it
  runs opengrep, which exits at startup without it.
- The JavaScript/TypeScript call graph no longer takes time quadratic in the size of a bundled
  file. Every function re-read the bodies of all the functions around it, so a bundle that wraps
  thousands of functions in one wrapper, such as `@stencil/core`'s 13 MB `compiler/stencil.js`,
  kept the call graph building past the 60-minute scan timeout. The names each scope binds are
  now read once per file; that file parses in about 30 seconds and the graph is unchanged.
- Rust crypto calls reached through a call written inside a macro's arguments, such as
  `println!("{:?}", fingerprint(data))`, `format!`, `assert!` or `vec![..]`, were reported
  `unreachable`: the call graph had no edge for a call inside a macro invocation. Calls in a
  macro's parenthesized or bracketed expression arguments are now edges from the enclosing
  function, so those findings get correct reachability and call chains. Brace-delimited macro
  bodies, non-expression arguments and the non-evaluating `stringify!` and `quote!` still add
  no calls.
- `scan` no longer drops the target's own findings when the target sits inside
  a directory that the enclosing Git repository's `.gitignore` excludes, such
  as a checkout copied under an ignored `bin/`. Such a target is now scanned as
  a repository of its own: the `.gitignore` files inside it still apply, and
  those above it do not. `--detect-paths-from` filters the same way. A target
  the repository does not ignore is scanned as before.

## [0.45.0] - 2026-10-30
### Added
- Callgraph export schema `6.18`, the new `--export-callgraph` default: every chain frame carries
  an `excerpt` of up to seven source lines centered on the call that leads to the next frame (or on
  the crypto call in the last frame), so a reviewer can check a route hop by hop, dependency frames
  included, without the source tree. Only files under the scanned target or a dependency source
  directory the scan resolved are read. A frame without an excerpt carries `excerpt_unavailable`
  (`no_source`, `unreadable`, `out_of_range`); exports stitched from graph fragments write
  `no_source` on every frame. A chain's first frame carries `entry_rule`, the ID of the entry-point
  catalog entry that made it an entry point (as `java/spring:decorator:RequestMapping`), and
  `entry_call.call_site_column` gives the column of each call. Published as
  `schemas/callgraph-schema-6.18.json`; `pkg/graphfrag` exposes `ExportExcerpt`.

## [0.44.1] - 2026-10-30
### Fixed
- The timeout retry now has a time budget: all its rounds together take at most twice the scan's
  first pass, and at least 2 minutes, and they stop early enough to leave a tenth of the time
  before `--timeout` (at least 1 minute) for the work after the scan. A retry that runs out of
  budget keeps the findings of the first pass and of any round that finished, and the files it
  did not finish stay in `incompleteFiles`; the scan no longer runs into `--timeout` and fails
  whole. A crate shipping several large generated files, such as `aws-lc-sys`, reran every rule
  on them until the scan timed out and lost all of its findings.

## [0.44.0] - 2026-10-30
### Added
- C++ callgraph contracts for Botan 2.x and 3.x: the `create`/`create_or_throw` factories of `HashFunction`,
  `MessageAuthenticationCode`, `Cipher_Mode`, `AEAD_Mode`, `BlockCipher`, `StreamCipher`, `KDF`, `PBKDF` and
  `PasswordHashFamily`, and Botan 2's `get_cipher_mode`, `get_kdf` and `get_pbkdf`, are factories whose
  algorithm spec (and cipher direction) is operation-determining. On the object a factory returns, held as
  `std::unique_ptr<Botan::...>` (or the raw `Cipher_Mode*`, `KDF*` and `PBKDF*` of the Botan 2 factories),
  key, nonce, IV and associated-data setters are config and update, final, process, finish, encrypt,
  decrypt, verify_mac and derive_key are operations; key and derived-key lengths contribute `keySize`.
  Receivers declared `auto` resolve through the C++ receiver fix below. The public-key, private-key, X.509
  and TLS findings are anchored on declarations, so they get no lifecycle.
- C callgraph contracts for RELIC 0.2.0 through 0.7.0: `core_init`/`core_clean`, curve selection with `ep_param_set`
  (the curve is operation-determining) and the `ep_param_set_any*`/`pc_param_set_any` defaults, `rand_seed` and
  `rand_bytes`, the SHA-2 and BLAKE2s `md_map_*` hashes, `md_hmac`, `md_kdf`, `bc_aes_cbc_enc`/`dec`, hash to
  curve (`ep_map`, `ep2_map`, `g1_map`, `g2_map`, `*_map_dst`), the `pc_map`, `pc_map_sim`, `pc_exp` and `pp_map_*`
  pairings, and the `relic_cp.h` RSA, Rabin, ECDH, ECMQV, SOK, ECIES, ECDSA, EC-Schnorr, BLS, BBS, CL, PS, ZSS,
  vBNN, Paillier, Damgard-Jurik, subgroup Paillier, Benaloh, BGN and Boneh-Franklin IBE calls, at every arity a
  release declares. The modulus size of the key generators and the AES and HMAC key length are `keySize`
  parameter roles. Big-integer, field and point arithmetic is not contracted.
- C++ callgraph contracts for jwt-cpp 0.1 to 0.7: `jwt::create()` and `jwt::verify()` are factories of the
  builder and verifier, `builder::sign` is the signing operation and `verifier::allow_algorithm` the
  algorithm configuration, with the JOSE algorithm object they take (`jwt::algorithm::hs256`, `rs384`,
  `ps512`, `es256k`, `ed25519` and the rest) operation-determining by type, and `verifier::verify` is the
  verification operation. The fluent chains these calls are written as resolve from the chain's root, past
  the claim setters and checks. The JOSE algorithm constructors are factories, the HS* secret contributes
  `keySize`, and the engine `sign`/`verify` of the `hmacsha`, `rsa`, `ecdsa`, `eddsa` and `pss` bases are
  operations. `jwt::decode(token)` is a factory; its arity-2 form is shared with cpp-jwt and left
  uncontracted. A verifier held in an `auto` variable resolves only within its chain, and an algorithm
  constructed with parentheses inside `sign(...)` is its own terminal.
- C++ callgraph contracts for cpp-jwt 1.x: `jwt::params::algorithm`, `algorithms`, `secret` and `verify` are
  factories, with the algorithm and the accepted algorithm list operation-determining; `jwt::decode` is the
  verification operation at every arity from 2 to 11, its algorithm list operation-determining;
  `jwt_object::secret` and `jwt_header::algo` are config, and `jwt_object::signature`, `jwt_object::verify`
  and the `jwt_signature` engine are operations. `jwt_object::header()` carries its return type, so
  `obj.header().algo(...)` resolves. The algorithm, algorithm-list and key findings nested in a
  `jwt_object` initializer or a `jwt::decode` call get no lifecycle, and calls written unqualified after
  `using namespace jwt::params` do not resolve.
- C callgraph contracts for the PSA Crypto API (`c/mbedtls-psa.yaml`), as shipped by Mbed TLS 2.22 through 3.6 and
  by TF-PSA-Crypto for Mbed TLS 4.x: `psa_crypto_init`, the key attribute setters (`psa_set_key_type` and
  `psa_set_key_algorithm` are operation-determining, `psa_set_key_bits` contributes `keySize` in bits), key
  generation, import, copy and export, one-shot and multipart hash, MAC, cipher and AEAD calls, sign/verify,
  asymmetric encryption, raw and 4.x key agreement, and key derivation. Every `psa_*` call that takes a
  `PSA_ALG_*` argument marks it operation-determining.
- C callgraph contracts for the legacy Mbed TLS calls the algorithm, key and TLS rules anchor on: cipher and
  digest type selection, AES modes (`mbedtls_aes_setkey_enc`/`dec` contribute `keySize` in bits), GCM, CCM and
  ChaCha20-Poly1305, the one-shot hashes, `mbedtls_md_hmac` (`keySize` in bytes), `mbedtls_hkdf`,
  `mbedtls_pkcs5_pbkdf2_hmac_ext`, ECP/ECDH/ECDSA, the RSA padding calls at their 2.x and 3.x arities,
  `mbedtls_pk_sign` at its 2.x and 4.x arities, and the TLS version and transport settings. The library lists
  both GitHub coordinates (`Mbed-TLS/mbedtls`, `ARMmbed/mbedtls`).
### Changed
- The graph algorithm version is now `graph-algo-12`: C++ calls on `auto` variables, direct
  initialization and templated calls resolve as described under Fixed. Re-mine C++ components.
### Fixed
- C++ calls on a variable declared `auto` (including `const auto&` and `auto x{...}`) now resolve
  to the type the producing call returns according to the callgraph contracts, so
  `auto h = Botan::HashFunction::create("SHA-256"); h->update(x);` is keyed as
  `std::unique_ptr<Botan::HashFunction>.update` instead of `auto.update` and its supporting calls
  carry their contract role. A variable bound to two different producer types in one function is
  left unresolved.
- C++ direct initialization (`std::unique_ptr<X> h(X::create(...))`, `X h{f()}`) now binds the
  variable to the call, so the calls made on it are reported as the finding's supporting calls.
- C++ templated calls are recorded without their template arguments: `f<32>(x)` was not recorded at
  all, `ns::f<T>(x)` was recorded as `f<T>`, and `ns::f<libff::alt_bn128_pp>(x)` was split at the
  `::` inside the template arguments. Member template calls (`obj->m<N>(x)`) remain unrecorded:
  the C++ grammar reads them as comparisons.

## [0.43.0] - 2026-10-29
### Fixed
- `convert` and `scan --format cyclonedx` no longer fail the whole CBOM when a rule reports a padding, mode,
  primitive, execution environment, implementation platform or key material type that CycloneDX 1.7
  does not list, such as a truncated `OAEPWithSHA-` padding. The field is written as `other` and the
  detected value is kept in a `scanoss:` property (`scanoss:algorithmPadding`, `scanoss:algorithmMode`,
  `scanoss:algorithmPrimitive`, `scanoss:executionEnvironment`, `scanoss:implementationPlatform`,
  `scanoss:materialType`).
- CBOM keys, secret keys and other related crypto material are grouped by type, algorithm, size and
  curve instead of by type alone, and named after them (`RSA-2048-key`, `RSA-3072-key`,
  `EC-secp384r1-key`, `AES-256-secret-key`; plain `key` only when nothing more is known). Each
  component carries its own group's `size`, and the algorithm and curve are kept in the
  `scanoss:materialAlgorithm` and `scanoss:curve` properties. Rules can set the new `materialCurve`
  metadata key for elliptic-curve keys.
- The CBOM writes rule family spellings that the CycloneDX family registry knows under another name
  as that registry family: `DH`, `DHE` and `Diffie-Hellman` as `FFDH`, `DESede` and `TripleDES` as
  `3DES`, `Ed25519` and `Ed448` as `EdDSA`, `X25519` and `X448` as `ECDH`.
- Crypto calls whose algorithm the scan cannot resolve, such as `Cipher.getInstance(name)` with a
  runtime value, are no longer dropped from the CBOM. They appear as `unknown-<primitive>` components
  (for example `unknown-block-cipher`, `unknown-hash`) with the `scanoss:unresolved` property set to
  `true`. Algorithm findings without an `algorithmFamily` are no longer dropped either.
- Scan findings no longer report one call twice when two rules describe it: assets on overlapping
  spans of one call with the same algorithm name, family and parameters, or the same key material, merge into one asset that
  lists both rules and keeps the more specific rule's metadata over a `generic` rule's. An unresolved
  algorithm or key asset on the same call as an asset that names its algorithm, key or curve merges into
  that asset.

## [0.42.0] - 2026-10-28
### Added
- Rust callgraph contracts for the post-quantum API of `aws-lc-rs` 1.6 through
  1.18: ML-KEM encapsulation and decapsulation keys (`aws_lc_rs::kem`), the
  Kyber-era `unstable::kem::get_algorithm` selector, and ML-DSA key pairs,
  signing and verification in both the `aws_lc_rs::unstable::signature`
  (1.13 - 1.17) and `aws_lc_rs::signature` (1.18+) spellings. The algorithm
  constant passed to each factory is reported as the operation-determining
  argument.
- C callgraph contracts for AWS-LC (`aws-lc.yaml`): the ML-KEM and ML-DSA
  `EVP_PKEY_*kem*` / `EVP_PKEY_*pqdsa*` key APIs selected by NID, the
  deterministic KEM calls, the ML-DSA signature context string, the
  `SSL_GROUP_*` group-id setters and the `SSL_get_group_id` /
  `SSL_get_group_name` negotiated-group getters. Symbols AWS-LC shares with
  OpenSSL (`EVP_PKEY_encapsulate`, `SSL_CTX_set1_groups_list`, ...) keep
  resolving through the existing OpenSSL contracts.
- Java contracts for post-quantum APIs: `javax.crypto.KEM` (JDK 21+, encapsulator,
  decapsulator and `Encapsulated` lifecycle) and `NamedParameterSpec`, and Bouncy
  Castle ML-KEM, ML-DSA, SLH-DSA and LMS/HSS lightweight APIs under both package
  spellings (`org.bouncycastle.pqc.crypto.*` up to 1.85, `org.bouncycastle.crypto.*`
  from 1.84) plus the `org.bouncycastle.jcajce.spec` PQC parameter and KEM specs.
- C contracts for the OpenSSL 3.5 post-quantum surface: `EVP_PKEY_sign_init_ex2` /
  `EVP_PKEY_verify_init_ex2`, the `EVP_DigestSign`/`EVP_DigestVerify` family, the
  authenticated and operation-selected KEM initializers, `EVP_PKEY_generate`,
  `EVP_PKEY_fromdata`/`todata` and the `EVP_PKEY_get_*_param` getters, with the
  algorithm-name argument (`"ML-KEM-768"`, `"ML-DSA-65"`, `"SLH-DSA-SHA2-128s"`)
  marked on every fetch, keygen and raw-key import.
- New `openssl-ssl` library: TLS key-exchange group and signature-algorithm lists
  (`SSL_CTX_set1_groups_list` and the NID/`curves` spellings carry the configured
  groups, so `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` and
  `MLKEM768` are evidence), the handshake calls and the negotiated-value getters
  (`SSL_get_negotiated_group`, `SSL_get0_group_name`, ...).
- Python contracts for pyca/cryptography ML-KEM (`MLKEM768`/`MLKEM1024`: key
  generation and loading, encapsulate, decapsulate, serialization) and ML-DSA
  (`MLDSA44/65/87`: key generation and loading, sign/verify with optional
  context, `sign_mu`/`verify_mu`, `MLDSAMuHasher`, serialization).
### Security
- Upgraded `golang.org/x/crypto` to v0.52.0, `github.com/klauspost/compress` to v1.18.7, `github.com/moby/go-archive` to v0.3.0 and `github.com/moby/sys/user` to v0.4.1 to fix open Dependabot security advisories

## [0.41.1] - 2026-10-23
### Fixed
- A Go dependency whose findings come from the SCANOSS API keeps them. Since
  0.39.0 every finding of such a dependency was dropped, because the API names
  a Go file under its module root (`golang-jwt/jwt/v5@v5.3.1/ecdsa.go`) and
  `scan --scan-dependencies` did not find that path in the module.
  `github.com/golang-jwt/jwt/v5@v5.3.1` went from 51 findings to none. An API
  answer naming a file outside the module root is now not used, and the
  dependency is scanned locally.

## [0.41.0] - 2026-10-23
### Added
- Node contracts now cover every crypto rule api that names a method, including
  new contracts for sodium-native, tweetnacl, secp256k1, speakeasy, notp,
  scrypt-js, noise-protocol, pem and pkijs, so consumer calls to them resolve.
### Changed
- The graph algorithm version is now `graph-algo-11`: a class assigned to Node
  exports declares its methods. Re-mine npm components.
### Fixed
- Mining a Node library now reports the crypto API it offers, as other ecosystems
  already did, instead of only the crypto it calls. Re-mine npm components to
  pick this up.

## [0.40.0] - 2026-10-22
### Added
- Node callgraph contracts for `@noble/curves` 0.9 to 2.x. Supporting calls on
  ECDSA, Schnorr, EdDSA, X25519/X448, BLS and BN254 APIs now report their
  lifecycle role, and on 0.x/1.x the signature returned by `sign` types its
  encoders and `recoverPublicKey`.
- Node callgraph contracts for `@noble/hashes` 0.4 to 2.x. Supporting calls on
  an incremental hasher, HMAC, KMAC or ESKDF object now report their lifecycle
  role (`factory`, `operation`, `output`) instead of shipping uncategorized.
- Node callgraph contracts for `@noble/post-quantum` 0.1 to 0.7: ML-KEM, ML-DSA,
  SLH-DSA, Falcon and the hybrid KEMs. Functions that return their keys,
  encapsulations, signatures or verdicts now carry an inferred return type.
- JavaScript and TypeScript call graph: a call on the WebCrypto API resolves to
  its WebIDL interface, `SubtleCrypto.<method>` or `Crypto.getRandomValues`,
  under every spelling: the global `crypto` object (bare, `globalThis.`,
  `window.`, `self.`), Node's `crypto.webcrypto` through `require` or `import`,
  and a `subtle` object held in a variable or destructured. Contracts for the
  `SubtleCrypto` operations (`encrypt`, `decrypt`, `sign`, `verify`, `digest`,
  `generateKey`, `importKey`, `exportKey`, `deriveKey`, `deriveBits`,
  `wrapKey`, `unwrapKey`) and `Crypto.getRandomValues` export them as
  supporting calls with their lifecycle category.
  The structural graph of a Node scan that uses WebCrypto changes;
  `graphfrag.GraphAlgoVersion` `graph-algo-10` of this release covers this
  change, so a consumer that caches structural graphs under
  `scan_metadata.graph_algo_version` must re-mine. The wire schema is unchanged.
### Changed
- `finding_graphs[].dependency.relationship` and `.path` in the callgraph export now come from the
  dependency graph of scanoss.go's shared resolver: the project's lockfile for
  npm, Cargo, Poetry and uv, and the `go` and `mvn` tools for Go modules and Maven projects. A Go
  module that `go.mod` marks `// indirect` is now `transitive`, with its route, instead of `direct`.
  In a multi-module Maven project each module's declared dependencies are `direct`, and findings in
  dependencies that carried no `relationship` now carry one. Where the shared resolver records no
  edges (pip without a lockfile, Gradle, npm without a lockfile) the previous graph is used.
- Building crypto-finder from source requires Go 1.26.

## [0.39.1] - 2026-10-21
### Fixed
- The slim image builds again: it pinned a `ca-certificates` build that Debian bookworm
  no longer serves. Use 0.39.1 rather than 0.39.0, whose module checksum changed after
  release. (#764)

## [0.39.0] - 2026-10-21
### Added
- Calls into aws-encryption-sdk and its material providers (keyrings), pykmip and
  truststore now resolve to their contracts. Re-mine components that depend on them.
- Python call graph contracts for the standard library: `hashlib` (named
  constructors, `new`, `file_digest` and the hash-object protocol, including
  BLAKE2 and SHAKE), `hmac` (`new`, `HMAC`, `digest`, `compare_digest`),
  `ssl` (`SSLContext` factories, cipher, curve, certificate and trust
  configuration, `wrap_socket`/`wrap_bio`, and the `SSLSocket`/`SSLObject`
  handshake and peer-certificate calls), `secrets`, `os.urandom`/`getrandom`
  and `random.SystemRandom`. Calls on the objects these modules return are
  exported as supporting calls under the stdlib class with their lifecycle
  category, for example `_hashlib.HASH.digest` or `ssl.SSLContext.set_ciphers`.
  The `hashlib.pbkdf2_hmac` and `hashlib.scrypt` contracts now belong to the
  `python-stdlib-crypto` library.
  In the structural graph, a method chained on a stdlib call, such as
  `hashlib.sha256(d).hexdigest()`, now targets the stdlib class; a call through
  a local variable keeps its local target. `graphfrag.GraphAlgoVersion`
  `graph-algo-9` of this release covers this change, so a consumer that caches
  structural graphs under `scan_metadata.graph_algo_version` must re-mine. The
  wire schema is unchanged.
- `crypto-finder cbom <sbom>` builds a CycloneDX 1.7 CBOM for a CycloneDX JSON, SPDX JSON or SPDX tag-value SBOM without scanning source. It asks the SCANOSS API (`/v3/cryptography/reachability/component`) for the findings published for each component and converts them as `convert` does. A per-component summary goes to stderr, `--max-components` (default 2000) bounds the lookups, and a refused API key fails with the new code `component_lookup_failed`.
- Go package `github.com/scanoss/crypto-finder/pkg/sbomcbom` exposes the same flow: `ParseSBOM` and `Generate`, with each component's outcome (`crypto`, `no-crypto`, `not-mined`, `unsupported`, `failed`) and the release the findings came from.
### Changed
- CBOMs now link dependency findings to their dependency. With `--scan-dependencies` or `cbom`, each dependency is a `library` component whose `bom-ref` is its package URL, and the `dependencies` section lists the cryptographic assets found in it.
- Algorithm assets in a CBOM carry their family: in `algorithmFamily` when the CycloneDX algorithm family registry lists it (`AES`, `SHA-2`), otherwise in the `scanoss:algorithmFamily` property (`RSA`).
### Fixed
- A library's public API now keeps its rule's crypto entry point when its body
  only calls another library's crypto. Re-mine the affected libraries to pick up
  the new entry points.
- Go dependencies are served from the SCANOSS API's published findings again. The API missed every exact Go release, so each Go dependency was scanned locally. crypto-finder now asks for `~X.Y.Z` and uses the answer only when the API served that exact release; otherwise the dependency is scanned locally as before.
- CBOM conversion maps the Java padding names `PKCS1Padding` (to `pkcs1v15`), `OAEPPadding` and `OAEPWith<digest>AndMGF1Padding` (to `oaep`). Before, an asset with one of them failed strict CycloneDX validation and the whole CBOM was refused.

## [0.38.0] - 2026-10-20
### Added
- Calls into the PyCrypto-compatible pycryptodome and pycryptodomex modules and into the
  python-jose key classes now resolve to their contracts. Re-mine components that depend
  on those libraries.
- Calls into older releases of cryptography, pycryptodome, pycryptodomex, python-jose,
  pyjwt, certbot, pynacl, fastecdsa and py-ecc now resolve to their contracts. Re-mine
  components built on those releases to pick up the roles and entry points.
### Fixed
- py-ecc point types are now named `py_ecc.bls.typing.G1Uncompressed`/`G2Uncompressed`,
  and py-ecc 1.7.1 calls that pass a bytes `domain` match their contracts.

## [0.37.1] - 2026-10-16
### Fixed
- Scans inside a container with a CPU limit no longer oversubscribe it. The default
  OpenGrep jobs for the project scan (`--scanner-jobs 0`), the jobs each concurrent
  dependency scan gets, and the default `--dep-workers` now count the CPUs the process
  may use, which honors the container's CPU limit, instead of the host's cores. On a
  32-core host with a 4-CPU limit, a core-mode scan of Bouncy Castle's `bcprov` drops
  from 213 s to 28 s, and a `--opengrep-mode cli` scan from 107 s to 41 s, with the same
  findings. The CLI mode now always passes `--jobs` to OpenGrep. A `GOMAXPROCS`
  environment variable now bounds OpenGrep's jobs as well.
- The container images ship OpenGrep 1.22.0 instead of 1.30.2. OpenGrep 1.23.0 to
  1.31.0 report a taint finding only in the first case of a Java `switch` whose labels
  are enum constants, so 0.37.0 images lost those findings: 34 of 1747 in Bouncy
  Castle's `bcprov-jdk18on` 1.78.1, for example its composite signature key pair
  generators. The default core mode was checked against 1.22.0 and runs with it.

## [0.37.0] - 2026-10-15
### Added
- `scan --opengrep-mode core` (or `SCANOSS_OPENGREP_MODE=core`) runs `opengrep-core`
  directly instead of the Python `opengrep` CLI, for the project scan and every
  dependency batch. Targets, rule ids, messages, metadata, metavariables, lines
  and errors match what the CLI reports, so findings are unchanged. Core mode is
  pinned to OpenGrep 1.30.2 and finds the core binary the CLI unpacked (or the
  one `SCANOSS_OPENGREP_CORE` names); with another version, without the binary,
  or when the core run fails, the scan runs the CLI instead. The core-ready rules
  file is cached under the crypto-finder cache directory (`opengrep-core-rules/`).
  Core is the default mode; see the Changed section.
- `scan --rule-prefilter imports` (or `SCANOSS_RULE_PREFILTER=imports`) drops, per
  scanned unit (the project and each dependency batch), the rules whose library
  the unit's Go, Java, Python, JavaScript/TypeScript, Rust or C/C++ sources never
  import, judged from the import guards and qualified names in each rule's
  patterns or an explicit `metadata.imports` list. Rules whose requirement is
  unknown are kept. The default stays `off`. The OpenGrep mode and the prefilter
  are part of the dependency findings cache key.
- `SCANOSS_PHASE_TIMINGS=1` (or a file path) reports wall time, CPU time and
  allocations per scan phase, plus the call-graph source files that took longest to
  parse. `SCANOSS_CPUPROFILE`, `SCANOSS_MEMPROFILE` and `SCANOSS_TRACE` write Go
  CPU, heap and execution-trace profiles of a scan, as the hidden `--cpuprofile`,
  `--memprofile` and new `--trace` flags do.
### Changed
- **BREAKING:** Rust detection changed, so Rust scans report different rule ids
  and more findings. Language detection no longer guesses from the file name
  alone when an extension belongs to several languages: `.rs` (Rust,
  RenderScript, XML) and similar files are classified by their content. Rust
  sources were detected as XML, so:
  - a Rust-only crate or project (such as `rage`) ran every rule of every
    language, because no rule matched the detected languages. Only the Rust
    rules run now, so its rule ids are relative to the Rust rules directory and
    **lose their leading `rust.` prefix**. Consumers that match rule ids must
    update;
  - a mixed crate that also holds C or assembly (such as `ring`) ran no Rust
    rules at all. It **now also reports its Rust findings**, for example
    `getrandom` in `src/rand.rs`;
  - a crate source package whose only source is `src/lib.rs`, such as `aes-gcm`
    from crates.io, failed `--export-graph-fragment` and the call graph exports
    with "could not determine a supported ecosystem". It now exports.
- Call-graph construction is much faster on large dependency trees, with identical
  findings, reachability and exports. Go sources no longer re-read a whole function
  body for each name a callback API lookup resolves, and source files of all
  packages are parsed on one pool of workers (Go files one by one) instead of one
  package at a time. A `--scan-dependencies` scan of `smallstep/crypto`, whose
  dependencies include multi-megabyte generated Go files, drops from about 600 s to
  under 50 s of call-graph work on an 8-core host.
- `--export-graph-fragment` traces each finding's callers on all CPU cores before
  writing the fragment, which was single-threaded; the fragment is unchanged.
- The dependency findings cache now keys an opengrep dependency scan on an audited
  allowlist of environment variables instead of the whole environment: the locale
  (`LANG`, `LC_ALL`, `LC_CTYPE`, `LOCPATH`), the dynamic loader (`LD_PRELOAD`,
  `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`), the OCaml runtime
  (`OCAMLRUNPARAM`, `CAMLRUNPARAM`) and the engine settings crypto-finder does not pass
  as flags (`SEMGREP_CORE_EXTRA`, `SEMGREP_BASELINE_COMMIT`, `SEMGREP_BASELINE_REF`,
  `SEMGREP_R2C_INTERNAL_EXPLICIT_SEMGREPIGNORE`, `SEMGREP_PYTHON_RECURSION_LIMIT_INCREASE`).
  `HOSTNAME`, `PATH`, `HOME`, CI run ids (`GITHUB_RUN_ID`, `CI_JOB_ID`, `BUILD_NUMBER`, ...),
  SSH session variables and other ambient variables no longer split the cache, so CI
  runs and hosts sharing a findings cache (for example the Postgres backend) reuse each
  other's dependency findings. Instead the key now includes the SHA-256 of the opengrep
  executable (and of `SCANOSS_OPENGREP_CORE` in core mode) and the dependency's source
  directory, which cached findings name and opengrep's results can depend on. Other
  scanners (`semgrep`) keep keying on every variable except crypto-finder's diagnostics
  and shell/login bookkeeping. Existing cache entries are rescanned once.
- Dependency findings cache entries for published package versions are now portable across
  home directories, hosts and checkout paths. The key no longer holds the dependency's
  absolute source directory when it lies in a package store (crypto-finder's source cache
  for Maven/Gradle, the Go module cache, Cargo's registry and git checkouts, `node_modules`,
  `site-packages`), only its place in that store (for example
  `sources:io.jsonwebtoken-jjwt-impl/0.12.6`), and keys the working directory only when rule
  files lie below it. Dependencies from local directories (a Go `replace` naming a path) and
  scans with extra scanner arguments or the `semgrep` scanner keep keying the absolute
  directory and working directory. Existing entries are rescanned once.
- `--export-graph-fragment` builds the fragment's call edges (`internal_edges_compact`,
  `external_calls`) on all CPU cores instead of one, and writes them without re-encoding
  each edge's call site. The fragment is byte-for-byte the one a single-threaded export
  writes, and memory stays bounded: edges are built a few hundred caller-callee pairs at
  a time, at most a few such batches per core ahead of the writer.
- The Docker images (`crypto-finder`, `crypto-finder-deps` and the test image) now
  ship OpenGrep 1.30.2 instead of 1.12.1, the version the default `--opengrep-mode
  core` is verified against, and unpack its `opengrep-core` at build time, so the
  first scan in a fresh container runs in core mode instead of falling back to the
  CLI. Findings may differ from those of OpenGrep 1.12.1 where the engine's matching
  changed between the two releases. Dependency findings cache keys include the
  engine version and executable, so the first `--scan-dependencies` run on the new
  images scans every dependency again with a cold cache. The install hints now name
  v1.30.2; the minimum supported version stays 1.12.1, and the CLI mode keeps
  working with it.
- **BREAKING (default change):** `scan` and `annotate` now run OpenGrep in core
  mode by default (`--opengrep-mode core`): `opengrep-core` runs directly instead
  of the Python `opengrep` CLI. Findings are unchanged, and the scan still falls
  back to the CLI whenever core cannot run (an OpenGrep version core mode was not
  verified against, a missing `opengrep-core` binary, or a failed core run).
  Opt out with `--opengrep-mode cli` or `SCANOSS_OPENGREP_MODE=cli`. `annotate`
  gains the same `--opengrep-mode` flag, so its annotations keep matching
  `scan --export-graph-fragment`.
- Dependency findings cache keys change once, in every OpenGrep mode: the key
  now records the engine that runs, the dependency's place in its package store
  and an allowlist of environment variables, and core-mode keys also record the
  mode. Entries written by earlier versions no longer match, including for
  `--opengrep-mode cli`, so the first `--scan-dependencies` run after upgrading
  scans every dependency again with a cold cache; later runs hit the cache as
  before.
### Fixed
- Docker image builds no longer fail because Debian Trixie replaced `curl` `8.14.1-2+deb13u5` with `8.14.1-2+deb13u7`. The images and the test image now pin the currently published package.
- The dependency findings cache no longer serves one install's findings for another
  install of the same package version whose source differs. For dependencies in
  `node_modules`, `site-packages`, `dist-packages` and crypto-finder's own source cache
  (Maven and Gradle sources), which hold whatever was installed under a version's name,
  the cache key now also hashes the dependency's file contents: a git fork or
  `patch-package` edit of `lodash@4.17.21`, a pip install from a path or a git URL, or a
  Maven SNAPSHOT extracted again is scanned rather than reused, including through a
  findings cache shared between projects or tenants (the Postgres backend). Identical
  content installed in another home, host or checkout still reuses the entry. Entries
  of the Go module cache and of Cargo's registry and git checkouts keep their
  module@version keys, since those stores verify their content. A dependency whose
  source cannot be read is scanned and not cached. Entries of the affected stores
  written by earlier versions are rescanned once.
- Warm `--scan-dependencies` runs now reuse cached dependency findings when only
  per-run diagnostics or shell bookkeeping differ. The findings-cache identity no
  longer includes `SCANOSS_PHASE_TIMINGS`, `SCANOSS_CPUPROFILE`, `SCANOSS_MEMPROFILE`,
  `SCANOSS_TRACE`, `SCANOSS_SCANNER_JOBS`, `_`, `OLDPWD`, `PWD`, `SHLVL` or login-session
  variables (`SSH_*` session, `GPG_TTY`, `TERM_SESSION_ID`, `WINDOWID`, `TMUX_PANE`,
  `XDG_SESSION_ID`). Before, a timings file named per run made every dependency a
  cache miss. Findings are unchanged. Every other environment variable still
  partitions the cache for scanners whose environment reads were not audited. Cache
  entries written by earlier versions are rescanned once.
- Dependency scans log the findings-cache outcome per lookup and store (hit, absent,
  disabled, no identity, read error, stored, not stored because incomplete) at the end
  of the dependency scan, and `SCANOSS_PHASE_TIMINGS` writes them as a
  `phase_note dependency_findings_cache` line. Debug logging prints a digest of each
  cache-identity component per dependency, so the component that split two runs' keys
  can be found by diffing their logs.
- Synthesized library entry-point assets (`crypto-finder.api-entry-point`) are now
  written in the same order on every run. Previously two scans of the same target
  could list them in a different order, so their reports were not byte-identical.
- The timeout retry now also covers files whose parsing the analysis engine's
  per-file time limit interrupted. Parsing counts against the first rule's
  limit, and a large C or C++ file can take longer than 5 s to parse on a busy
  host; the engine then reports a syntax error naming no rule, and no rule ran on
  the file. Those files now run every rule again with the retry's longer limit,
  like a file with three timed-out rules. Before, all of their findings were
  silently dropped, so scans of the same code differed from run to run (for
  example the Diffie-Hellman and ECDH findings in OpenSSH's `dh.c`, `ssh-sk.c`
  and `regress/misc/sk-dummy/sk-dummy.c`), with or without `--opengrep-mode core`
  and `--rule-prefilter imports`.
- A file the timeout retry still cannot finish runs once more, only for those
  files, with a longer per-rule limit: project scans retry at 30 s and then
  120 s; dependency scans retry at 120 s and then 255 s. On a very busy host
  the 30 s retry could still be too short to parse a large C++ file
  (Crypto++ `donna_64.cpp`), so its 72 findings came and went between runs.
- `--opengrep-mode core` now fails a scan over an invalid rule the way the
  `opengrep` CLI does. A rule `opengrep-core` cannot load (a misspelled key, an
  unknown language, a pattern or regex it cannot parse) used to be dropped
  silently, with the other rules' findings reported as a success; the scan now
  runs the CLI instead, which rejects the rules file (exit code 7, 8 or 2 as
  before). Rules the CLI itself skips, such as ones incompatible with the
  installed version, are still skipped.
- `--opengrep-mode core` no longer reports findings of rules whose severity is
  `INVENTORY` or `EXPERIMENT`; the CLI leaves those out of its output.
- In `--opengrep-mode core`, the `lines` text of a finding in a file with
  invalid UTF-8 now replaces each undecodable byte sequence with U+FFFD, as the
  CLI does, instead of folding a run of them into one.
- The dependency findings cache now keys core-mode scans on the `opengrep-core`
  binary that actually runs (the one `SCANOSS_OPENGREP_CORE` names, the one
  found beside the `opengrep` executable, or the one the CLI unpacked), and on
  the `opengrep` executable only when core mode will run the CLI instead. Core
  mode keys change once: the first `--scan-dependencies` run after upgrading
  scans dependencies again. `--opengrep-mode cli` keys are unchanged.
- A scan whose timeout expires, or that is interrupted with Ctrl-C, while
  OpenGrep rule timeouts are being retried now fails with the scanner timeout
  or cancellation error, as it does when the first run is stopped, instead of
  reporting the pre-retry findings as a successful scan. Dependency batch scans
  therefore see the failure and fall back to scanning the dependencies one by
  one, or fail them all on cancellation, rather than caching a cut-short report.
- A file OpenGrep timed out on keeps its timeout, and the report lists it under
  `incompleteFiles`, when the retry's output does not list the file among its
  scanned paths or name it in a result or an error (OpenGrep skipped it). Such
  a file was reported complete before, so a truncated report could be cached.
- `--exclude` patterns written relative to the working directory that name a
  directory below the scan target (`crypto-finder scan ./proj --exclude
  proj/vendor`) exclude it again. Since 0.36.2 scans run in the target
  directory over relative paths, which left such patterns matching nothing.
- Findings no longer depend on where the scanned project or dependency lies. opengrep
  1.30.2's taint results depended on the target's absolute path string (a class whose
  constructors delegate with `this(...)` reported a field-borne flow, for example
  `pbkdf2-detailed` on a key length, for some directory names and not others), so the same
  code found different assets under another `$HOME`, checkout path or mining job workspace.
  The opengrep adapter now runs every opengrep process, CLI and `--opengrep-mode core`
  alike, inside the scanned project with project-relative targets, and dependency scans
  inside the package store holding the dependency (crypto-finder's source cache, the Go
  module cache, Cargo's registry, the project directory above `node_modules`, the
  directory above `site-packages`), so opengrep sees each file by its place in the store,
  the same on every host; dependencies of one store still share a process. Report,
  findings and `--export-graph-fragment` paths and rule ids are unchanged. Which taint
  flows opengrep reports for a file can still change once when upgrading, since it now
  sees the relative path.
- `--exclude` patterns, the default exclusions and dependency test patterns no longer match
  directories above the scan target: a project checked out below a directory named like a
  pattern (`build`, `test`, `vendor`, `docs`, ...) was silently scanned without findings
  when given by an absolute path. In npm dependencies, `node_modules/` directories at any
  depth inside the package are skipped, as they are nested dependencies.
- `scan --rule-prefilter imports` no longer skips rules for libraries a file
  imports in a position it did not read: a Java import after another import or a
  block comment on the same line, a Rust `use` after an attribute such as
  `#[cfg(feature = "gcm")]` or inside `mod m { ... }`, a Python `import` or
  `from ... import` after `;`, a C `#include` after a block comment, and any
  first-line import in a file that starts with a UTF-8 byte order mark. A
  `metadata.imports` entry such as `javax.crypto.Cipher` is now satisfied by
  `import javax.crypto.*;`.
- `scan --rule-prefilter imports` no longer skips JavaScript and TypeScript rules
  guarded by a bare destructuring pattern such as
  `{..., $F, ...} = require("jsonwebtoken")`. OpenGrep reads that pattern as its
  leading brace alone, so it matches any object literal, and the prefilter now
  keeps such a rule wherever OpenGrep can match it. The SCANOSS rules no longer
  use this shape; it matters for custom rulesets that do.
- A rule that reaches the analysis engine's per-file time limit (5 s for the
  project scan, 30 s for dependency scans) now runs once more on that file with
  four times the limit, at least 30 s, and a file the engine gave up on after
  three timed-out rules runs every rule again. Findings the retry recovers are
  added and the file no longer counts as incomplete. Before, a busy host
  silently dropped such findings (for example PBKDF2 key sizes in Bouncy
  Castle's `PKCS12KeyStoreSpi`), so repeated scans of the same code could report
  different asset counts.
- Assets that two rules match at the same location now list their rules, and
  keep the first rule's match text, in a fixed order (location, then rule id)
  whatever order the engine reported them in. `--opengrep-mode core` orders
  results as the CLI does (by location, then rule id, not by rule), so both modes
  name the same first rule, e.g. for Bouncy Castle's `ISO9797Alg3Mac` in `DES.java`.

## [0.36.1] - 2026-10-09
### Fixed
- C and C++ findings in a component of another language now report `c` or
  `c++`, so C code bundled in a Python package no longer reads `python`.
- C and C++ test, benchmark and known-answer generator sources (`test.c`,
  `test_*.c`, `*_test.c`, `bench.c`, `genkat.c` and the `.cc`/`.cpp` forms) are
  skipped when the target has other C or C++ sources, so a library's self-tests
  are no longer reported as its cryptography. A target whose only C sources
  match these names is scanned in full.
- `StitchOptions.ChainEntrySignatures` now accepts every function the
  `crypto_entry_points` index publishes, root or not, in its canonical or
  erased spelling. Previously a published entry point that was not a root
  produced no chains, so filtering on it returned no findings.
- A stitch restricted by `ChainEntrySignatures` keeps the entry-point index
  complete for operations the restriction leaves without chains.
- The container images pin pydantic below 2.14, so the bundled semgrep
  1.145.0 starts again. With pydantic 2.14 it failed on startup with an
  `ImportError`.

## [0.36.0] - 2026-10-06
### Added
- Go package-level `const` declarations in another file of the same package, and C object-like `#define` literals in a locally included header (`#include "bits.h"`, nested up to eight levels), now carry `resolved_value` into the call graph, so a key size declared away from its call site resolves to `resolved_key_length`. Anything the build could bind differently (a name declared under two build tags or also as a `var`, `func` or `type`, a constrained file, a name defined in two headers, a conditional define or include, an include cycle past the bound, a redefinition in the including file) stays unresolved. A header that is only `#ifndef X / #define X 2048 / #endif` is now treated as an overridable default and gives no value. (#716)
- Diffie-Hellman and DSA parameter generation now resolves a key size through the call graph. C `DH_generate_parameters_ex`, `DH_generate_parameters` and `EVP_PKEY_CTX_set_dh_paramgen_prime_len` (prime length in bits), and Python `cryptography` `dh.generate_parameters(generator, key_size)` and `dsa.generate_parameters(key_size)`, positional or keyword, literal or constant, report `resolved_key_length` (for example 2048). The crypto rules publish DH parameter generation without a size because key agreement is outside their key-length primitives, so findings such as these previously carried none. (#716)
- The call graph now propagates Go `const` and C object-like `#define` literals into call arguments, so `rsa.GenerateKey(rand.Reader, bits)` with `const bits = 3072`, or `EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, BITS)` with `#define BITS 4096`, reports `resolved_value` `3072` or `4096` on the parameter, as Java `static final` and Python module constants already do. Go covers integer and string constants (untyped, or typed with an integer or string type) at package or function scope in the same file, and a local variable or parameter of the same name hides the constant. C covers a literal define in the same file that precedes the call and sits outside any `#if`, `#ifdef`, `#ifndef`, `#elif` or `#else` block; a define inside the file's own include guard still counts, but an `#ifndef BITS` default that `-DBITS` can override, or a define under `#if 0`, does not. A function-like macro, a name defined more than once or `#undef`'d, an expression or `iota` initializer, and a constant declared in another file give no value.
- Key length now resolves for Node.js `crypto.generateKeyPair`, `crypto.generateKeyPairSync`, `crypto.generateKey` and `crypto.generateKeySync` (imported as `crypto` or `node:crypto`, whole module or destructured) when the options argument is an object literal. The key type, a string literal, selects the property: `modulusLength` for `'rsa'`, `'rsa-pss'` and `'dsa'`, `primeLength` for `'dh'`, `length` for `'aes'` and `'hmac'` (all in bits), and `namedCurve` for `'ec'`, whose curve name (`'prime256v1'`, `'secp384r1'`, `'P-521'`) resolves to its field size. The value is reported as `supporting_calls[].supporting_call.resolved_key_length`. A key type or size held in a variable, an options object held in a variable or built with a spread or a computed key, a non-literal size, and a callback written as an arrow function on the same line as the call all report no key length. A new contract field, `contributes.argument_property`, names the object property a derivation reads; it is valid only in Node contracts. (#716)
- The call graph now resolves a Python call argument that names a local variable, so `bits = 2048; rsa.generate_private_key(65537, bits)`, `size = 3072; dh.generate_parameters(2, size)` and `c = ec.SECP521R1(); ec.generate_private_key(c)` report `resolved_key_length` `2048`, `3072` and `521`, as Python module constants and inline curve constructors already do. A local resolves only when every binding of that name in the function is an assignment of the same integer literal or zero-argument constructor call, wherever the assignments sit. A second assignment of another value, an augmented assignment, a loop, `with` or `except` target, tuple unpacking, a walrus, a parameter or comprehension target of the same name (in the function, a nested `def` or a `lambda`), an import, a nested `def` or `class` of that name, `global`, `nonlocal`, `del` or a `match` capture gives no value, and a local never falls back to a module constant of the same name. Class attributes such as `self.BITS` are not resolved.
- A Python module-level constant now resolves as a call argument only when every module-level binding of the name, and every `global` rebinding anywhere in the file, is the same integer literal or zero-argument constructor call. A later reassignment, loop, `with` or `except` target, `del`, augmented assignment, unpacking, `def`, `class`, `match` capture, import alias, walrus or `global` rebinding now gives no value instead of the first constant. A module-level curve constructor such as `C = ec.SECP521R1()` resolves the same way.
- Python module constants are also given up when the file can rebind names dynamically: a `from m import *` after the constant, `exec(...)`, `globals()`, `vars()` or `locals()`, or `setattr` on the module object, anywhere in the file. A stored constructor call (`C = ec.SECP521R1()`) resolves only through a dotted name whose root is an import that no local name hides.
### Fixed
- Bouncy Castle EC key generation now reports the curve's field size when the curve is named by a string literal. `ECNamedCurveTable.getByName("secp256r1")` (and the `SECNamedCurves`, `NISTNamedCurves`, `TeleTrusTNamedCurves` and `CustomNamedCurves` lookups) reports 256, and the size follows the `X9ECParameters` through `p.getCurve()`, `p.getG()`, `new ECDomainParameters(p)` or `new ECDomainParameters(curve, g, n[, h])` and `new ECKeyGenerationParameters(domain, random)` to `ECKeyPairGenerator.init(params)`. The JCA with the Bouncy Castle provider reports the same for `KeyPairGenerator.initialize(ECNamedCurveTable.getParameterSpec("secp384r1"))` and `initialize(new ECNamedCurveGenParameterSpec("secp256k1"))`. The size is the curve's field size, the same unit as `ECGenParameterSpec`, not the bit length of the group order that `ECKeyGenerationParameters.getStrength()` holds. A curve name that is not a literal, that the table does not list, or an object whose parts come from lookups of different curves reports no key length. (#716)
- A Java key size is now traced one more hop through local variables, so a size reaches a generator through a getter chain such as `p.getCurve()`; `source_nodes` of Java calls can nest one level deeper. When several key-size producers sit behind one argument and disagree, the call reports no key length instead of the first one found. (#716)
- A Java local or parameter that the method writes again after its declaration (plain, compound or `++`/`--` assignment, in any branch, loop or block) no longer gives its declaration's value as a source. This applies to every traced Java argument source, not only key sizes: algorithm and mode arguments and the values a caller propagates into a parameter lose the declaration's value too, so `argument_expression` keeps its text but `source_nodes` and `resolved_value` stay empty for such a variable. `int n = 128; n = 256; kg.init(n)` and a reassigned `ECGenParameterSpec` used to report the first value; they now report no key length. A write inside an anonymous class body does not count against the enclosing method's variable of the same name. (#716)
- A finding on a line where an anonymous function also starts is now attributed to the function that encloses the call, not to the callback. `crypto.generateKeyPair('rsa', { modulusLength: 2048 }, (err, pub, priv) => {` used to lose its `crypto_call` and `supporting_call_ids` (so no `resolved_key_length`), or report the user's call inside the callback as `matched_operation`. Function containment now uses the finding's start column as well as its line: a function that starts later on the finding's line does not contain it. Function spans carry start and end columns for every parser (a Java method or constructor starts at its first modifier on the signature line, so a rule match beginning at `public` is still inside it); a finding or function without a column is still judged by line. Findings on such lines get a different `occurrence_key`, because the key names the containing function. (#722)
- Go `crypto/ecdh` key generation now reports the curve's size: `ecdh.P256().GenerateKey(rand.Reader)` reports 256, `ecdh.P384()` 384 and `ecdh.P521()` 521, and so does `NewPrivateKey` on those curves. The curve is read from the receiver, either the chained call or a local variable bound once (`c := ecdh.P256(); c.GenerateKey(r)`). A curve passed in as a parameter, a variable that is reassigned or has its address taken, and `ecdh.X25519()` still report no key length. Contracts can now mark the receiver as the source of a key size with `receiver: true`. (#716)
- Key length now resolves for key generation whose size is named by a parameter rather than passed as a number. Go `dsa.GenerateParameters(&p, rand.Reader, dsa.L2048N256)` reports 2048 (L1024N160 is 1024, L2048N224 and L2048N256 are 2048, L3072N256 is 3072). Go `ecdsa.GenerateKey(elliptic.P256(), rand.Reader)` and Python `ec.generate_private_key(ec.SECP384R1())` report the curve's field size (P-224 to P-521, the SECP, SECT and Brainpool classes in `cryptography`). Bouncy Castle `new RSAKeyGenerationParameters(e, random, 3072, certainty)`, `DSAParameterGenerationParameters`, and `DSAParametersGenerator`, `DHParametersGenerator` and `ElGamalParametersGenerator` `.init(size, certainty, random)` report their strength in bits, and a generator's `init(params)` reads it from the parameter object. A curve name or parameter set the tables do not list, and a curve held in a Python local variable, still report no key length. A new contract derivation, `argument_parameter_set_bits`, reads the DSA constant. (#716)
- Java `KeyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"))` no longer exports the `initialize(int)` overload's signature. The contract's `int` parameter type was stamped onto the `AlgorithmParameterSpec` overload, so the call read the curve name as a size and reported `provenance: "unknown"` while the spec constructor reported 256. A call whose argument is an object no longer takes a primitive contract's parameter types, and its size now comes from the spec and agrees with the constructor. (#716)
- Go and C contracts that carry no `parameter_types` now resolve a literal key-size argument positionally, on terminal and supporting calls alike. Every Go, C and C++ `keySize` contract parameter was audited against the library's headers and docs, and byte counts no longer read as bits. `derivation: argument_byte_length` now applies to HACL* HMAC `key_len`, libsodium and Monocypher BLAKE2 key lengths, LibTomCrypt (`*_setup`, `*_init`, `*_memory`, `rsa_make_key`), NSS (`PK11_KeyGen`, `PK11_TokenKeyGen`, `PK11_Derive`, `PK11_UnwrapSymKey`, `PK11_CreatePBEV2AlgorithmID`), wolfSSL (`wc_AesSetKey`, `wc_HmacSetKey`, `wc_curve25519_make_key` and the other symmetric, MAC, KDF and Curve/Ed25519 key-size arguments), and the golang-fips and Microsoft `PBKDF2` key length. For example `wc_AesSetKey(aes, key, 16, ...)` reports 128 bits, not 16. The `keySize` contribution was removed where the unit was unclear (wolfSSL `wc_ecc_make_key*`, `wc_ecc_set_curve`, `wc_ed448_make_key` and LibTomCrypt `ecc_make_key`), so those report no key length instead of a wrong one. Bit-count arguments such as `RSA_generate_key_ex`, `EVP_PKEY_CTX_set_rsa_keygen_bits`, `rsa.GenerateKey` and `wc_MakeRsaKey` and the sigstore RSA signer-verifier constructors are unchanged. (#716)
- Legacy pyca `cryptography` `ec.generate_private_key(curve, default_backend())` (backend passed positionally, required before 3.1) now reports the curve's key size, like the one-argument and `curve=..., backend=...` forms. The supporting call's `canonical_signature` for the two-argument form is the typed `(EllipticCurve, typing.Any)` shape. (#716)
- Legacy pyca `cryptography` calls that pass `backend` (required before 3.1) now report a key size: `rsa.generate_private_key(65537, 2048, default_backend())` or with `backend=`, `dsa.generate_private_key(2048, backend)`, `dsa.generate_parameters(2048, backend)` and `dh.generate_parameters(2, 2048, backend)`. Positional `dsa.generate_private_key(2048)` resolves too. For `rsa.generate_private_key`, `dsa.generate_private_key`, `dsa.generate_parameters` and `dh.generate_parameters`, the supporting call's `canonical_signature` changes from the untyped `(?, ?)` form to the typed form (`builtins.int` per parameter), so a consumer that keyed on the old string must read the new one. (#716)
- Python `rsa.generate_private_key(65537, 2048)` and `rsa.generate_private_key(65537, KEY_SIZE)` with positional arguments now report `resolved_key_length`; only keyword calls (`key_size=2048`) did before. (#716)
- Findings whose rule-matched call is itself the key-size call now carry `resolved_key_length`. Python `rsa.generate_private_key(key_size=2048)` or `key_size=KEY_SIZE`, Go `rsa.GenerateKey(rand.Reader, 2048)`, C `RSA_generate_key_ex` and `EVP_PKEY_CTX_set_rsa_keygen_bits`, and Java `KeyPairGenerator.initialize(2048)`, `initialize(BITS)` and `new RSAKeyGenParameterSpec(3072, F4)` previously reported no size, because only supporting calls were evaluated. The matched call is now emitted as a supporting-call entry, so consumers that join `finding_graphs[].supporting_call_ids` to `supporting_calls[].supporting_call.resolved_key_length` read the size with no change. A rule-declared `keyLength` that disagrees keeps both values (`rule_declared_bits`, `rule_conflict`). The schema is unchanged. Go and C contracts without `parameter_types` now resolve a literal key-size argument positionally on supporting calls too. (#716)

## [0.35.2] - 2026-10-05
### Fixed
- Python symbols are no longer prefixed with the `pyproject.toml` project name,
  so they match their import path (`cryptography.fernet.Fernet.encrypt`).
  Python components scanned with a `pyproject.toml` need a re-mine
  (`graph-algo-8`).

## [0.35.1] - 2026-10-05
### Added
- `scan --scanner-jobs <n>` (or the `SCANOSS_SCANNER_JOBS` environment
  variable) sets the parallel jobs of the primary scan's OpenGrep process.
  The default `0` keeps OpenGrep's own default of one worker per detected
  core, the flag wins over the variable, and a `--jobs` passed to the scanner
  directly still wins over both. Set it when several scans share a host: with
  8 concurrent scans on 16 cores, `--scanner-jobs 2` used about a fifth of the
  CPU, finished about three times sooner, and kept findings that the default
  lost to OpenGrep rule timeouts. Findings and cache keys do not change.
- `annotate` accepts the same `--scanner-jobs <n>` flag and honors
  `SCANOSS_SCANNER_JOBS` for its OpenGrep detection process, so a host that
  exports the variable bounds both `scan` and `annotate`.
### Changed
- `scan` and `annotate` keep the results of the `opengrep --version` and
  `opengrep scan --help` checks under `~/.scanoss/crypto-finder/cache/opengrep-probes`,
  so a later run of the same OpenGrep binary skips them (about 1.5 s per run).
  Entries are keyed by the binary's path, size, modification time and
  contents, so an updated or replaced binary is checked again, and an
  unusable entry or cache directory falls back to running the checks.
- A scan parses each rule file once while loading rules and once for the rule
  graph passes, instead of twice each, which saves about 0.5 s per run
  with the default ruleset. Output is unchanged.

## [0.35.0] - 2026-10-04
### Added
- With an API key configured, `scan --scan-dependencies` takes a dependency's findings from the SCANOSS API (`POST /v3/cryptography/reachability/component`) when the findings cache does not hold it, instead of scanning it: the findings the mining service published for that package version, as served, including the closest mined patch of the same minor version. Dependencies the API has not mined, or any API error, are scanned locally; a refused key or an API that does not offer the endpoint stops the lookups after the first answer. Call chains, conditioned findings and reachability are still computed from the local sources. Each lookup sends the dependency's purl and version to the API. `--no-dependency-findings-api` scans every dependency locally.
- Interim report format 1.7: a per-value asset, one a rule's parameter condition specialized to a resolved value such as `param[0]==HmacSHA256`, carries that value in the new optional `conditioned_value` field. The value is part of the asset's `finding_id` and `occurrence_key`, so findings published by one scan and read by another, such as dependency findings taken from the SCANOSS API, keep one identity per value instead of collapsing the values of one call into one. Every other asset omits the field. `pkg/graphfrag.FindingsSchemaVersion`, the version consumers validate a findings.json against, is now the interim format version and also moves to 1.7; the envelope it renders from graph fragments leaves the new fields out.
- Interim report format 1.7 also carries `terminal_start_col` and `terminal_end_col` on an asset matched on an argument span, such as `new KeyParameter(key)` inside `cipher.init(...)`: the columns of the call that encloses it. A report read back by another scan then locates the same crypto call, so the asset keeps its `occurrence_key`. Every other asset omits them.
- The stitched callgraph export now carries `root_kind` on the first frame of
  each chain and `analysis.no_callers_only` on each finding, with the meaning
  they have in the live export. A root reads `main` or `framework_entry` when
  the scan that produced the fragment recognized it as an entry point, and
  `no_callers` when it did not and nothing in the stitched graph calls it.
  `no_callers_only` is `true` when every root that reaches the finding is a
  `no_callers` root. The graph-fragment export records this: the schema is now
  `graph-fragment-1.14`, with `entry_kind` on the functions a scan recognized as
  entry points and `scan_metadata.entry_kinds` saying the scan recorded them. A
  fragment from an earlier version (or one re-encoded without entry kinds)
  still loads and stitches with the same verdicts, but its roots carry no
  `root_kind` and its findings never claim `no_callers_only`, since a framework
  entry the scan could not mark would otherwise read as `no_callers`.
- `graphfrag.GraphAlgoVersion` is now `graph-algo-7` (was `graph-algo-6`): the
  structural graph now holds each function's entry kind. A consumer that caches
  structural graphs under `scan_metadata.graph_algo_version` must re-mine to get
  `root_kind` and `no_callers_only` on the stitched export.
### Changed
- Every finding that has a call graph now carries an `occurrence_key`, so a
  consumer that joins assets to finding graphs on `(finding_id,
  occurrence_key)` can attach all of them. Findings synthesized from library
  API contracts (rule id `crypto-finder.api-entry-point`) and rule matches
  with no call to anchor, such as a cast or a declaration of a certificate
  type, were left without one; they are now keyed by the function that holds
  them and their position. Findings that already had a key keep it.
- Variants of one library entry point are now separate findings. A contract
  that specializes an API by an argument type (for example `PBKDF2-SHA-256`
  and `PBKDF2-SHA-1` selected by the digest passed to the constructor) or by
  a variant such as `ECDSA` and `ECDSA-deterministic` used to give every
  variant one shared `finding_id`; each variant except the base now has its
  own `finding_id` and `occurrence_key`, derived from its `algorithmName`,
  `algorithmHashFunction` and `parameterCondition`, so other edits to a
  contract do not change them. The base entry point keeps its `finding_id`. Variants still share the function-level call chains of their
  declaration; per-type chain filtering is not applied. The identities of the
  keyless findings and of the variants change once, on the first scan with
  this release. No call graph algorithm changed, so `graph-algo-7` still
  covers it.
### Fixed
- A call that a conditioned rule already matched is no longer reported twice.
  When the scanner reports a rule and the resolved value specializes that
  same rule at the same location, the per-value asset is kept and the
  scanner's copy is dropped, so findings such as hash algorithms in Java and
  Python no longer appear in duplicate. The per-value asset survives because
  its call chains and verdict come from the routes that carry its own value,
  where a scanner pattern covering several values mixes their routes. The
  finding IDs of those duplicates change once. A scanner match whose value is
  not specialized is kept.
- `scan --scan-dependencies` now gives every asset a `finding_id`, as the interim contract states, also without `--export-callgraph` or `--export-graph-fragment`. Assets added after the dependency phase, such as library entry points and per-value assets, had none unless an export was requested. The `--progress` stream of such a scan now reports the `finding_ids` pass.
- JavaScript and TypeScript call graph: a member call on a chained or
  unresolved receiver, such as `crypto.createHash('md5').update(x).digest('hex')`
  or `param.digest()`, is no longer bound to a module function of the same name.
  That false edge made unrelated functions appear as callers of the function.
  A call on an inline `require('./x')` receiver, such as
  `require('./x').digest(v)`, now binds to the function the required module
  declares, as an import binding does, instead of to a function of the calling
  file.
  The structural graph of a Node scan loses those edges; `graphfrag.GraphAlgoVersion`
  `graph-algo-7` of this release covers this change, so a consumer that caches
  structural graphs under `scan_metadata.graph_algo_version` must re-mine. The
  wire schema is unchanged.
- Two calls of the same API in one statement that spans lines, such as
  `a ? SSLContext.getInstance(p) : SSLContext.getInstance(p, q)`, no longer
  share an `occurrence_key`. The second call was matched to the first call's
  position, so both assets carried one key and one call graph. Each call now
  has its own key and finding graph. Only the keys of calls that collided
  change, and only the later call of each pair; every other `occurrence_key`
  is byte-identical. `finding_id` is unchanged: it hashes file, start line and
  rule, so such a pair still shares it and is told apart by
  `(finding_id, occurrence_key)`.

## [0.34.0] - 2026-10-03
### Added
- `--progress` reports the passes between the dependency phase and the written report as phases of their own, each with `started` and `completed` events and `duration_ms`: `entry_points` and `conditioned_findings` when a call graph exists, `finding_ids` when an export is requested, `occurrence_keys`, `oid_projection`, and `output`, the write of the findings report. The five report passes are children of `export` when the export built its own call graph, and children of `scan` otherwise. `output` is a child of `scan`. Before, these passes ran without events, so on a large Go target the reported phases covered less than half of the scan's wall time. `schemas/scan-progress-schema.json` lists the new phase names. Phase names are now an open set within schema version `1`, as skip reasons already were, so a consumer must accept a phase it does not track. The hidden diagnostic flags `scan --cpuprofile <file>` and `--memprofile <file>` write a pprof CPU profile of the whole scan and a heap profile taken after a GC at its end. A path that cannot be created fails before the scan starts, with `output_write_failed`.
### Changed
- `--scan-dependencies` now scans the dependencies the findings cache does not
  hold in batches: each dependency worker runs one OpenGrep process over
  several dependency source roots instead of one process per dependency, so
  the rules load once per batch instead of once per dependency. Cache lookups
  and cache writes stay per dependency, and a dependency whose scan stopped at
  a time or memory limit is still reported and left uncached on its own. Each
  dependency's findings, finding IDs and provenance are the ones a scan of
  that dependency alone produces; a batch never holds a root nested under
  another of its roots, so an npm dependency's nested `node_modules` exclusion
  never hides another dependency. Batches hold at most 16 roots, are balanced
  by source bytes so the workers finish together, give a very large dependency
  a process of its own, and get the single-scan `--timeout` once per
  ceil(roots / jobs). When a batch's process fails, times out or returns
  unreadable output, its dependencies are scanned one by one, so one faulty
  dependency fails only itself. A single dependency and the primary project
  scan are unchanged.
- `--scan-dependencies` now shares the CPU cores between concurrent dependency scans. When two or more dependency scans run at once, each OpenGrep run gets `--jobs` set to the CPU cores divided by the number of concurrent scans, which `--dep-workers` bounds. Before, every run used OpenGrep's default of one job per detected core, so the default 8 concurrent runs asked for 8 jobs per core. Under that contention OpenGrep's per-file timeouts dropped findings in large bundled files: 8 concurrent scans of one npm package each returned 14 of its 28 findings, and now return all 28. On a 50-package npm project the dependency phase went from 150 s to 120 s. A single dependency scan and the primary project scan keep OpenGrep's default. The job count is not part of the dependency findings cache key.
- When a finding has more routes than the chain budget
  (`--export-callgraph-max-chains`), the kept `call_chains` now show distinct
  routes of every evidence tier before variants: tier by tier, one route per
  chain root and one route through each library whose sequence of libraries no
  kept chain shows, then further routes. The first chain is still the
  strongest route. On a Java project with 2,674 dependency findings at a
  budget of 4, the chains of reachable findings now cross 493 distinct library
  paths (213 before; a budget of 32 showed 412) and start at 261 distinct roots
  (224 before), with the same verdicts, a 68.5 MB export (66.7 MB before) and
  no slower export. Routes through each library are built from the graph, not
  found by enumerating routes, so findings with very many routes cost no more.
- Go `--scan-dependencies` now skips the dependency files that the host build excludes. Within each imported package, detection and the dependency call graph read only the Go files the build compiles for the machine running the scan (its `GOOS`, `GOARCH`, build tags and `CGO_ENABLED`): a file for another platform such as `*_windows.go` or `*_darwin.go` on Linux, a file whose build tag is not set, and a `//go:build ignore` generator are no longer scanned, and findings in them are no longer reported. Non-Go files in a package directory, which no Go rule matched, are no longer passed to detection either. On step-ca the dependency findings drop from 1183 to 1176, all 7 in excluded files (`root_darwin.go`, `rootcerts_darwin.go`, `tpm_windows.go`, and the `//go:build ignore` files `root_darwin_arm_gen.go` and `x509_test_import.go`); findings in compiled files are unchanged. A project importing `modernc.org/libc`, which ships one 4 MB generated file per platform, parses one of them instead of eight: on a small module importing it, the dependency call graph drops from about 54 s to 6.5 s, the scan from about 69 s to 18 s and peak memory from about 3.4 GB to 1 GB. Findings cache entries for Go dependencies are keyed by the files scanned, so entries written by earlier versions are not reused. The structural graph of a Go scan with dependencies no longer holds functions from excluded files; `graphfrag.GraphAlgoVersion` `graph-algo-6` of this release covers this change.
- Go `--scan-dependencies` now scans only the imported packages of each dependency module, not the whole module. A Go program contains only the packages it imports, so detection and the dependency call graph read the files directly in the directory of each package in the production import closure, and not a module's other packages, including the subdirectories of an imported package. Findings in imported packages are unchanged; findings in packages nothing imports are no longer reported. On step-ca (155 Go modules) the dependency phase drops from about 190 s to 28 s, the whole scan from about 240 s to 40 s and peak memory from about 10 GB to 0.7 GB, with 1183 dependency findings instead of 1895. Build constraints are evaluated for the scanning host, as for the module inventory, so a package imported only on another operating system or architecture is not scanned. Findings cache entries for Go dependencies are keyed by the files scanned, so entries written by earlier versions are not reused. With fewer dependency files in the call graph, a finding whose file shares its name and directory suffix with a file of a non-imported package now resolves its containing function more often, so some findings gain or change an `occurrence_key` (28 of 1435 assets on step-ca). Other ecosystems are unchanged.
- `graphfrag.GraphAlgoVersion` is now `graph-algo-6` (was `graph-algo-5`). The structural graph of a Go scan with dependencies no longer holds functions, edges or dispatch targets from packages the program does not contain, and this version also covers the Go, Node and Python call-resolution and Go interface-dispatch changes listed under Fixed. Fragments produced by earlier versions are not interchangeable with new ones, so a consumer that caches structural graphs under `scan_metadata.graph_algo_version` must re-mine. The wire schema is unchanged.
- Go `--scan-dependencies` now inventories the production import closure, the modules that provide a package imported directly or transitively by a non-test package of the project, instead of every module `go list -m all` reports. Modules required only by `_test.go` files or by build-tagged tool files such as `tools.go`, and requirements nothing imports, are no longer resolved or scanned, so fewer dependencies are scanned and reported: crypto-finder's own module goes from 111 to 44. Build constraints are evaluated for the scanning host's `GOOS`, `GOARCH` and build tags, and `--include-tests` does not widen the inventory. A package the go tool cannot load, such as one whose module is missing from the module cache while offline, is now skipped with a warning instead of failing Go dependency resolution with `dependency_resolution_failed`.
- Detection now loads the language-filtered rules from one merged YAML file
  instead of one file per rule file. This applies to the project scan and to
  every `--scan-dependencies` scan, for `--rules-dir`, `--rules` and the
  cached remote ruleset. OpenGrep loads each config file separately on every
  run, so each run starts faster: with the 709 rule files (3,696 rules) a
  Java, Python and JavaScript project needs, rule loading went from 45.7 s to
  32.5 s and from 138 s to 43 s of CPU on a busy host, and peak scan memory
  went from about 2.3 GB to 1.8 GB. Each npm dependency run loaded its rules
  in 24.7 s instead of about 30.5 s. Findings and rule IDs are unchanged. The
  dependency findings cache key changes once, so the first dependency scan
  after upgrading rescans dependencies. An OpenGrep error about a merged rule
  names a line of `merged-rules.yaml`; `--debug` logs the line where each
  source rule file starts in that file.
- `--scan-dependencies` on Node projects now scans only the production dependency tree. Packages that `package-lock.json` marks as development-only, such as test runners and the packages they pull in, are no longer scanned or placed in the dependency graph, even when they are installed. Findings in them are no longer reported. `devOptional` packages and the project's own workspace packages are still scanned. The new `--include-dev-dependencies` flag restores the previous behavior.
- OpenGrep scans load their rules about seven times faster. The filtered rules handed to OpenGrep are now written as JSON text, which OpenGrep parses far faster than YAML. With the JavaScript and TypeScript rules (about 1,600), each OpenGrep run spent about 17 s loading rules and now spends about 5 s. Every scan runs OpenGrep at least once, and dependency scans run it once per batch. Findings, rule IDs and metadata are unchanged. A rule file whose YAML has no JSON form with the same meaning (for example a number written `0x10`, or an alias) is still passed to OpenGrep on its own, as before.
### Fixed
- A finding now binds only to functions of the file it names, in the artifact it was found in: the scanned project, or the dependency its `dependency_info` names. Before, a finding matched any call-graph file whose path ended with the finding's path, and the tightest such function won. A finding in `util/seal.go` of one dependency could bind to `util/seal.go` of another dependency or to the project's `vendored/util/seal.go`, and in the callgraph and graph-fragment exports `symmetric.go` also matched `asymmetric.go`. The wrong function then gave the finding its `occurrence_key`, `call_chains`, reachability and `function_key`, and could specialize the finding by that function's arguments. On `step-ca`, 146 of 1,385 findings with a call chain were bound to another file, 133 of them in another artifact; on `powerauth-crypto`, 3 BouncyCastle findings were bound to the `META-INF/versions/15` copy of their file. A finding of a dependency the scan has no source directory for binds to nothing and reads `unresolved_reason: "no_containing_function"`. A rule-backed crypto entry point is now suppressed only by a finding in the declaring method's own file. `annotate` keeps its fallback for finding paths an imported fragment does not name exactly, but it now matches whole path segments.
- Occurrence keys and both exports no longer spend time proportional to the number of dependencies for each call-graph file. On `step-ca` with 155 dependencies, the `occurrence_keys` phase takes 20 ms instead of 0.8 s and `export` 1.3 s instead of 6.8 s.
- `--scan-dependencies` now scans source files inside Git-ignored dependency directories such as `node_modules`. Before, a resolved dependency whose directory the project's `.gitignore` excluded was reported as scanned with zero findings, because detection skipped every file in it. Only resolved dependency roots override Git ignore rules; the primary project scan still honors them.
- `convert` now maps the Java cipher padding names `PKCS5Padding`, `PKCS7Padding` and `NoPadding` to the CycloneDX CBOM padding values `pkcs5`, `pkcs7` and `raw`, and accepts the CycloneDX values in any letter case with surrounding whitespace. Before, `convert` failed CycloneDX 1.7 schema validation, and wrote no CBOM, for any finding that carried a Java padding name. Unrecognized values such as `ISO10126Padding` still fail strict validation.
- Large generated source files no longer stall the call graph. Anchoring each call to its place in the syntax tree took time proportional to the number of sibling statements around it, so a file with thousands of package-level declarations or statements in one function grew quadratically. The 4 MB `ccgo_linux_amd64.go` of `modernc.org/libc` (about 130,000 calls) now parses in 6 s instead of more than 13 minutes, so a Go project that imports `modernc.org/libc` or `modernc.org/sqlite` in production code finishes its dependency call graph. The fix applies to every language: Python module-level code and JavaScript top-level code had the same quadratic cost. Occurrence keys and call anchors are unchanged.
- Node `--scan-dependencies` now scans each dependency with JavaScript and TypeScript rules only. Before, every Node dependency received the whole ruleset, so the scanner compiled every language's rules once per dependency (1311 rule files instead of 111 on the current ruleset) and language detection walked each dependency directory first. Go, Java, Python and Rust dependencies already received only their own language's rules.
- `--scan-dependencies` no longer loses findings silently when OpenGrep stops a rule at its time limit. Dependency scans now pass `--timeout 30` instead of OpenGrep's default 5 s per rule and file. Before, a loaded host made the default fire on large bundled files and their findings were dropped without a warning: on one 50-package npm project, 4 of 6 loaded runs returned 64 of its 74 dependency findings. With the new limit, 6 of 6 returned all 74, and the scan took about 3% longer under that load. A dependency whose scan still stops at a time or memory limit keeps its partial findings, is logged as a warning that names the dependency and the files, and is no longer written to the dependency findings cache, so the next scan retries it. The primary project scan keeps OpenGrep's default timeout and logs the same warning for its own files.
- With `--progress`, the completed `dependencies` phase now carries `deps_incomplete`, the number of scanned dependencies whose scan stopped at a time or memory limit, and the completed `detection` phase carries `files_incomplete`, the number of files the primary scan stopped analyzing. Both are optional within scan-progress schema v1. Neither changes the exit status.
- Python `--scan-dependencies` now scans every top-level package and module a distribution installed, the same ones on every run. A distribution with several, such as `configobj` (`configobj` and `validate`), `PyYAML` (`yaml` and `_yaml`) or setuptools (`setuptools`, `pkg_resources` and `_distutils_hack`), was scanned and added to the call graph for only one of them, picked at random per run, so findings and call-graph functions changed between runs of the same version on the same environment. A distribution whose randomly picked name was a module file, and every distribution that is a single module file, such as `six` or `typing_extensions`, was skipped. These distributions now have `site-packages` as their root and list the files of each of their packages and module files, so their finding paths start with the package name (`validate/__init__.py`, `six.py`) where they were relative to the one package picked, and their `finding_id` values change accordingly. A distribution with exactly one package directory is unchanged: same root, paths, `finding_id` values and findings cache keys. On Certbot, 7 distributions (`configobj`, `PyYAML`, `google-api-python-client`, `six`, `typing_extensions`, `ConfigArgParse`, `google-auth-httplib2`) gain the roots they were missing, and on a larger environment 20 do, including setuptools, `attrs`, `pytest` and `python-apt`, for about 2% more files scanned. With the Semgrep scanner, a dependency limited to some files of its directory (a Go module's imported packages, a Python namespace distribution's own files, or a distribution rooted at `site-packages`) now keeps only the findings in those files, instead of every finding in the directory. The structural graph of a Python scan with such distributions changes; `graphfrag.GraphAlgoVersion` `graph-algo-6` of this release covers it.
- Python `--scan-dependencies` now attributes each file in a namespace directory to the one distribution that installed it. Distributions that install into one namespace directory, such as `protobuf`, `googleapis-common-protos`, `google-auth` and `google-api-core` with `google/`, all resolved to that directory, so each of them scanned the whole namespace and every finding in it was reported once per distribution, under the wrong distribution for all but one of the copies. Each distribution now scans and adds to the call graph only the files its `*.dist-info/RECORD` lists; a distribution without a RECORD owns the files no other distribution lists. Each such finding is reported once, under its owner, with the same file path, lines and `finding_id` as the owner's copy before; the copies under the other distributions are gone. Call-graph functions, containing-function lookups and synthesized entry-point findings in a namespace directory name the distribution that installed the file. On Certbot the 333 files of `google/` were scanned 1332 times in 4 scanner processes and now 333 times, and its 140 findings, 35 per distribution, are now 35 (31 under `google-auth`, 4 under `protobuf`). Distributions with a directory of their own are unchanged. Distributions that share a directory and have no RECORD, such as Debian-packaged `lazr.uri` and `lazr.restfulclient`, still each report the files no RECORD claims. The structural graph of such a scan changes; `graphfrag.GraphAlgoVersion` `graph-algo-6` of this release covers it. Findings cache entries for namespace distributions are keyed by the files scanned, so entries written by earlier versions are not reused.

## [0.33.0] - 2026-10-02
### Added
- C callgraph contracts for TinyCrypt 0.1 through 0.2.8: AES-128 key schedules, block, CBC and CTR operations, AES-128-CCM in both the 6- and 7-argument forms, AES-128-CMAC, HMAC-SHA-256 and SHA-256, HMAC_DRBG and CTR_DRBG, and the P-256 key generation, ECDH and ECDSA functions under both their v0.2.0 and v0.2.7 names. The micro-ecc-compatible `uECC_*` functions keep their existing micro-ecc contracts. `tc_hmac_set_key` contributes its key size and `tc_ccm_config` its tag length as parameter roles.
- C callgraph contracts for intel-ipsec-mb 0.52 through 2.x: manager allocation and initialization, the job and burst APIs (`IMB_GET_NEXT_JOB`, `IMB_SUBMIT_JOB`, `IMB_FLUSH_JOB`, ...), AES key expansion and CMAC/XCBC subkey generation, the direct AES-128/192/256-GCM precompute, streaming and one-shot macros, and the direct SHA and one-block hash macros. Consumers call the `IMB_*` manager macros, so they are contracted by macro name and arity.
- Node callgraph contracts for sodium-plus 0.1 to 0.9: `SodiumPlus.auto()` and `new SodiumPlus(backend)` are factories that type the facade, and its awaited `crypto_*` and `randombytes_*` methods (AEAD, secretbox, box and sealed box, secretstream, signatures, MACs, key exchange, KDF, password hashing, scalar multiplication, key generation) are operations at every optional-parameter arity. Splitting a keypair is an output, the generichash and secretstream states are factories, and the key classes (`CryptographyKey`, `X25519SecretKey`, `X25519PublicKey`, `Ed25519SecretKey`, `Ed25519PublicKey`) are factories. The byte helpers (`sodium_*`) are not declared.
- Node callgraph contracts for otplib 6.x to 13.x and `@otplib/core` 12.x and 13.x: the `authenticator`, `totp` and `hotp` instances (and the `otplib/authenticator`, `otplib/totp` and `otplib/hotp` subpath modules) and the 13.x `generate`, `generateSync`, `verify`, `verifySync` and `generateSecret` functions are operations; the 13.x `TOTP`, `HOTP` and `OTP` classes and the `@otplib/core` `HOTP`, `TOTP` and `Authenticator` classes are factories whose `generate`, `verify`, `check` and `generateSecret` calls are operations; `hotpToken`, `hotpCheck`, `totpToken`, `totpCheck`, `totpCheckWithWindow` and the authenticator helpers are operations. Provisioning-URI and Base32 helpers are not declared.
- Node callgraph contracts for web3: `new Web3(..)` is a factory and `Web3.utils` / the named `utils` export `keccak256`, `sha3`, `sha3Raw`, `soliditySha3` and `soliditySha3Raw` are operations, so a function that returns one of them carries the hash string as an inferred return. The `web3.eth.accounts` chain is not declared: the parser does not type a nested member receiver.
- Node callgraph contracts for snarkjs 0.2 and later: `groth16`, `plonk` and `fflonk` `fullProve`, `prove`, `verify` and `setup`, `zKey` `newZKey`, `contribute`, `beacon`, `exportVerificationKey` and the verify functions, the `powersOfTau` accumulator, contribution, beacon, `preparePhase2` and verify functions, and the 0.2 `original`, `groth` and `kimleeoh` `setup`, `genProof` and `isValid` are operations at every optional-argument arity. A function that returns one of their results now carries its type as an inferred return in the call graph export. Solidity and JSON export helpers and the `r1cs` and `wtns` helpers are not declared.
- Node callgraph contracts for sjcl 1.0.x (the npm default build): the `sjcl.cipher.aes`, `sjcl.hash.sha256` and `sjcl.misc.hmac` constructors are factories that type the object, so `encrypt`, `decrypt`, `update`, `finalize`, `mac` and `digest` called on it are operations; `sjcl.hash.sha256.hash`, `sjcl.misc.pbkdf2`, `sjcl.misc.cachedPbkdf2`, the `sjcl.mode.ccm`, `gcm` and `ocb2` `encrypt` and `decrypt`, `sjcl.encrypt`, `sjcl.decrypt` and `sjcl.random.randomWords` are operations at every optional-parameter arity. Codecs, JSON helpers and PRNG bookkeeping are not declared.
- Node callgraph contracts for web-push 3.x: `generateVAPIDKeys`, `getVapidHeaders`, `encrypt`, `generateRequestDetails` and `sendNotification` are operations at every optional-parameter arity and `setVapidDetails` is a config call. A function that returns one of their results now carries its type as an inferred return in the call graph export. `setGCMAPIKey` is not declared.
- Node callgraph contracts for ssh2 1.x: the `Client` and `Server` constructors are factories and `Client.connect` is an operation, `utils.parseKey` is a factory whose parsed key has `sign` and `verify` as operations and the PEM and SSH public-key accessors as outputs, and `utils.generateKeyPair` and `generateKeyPairSync` are operations. A parsed key and a client built in the same function type the calls made on them, so those supporting calls carry their lifecycle role. Channel, session and agent methods are not declared.
- Node callgraph contract for selfsigned 1.x to 5.x: `generate` is an operation at arities 0 to 2 and a function that returns its certificate bundle carries the type as an inferred return in the call graph export. The 1.x to 4.x callback form (three arguments) binds no result.
- Node callgraph contracts for node-ssh 2.x and later: the `NodeSSH` constructor, under the named export and the pre-10.0 default-export spelling, is a factory and `connect` is an operation returning the client.
- C callgraph contracts for libgcrypt 1.8 through 1.x: the cipher, digest, MAC and KDF handle lifecycles (`gcry_cipher_*`, `gcry_md_*`, `gcry_mac_*`, `gcry_kdf_*`), one-shot hashing and `gcry_kdf_derive`, S-expression construction, public-key key generation, signing, verification, encryption and decryption, and random bytes. The algorithm and mode arguments are operation-determining; cipher, MAC and derived key lengths contribute `keySize`, and IV, tag, iteration and output sizes are parameter roles.
- C++ callgraph contracts for POCO 1.14 and 1.15: on `Poco::JWT::Signer`, the key and algorithm setters are config and `sign` (algorithm operation-determining), `verify` and `tryVerify` are operations; the `Poco::Net::Context` TLS setters (certificate, private key, CA, minimum protocol, disabled protocols, extended verification, security level) are config on both `Context` and `Context::Ptr` receivers.
- C callgraph contracts for the libsodium algorithm-specific APIs (180 more): HMAC-SHA-2, SHA-256/512 and SHA-3 streaming, BLAKE2b, HKDF, the BLAKE2b KDF, Poly1305, Argon2i/id and scrypt, X25519, NaCl box/secretbox and their XChaCha20/XSalsa20 constructions, SipHash, Ed25519/Ed25519ph, the ChaCha20/Salsa20 stream family, the AES-256-GCM precomputation calls, ML-KEM-768, X-Wing, IPCrypt and the SHAKE/TurboSHAKE XOFs. `*_keygen`/`*_keypair`/`*_beforenm` are factories, `*_init` calls are config and the rest are operations; the Argon2/scrypt cost parameters, BLAKE2b sizes, KDF subkey id and HKDF/XOF output lengths are attributed.
- C callgraph contracts for libssh2 1.2 through 1.x: session creation and cipher/KEX preferences, the handshake, the negotiated methods and host-key hash as outputs, known-hosts checks, password, public-key, host-based and keyboard-interactive authentication, the SSH agent, channels and the publickey subsystem. Both the `_ex` functions and the convenience macros consumers call (`libssh2_session_init`, `libssh2_userauth_publickey_fromfile`, `libssh2_channel_open_session`, ...) are contracted. The method type of `libssh2_session_method_pref`/`_methods` and the hash type of `libssh2_hostkey_hash` are operation-determining.
- C++ callgraph contracts for Qt 5.15 and 6.x (qtbase): `QCryptographicHash` and `QMessageAuthenticationCode` `addData` are operations and `result`/`resultView` outputs, the static `hash` calls and `QPasswordDigestor::deriveKeyPbkdf1`/`deriveKeyPbkdf2` are operations whose algorithm argument is operation-determining (the PBKDF calls also report iterations and output length), `QSslConfiguration::defaultConfiguration` is a factory, the `QSslConfiguration` and `QSslSocket` setters are config, the `QSslSocket` handshake calls are operations, and `QSslKey`/`QSslCertificate` `toPem`/`toDer` are outputs.
- C++ callgraph contracts for stbrumme hash-library (hash_library_v7 and v8): `add` on `MD5`, `SHA1`, `SHA256`, `SHA3` and `Keccak` is an operation and `getHash` is an output.
- C++ callgraph contracts for OpenFHE 1.4 and 1.5: `lbcrypto::GenCryptoContext` and `lbcrypto::BinFHEContext()` are factories; on `lbcrypto::CryptoContext<lbcrypto::DCRTPoly>`, `Enable` and `EvalBootstrapSetup` are config and key generation, encryption, decryption, re-encryption, bootstrapping and EvalAdd/EvalSub/EvalMult/EvalRotate are operations; on `lbcrypto::BinFHEContext`, `GenerateBinFHEContext` is config (its parameter set is operation-determining) and key generation, encryption, decryption, gate evaluation and bootstrapping are operations.
- C callgraph contracts for libssh 0.5 through 0.x: the client session (`ssh_new`, `ssh_options_set`, `ssh_connect`), the negotiated cipher, MAC and key-exchange getters as outputs, public-key, agent and password authentication, key generation, import and export, OpenSSH certificates, the legacy key API, channels, and the server side (`ssh_bind_*`, `ssh_handle_key_exchange`). The key type of `ssh_pki_generate` is operation-determining and its size a `keySize` parameter role.
- C++ callgraph contracts for Microsoft SEAL 3.5 to 4.x: `seal::KeyGenerator` key creation, `seal::Encryptor` encryption and `seal::Decryptor` decryption and noise budget are operations, `Encryptor::set_public_key`/`set_secret_key` and the `seal::EncryptionParameters` setters are config, and `KeyGenerator::secret_key` (and the 3.5 `public_key`) are outputs.
- C++ callgraph contracts for HElib 2.x: `helib::SecKey` key generation (`GenSecKey`, `GenKeySWmatrix`, `genRecryptData`), encryption, decryption and bootstrapping, `helib::PubKey` encryption and bootstrapping, and `helib::EncryptedArray` / `helib::PtxtArray` encrypt and decrypt are operations.
- C callgraph contracts for GPGME 1.7 through 2.x: the context and its protocol, armor, signer and pinentry configuration, encryption, decryption, signing and verification with their result accessors, key certification, key generation with `gpgme_op_createkey`/`createsubkey`/`genkey`, and key import, export and lookup. The protocol argument of `gpgme_set_protocol` and the algorithm string of `createkey`/`createsubkey` are operation-determining; the sign mode and export mode are parameter roles.
- C++ callgraph contracts for liboqs-cpp 0.7.1 and later: `oqs::KeyEncapsulation` `generate_keypair`, `encap_secret` and `decap_secret`, and `oqs::Signature` `generate_keypair`, `sign`, `sign_with_ctx_str`, `verify` and `verify_with_ctx_str`, are operations.
- C callgraph contracts for mcl 3.x: `mclBn_init` and `sheInit` select the curve (operation-determining), the hash-to-curve, Miller loop, pairing and final-exponentiation calls are operations, as are ECDSA key generation, signing and verification and SHE key generation, encryption, decryption and homomorphic add/sub/mul. `ecdsaSignatureSerialize` is an output.
- C and C++ callgraph contracts for blst 0.3.x: key generation and EIP-2333 derivation, hash/encode to G1/G2, signing, core verification, Miller loop, final exponentiation and the pairing-context aggregate/commit/finalverify calls are operations; `blst_pairing_init` is config; point conversions (`to_affine`, `from_affine`, `uncompress`, `deserialize`) are factories and `compress`/`serialize` are outputs. The C++ wrapper's `blst::SecretKey`, `blst::P1`/`P2`, their affine forms, `blst::Pairing` and `blst::PT` carry the same roles.
- C callgraph contracts for Nettle 3.x and 4.0: block ciphers (AES, Camellia, DES, 3DES, Twofish, Serpent, CAST-128, Blowfish, ARCTWO, SM4), the generic CBC/CFB/CTR/XTS modes, GCM, CCM, EAX, OCB, SIV and ChaCha20-Poly1305, ChaCha20, Salsa20 and ARCFOUR, the SHA-1/SHA-2/SHA-3/MD2/MD4/MD5/RIPEMD/GOST/Streebog/SM3 update and digest calls, HMAC, CMAC, UMAC, PBKDF2, HKDF, bcrypt and Balloon, Yarrow and CTR-DRBG, RSA (PKCS#1, OAEP, PSS, key generation), DSA, ECDSA, EdDSA, GOST DSA and Curve25519/Curve448. Digest functions are contracted at both the 3.x and the 4.0 arity. The cipher function passed to a generic mode is operation-determining; RSA modulus size, PBKDF2 iterations and output length, bcrypt cost and Balloon costs are parameter roles. The hash init functions and `chacha_crypt`/`hkdf_extract` share name and arity with the LibTomCrypt contracts and keep resolving to them.
- C callgraph contracts for liboqs 0.2 through 0.15: `OQS_KEM_new` and `OQS_SIG_new` are factories whose mechanism name is operation-determining, the generic `OQS_KEM_keypair`/`encaps`/`decaps` and `OQS_SIG_keypair`/`sign`/`verify` (including the `_derand` and `_with_ctx_str` forms) are operations, and so are the ML-KEM and ML-DSA parameter-set functions (`OQS_KEM_ml_kem_<n>_*`, `OQS_SIG_ml_dsa_<n>_*`).
- C callgraph contracts for HACL* and EverCrypt (v0.3.0 to 0.4.x): EverCrypt agile AEAD, hash, HMAC, HKDF and DRBG state creation and use, AES-GCM and ChaCha20-Poly1305, NaCl box and secretbox, HPKE seal and open, ChaCha20 and Salsa20, SHA-1, SHA-2, SHA-3, SHAKE, MD5 and BLAKE2 in one-shot and streaming form, HMAC, HKDF, Poly1305, HMAC-DRBG, X25519, P-256 ECDH and ECDSA, Ed25519 and FrodoKEM. The Spec_ algorithm constant passed to the EverCrypt agile entry points is operation-determining.
- C callgraph contracts for PQClean: the `PQCLEAN_<SCHEME>_<IMPLEMENTATION>_` namespaced NIST APIs of every KEM (ML-KEM, Kyber, FrodoKEM, Saber, Classic McEliece, NTRU, NTRU Prime, HQC) and signature scheme (ML-DSA, Dilithium, Falcon, SPHINCS+, Rainbow) at the round2 and round3 tags and current master: `crypto_kem_keypair`/`enc`/`dec` and `crypto_sign_keypair`/`signature`/`verify`/`crypto_sign`/`open`. Keypair calls are factories and the rest operations; the scheme is in the function name, so no argument carries a role.
- C callgraph contracts for RNP 0.9 through 0.18: the `rnp_op_encrypt_*`, `rnp_op_sign_*`, `rnp_op_verify_*` and `rnp_op_generate_*` op-handle lifecycles (create, configure, execute, results), `rnp_decrypt`, the one-call `rnp_generate_key_*` helpers and `rnp_key_protect`/`rnp_key_unprotect`. The cipher, hash, AEAD mode, public-key algorithm and curve names are operation-determining; key sizes and S2K iterations are exposed as parameter roles.
- C and C++ callgraph contracts for COTP 1.x: `totp_new`, `hotp_new` and `otp_new` are factories, `totp_now`/`totp_at`/`hotp_at`/`hotp_next`/`otp_generate` and `totp_verify`/`totp_compare`/`hotp_compare` are operations, and `otp_random_base32` (both its 1.0 and 1.1 arities) generates the shared secret. The HMAC callback is operation-determining. The C++ wrapper's `COTP::TOTP`, `COTP::HOTP` and `COTP::OTP` methods carry the same roles.
- C callgraph contracts for libscrypt 1.x: `libscrypt_scrypt`, `libscrypt_hash`, `libscrypt_check` and `libscrypt_salt_gen`. The scrypt N, r and p arguments and the salt and output lengths are exposed as parameter roles; verification carries none because it reads them from the MCF string.
- C callgraph contracts for the reference Argon2 implementation (`phc-winner-argon2`, releases 20151206 to 20190702): `argon2{i,d,id}_hash_raw` and `_hash_encoded`, the generic `argon2_hash`, `argon2_verify` and `argon2{i,d,id}_verify`, and the context API `argon2_ctx`, `argon2{i,d,id}_ctx`, `argon2_verify_ctx` and the 20151206 `argon2i`/`argon2d` entry points. The Argon2 type argument is operation-determining; t_cost, m_cost, parallelism, output and salt lengths and the version are exposed as parameter roles. Verification carries no cost parameters because it reads them from the encoded hash.
- Node callgraph contracts for node-seal 4.x to 7.x: the `SEAL()` factory under every published build specifier returns the runtime; its `EncryptionParameters`, `Context`, `KeyGenerator`, `Encryptor` and `Decryptor` are factories, the parameter setters are config, `KeyGenerator.createPublicKey`/`createRelinKeys`/`createGaloisKeys` and `Encryptor.encrypt`/`encryptSymmetric` (and their serializable forms) and `Decryptor.decrypt` are operations, and `KeyGenerator.secretKey` is an output.
- Node callgraph contracts for OpenPGP.js 5.x and 6.x, under `openpgp` and `openpgp/lightweight`: `encrypt`, `decrypt`, `sign`, `verify`, `generateKey`, `encryptKey`/`decryptKey` and the session-key functions are operations; the parsers and message constructors (`readKey`, `readPrivateKey`, `readMessage`, `readSignature`, `createMessage`, the cleartext pair) are factories; the key accessors (`armor`, `toPublic`, `getFingerprint`, `getKeyID`, `getUserIDs`, `getExpirationTime`, ...) are outputs.
- Node callgraph contracts for `@noble/ed25519` 1.x to 3.x: `sign`, `signAsync`, `sync.sign`, `verify`, `verifyAsync`, `sync.verify`, `getPublicKey` in its three forms, `getExtendedPublicKey`, `utils.randomPrivateKey`/`randomSecretKey`, `keygen`/`keygenAsync`, the 1.x `getSharedSecret` and `curve25519.scalarMult`/`scalarMultBase`, and the 3.x `hash` are operations; `Point.fromHex` is a factory.
- Node callgraph contracts for `@noble/secp256k1` 1.x to 3.x: ECDSA `sign`, `signSync`, `signAsync`, `verify`, `verifyAsync`, `getPublicKey`, `getSharedSecret`, `recoverPublicKey(Async)` and key generation, and BIP-340 Schnorr on the `schnorr` object, are operations; `Point.fromHex` and `Signature.fromCompact`/`fromDER`/`fromHex` are factories, `Point.fromPrivateKey` and `Point.fromSignature` are operations, and the point and signature encoders are outputs.
- Node callgraph contracts for `@noble/ciphers` 0.1 to 2.x, keyed under both the bare and the `.js` subpaths the parser sees: the AES mode, AEAD, key-wrap, FF1 and WebCrypto constructors (including the 0.1.x underscore and key-size names) are factories returning a cipher whose `encrypt` and `decrypt` are operations; the raw ChaCha and Salsa stream ciphers and one-shot `cmac` are operations; `cmac.create` and the 2.x seeded generators are factories.
- C callgraph contracts for libsecp256k1 0.2 through 0.7: the context lifecycle, ECDSA signing, verification and recovery, public-key generation, BIP-340 Schnorr signing and verification with key pairs, MuSig2 partial signing and verification, ECDH and ElligatorSwift x-only ECDH, tagged SHA-256, key and signature parsing and serialization, and key tweaks. The ECDH and ElligatorSwift hash-function arguments are operation-determining; nonce functions, message lengths and serialization flags are parameter roles.
- Node callgraph contracts for elliptic: the curve context's `ec.sign(msg, key[, enc[, options]])` and `ec.verify(msg, signature, key[, enc])` are operations, `Signature.toDER()` is an output, and `KeyPair.getPublic(compact, enc)` is an output returning a string for `'hex'` and a byte array otherwise. The contracts no longer assert that the context cannot sign.
- C callgraph contracts for libjwt 1.x through 3.x: the v1/v2 token lifecycle (`jwt_new`, `jwt_set_alg`, claim and header setters, `jwt_encode_*`, `jwt_decode*`) and validator (`jwt_valid_new`, `jwt_validate`), and the v3 builder, checker and JSON Web Key set APIs (`jwt_builder_*`, `jwt_checker_*`, `jwks_create*`/`jwks_load*`). The JWS algorithm argument of `jwt_set_alg`, `jwt_valid_new`, `jwt_builder_setkey` and `jwt_checker_setkey` is operation-determining. Teardown and dump helpers carry no contract.
- Fixed: the node-forge Node callgraph contracts now take effect. Their entry points were keyed on `forge.`, a consumer's local name, while the parser keys a call by the imported module, so no node-forge call ever matched; they are now keyed `node-forge.`. Added `pki.createCaStore()` with no arguments and `CaStore.addCertificate` (config), `CertificationRequest.setSubject` and `setAttributes` (config), and `CertificationRequest.verify` and `Certificate.verify` (operation).
- C callgraph contracts for s2n-tls 0.10 through 1.x: the config and security policy, certificate chain, private key, trust store and CRL loading, session ticket keys and DH parameters, the connection lifecycle (`s2n_connection_new`, `s2n_negotiate`, `s2n_send`/`s2n_recv`, `s2n_shutdown`) and the negotiated protocol, cipher, curve, KEM and signature getters as outputs. The client/server mode of `s2n_connection_new` is operation-determining; the security policy string is a parameter role. Teardown and I/O setters carry no contract.
- Node callgraph contracts for `@noble/bls12-381` 1.x: `sign`, `verify`, `verifyBatch`, `getPublicKey`, both aggregations, `pairing` and `utils.randomPrivateKey`/`hashToPrivateKey` are operations; the `PointG1`/`PointG2` `hashToCurve` and `fromPrivateKey` statics are operations returning a typed point, `fromHex` and `fromSignature` are factories, and `toSignature`, `toRawBytes` and `toHex` on a point are outputs. `verify` and `verifyBatch` report a boolean return and `pairing` an `Fp12`.
- C callgraph contracts for libp11 0.4: PKCS#11 module loading, slot and token lookup, session and login, key and certificate enumeration and storage, key generation, and the `PKCS11_sign`, `PKCS11_verify`, `PKCS11_ecdsa_sign`, `PKCS11_private_encrypt` and `PKCS11_private_decrypt` operations with token keys. The digest NID, the RSA padding and the generated key algorithm are operation-determining; the key size is exposed as a parameter role. No contract names a token, module or certification.
- C callgraph contracts for OpenSC 0.12 to 0.26: PKCS#15 binding, `sc_pkcs15_compute_signature`, `sc_pkcs15_decipher` and `sc_pkcs15_derive`, the card-level `sc_compute_signature` and `sc_decipher` with `sc_set_security_env`, and private key, public key and certificate lookup, reading, generation and storage. Functions whose arity changed across those releases are contracted at each arity. The algorithm flags of the PKCS#15 operations and the security environment are operation-determining; the generated key size is exposed as a parameter role. PIN verification, APDU transport and file-system access carry no contract.
- C callgraph contracts for Monocypher 2.x to 4.x: XChaCha20-Poly1305 one-shot and incremental AEAD under both the 4.x `crypto_aead_*` and the older `crypto_lock`/`crypto_unlock` names, ChaCha20 and XChaCha20, BLAKE2b (plain and keyed) with init, update and final, SHA-512, HMAC-SHA512 and HKDF-SHA512, Poly1305, Argon2, X25519 and EdDSA, including the optional RFC 8032 Ed25519 and Ed25519ph. Names whose arity changed between majors are contracted at each arity. The 4.x Argon2 config argument is operation-determining; BLAKE2b sizes and the older Argon2i block and pass counts are exposed as parameter roles. The older `crypto_sign`/`crypto_sign_update` spellings share name and arity with libsodium and keep resolving to its contracts.
- C callgraph contracts for LibTomCrypt 1.18: descriptor registration and lookup (`register_cipher`/`find_cipher` and the hash and PRNG equivalents), block-cipher key schedules and ECB operations, the ECB/CBC/CTR/CFB/OFB/XTS mode lifecycles, GCM, CCM, EAX, OCB and ChaCha20-Poly1305 with their IV, AAD, process and done calls, hashes and MACs with init, process and done, PBKDF1, PBKDF2 and HKDF, the Fortuna, Yarrow and ChaCha20 PRNGs, and RSA, ECC, DSA and DH key generation, import, export, encryption, signing and verification. Macro spellings consumers write, such as `aes_setup`, `rsa_encrypt_key` and `sha224_process`, are contracted with the signature they expand to. The descriptor index, the AEAD direction flag and the RSA padding flag are operation-determining; key lengths, iteration counts, salt lengths and round counts are exposed as parameter roles.
- C callgraph contracts for Mozilla NSS (authored from the NSS 3.125 headers): the PK11 symmetric and digest contexts and their update and finalize calls, one-shot `PK11_Encrypt`/`PK11_Decrypt`/`PK11_PubEncrypt`/`PK11_PrivDecrypt`/`PK11_Sign`/`PK11_Verify` and the `WithMechanism` variants, symmetric and key-pair generation, key import, ECDH and key derivation, PBES2 algorithm IDs, RSA/DH/EC private key creation, the `SGN_`/`VFY_` signing and verification contexts, certificate decoding and verification, and the libssl option, cipher-suite and version-range configuration. The mechanism, hash or signature OID, TLS option and cipher suite are operation-determining; key sizes, iteration counts and the PBES2 cipher and PRF are exposed as parameter roles. No contract names a token, module or FIPS state.
- C callgraph contracts for GnuTLS 3.6 through 3.8. They cover the TLS/DTLS session lifecycle (`gnutls_init`, priority strings, credentials, `gnutls_handshake`, `gnutls_record_send`/`recv`, DTLS cookies), the negotiated-parameter getters as outputs, symmetric and AEAD ciphers, hashes and HMAC with their update and output calls, PBKDF2 and HKDF, abstract and X.509 keys, X.509 certificate import, export, signing and verification, and `gnutls_rnd`. The cipher, digest, MAC or public-key algorithm argument, and the client/server/datagram flags of `gnutls_init`, are operation-determining; key sizes, iteration counts, tag and nonce sizes, lengths and formats are exposed as parameter roles. Teardown calls carry no contract.
- Rust callgraph contracts for `ring` now apply from 0.2.0 instead of only 0.17.x, and cover PBKDF2, the random number generator, Ed25519 key generation, the OpenSSH chacha20-poly1305 keys and QUIC header protection. `pbkdf2::derive` and `pbkdf2::verify` are operations with the algorithm reported as operation-determining and the iteration count, plus the derived key size for `derive`, as parameter roles. `rand::SystemRandom::new` is a factory, `SecureRandom::fill` and `rand::generate` are operations and `Random::expose` is an output. `Ed25519KeyPair::generate_pkcs8`, the `chacha20_poly1305_openssh` `SealingKey` and `OpeningKey` constructors and `quic::HeaderProtectionKey::new` are factories, with the key size and the header protection algorithm as parameter roles, and `seal_in_place`, `decrypt_packet_length`, `open_in_place` and `new_mask` are operations. Each contract file claims only the releases from 0.2.0 to 0.17.14 whose signature matches every entry in it.
- Java callgraph contracts for the Bouncy Castle APIs the detection rules recently added. `bcmls`: `MlsCipherSuite.serializeSignaturePublicKey` and `serializeSignaturePrivateKey` are outputs and `deserializeSignaturePrivateKey` is a factory. `bctls` 1.62 onwards: `DTLSServerProtocol.accept(server, transport, request)` is an operation. `bcmail` and `bcjmail` 1.84: `SMIMESigned.getSafeInstance` is a factory. `bcmail-jdk15on` 1.46 to 1.49, a new contract file for the provider-based generator API removed at 1.50: `SMIMESignedGenerator.addSigner` and the `SMIMEEnvelopedGenerator` `addKeyTransRecipient`, `addKEKRecipient` and `addKeyAgreementRecipient` configure the generator, and `generate` and `generateEncapsulated` with a provider are operations. The digest, signature, key agreement and content-encryption algorithm arguments are reported as operation-determining, and the key size and key wrap algorithm as parameter roles. Every entry was checked with javap against each release its file claims, and is absent from the releases before it.
- Python callgraph contracts for the APIs the detection rules recently added. pyca/cryptography: `AESCCM` construction, `generate_key`, `encrypt` and `decrypt`; `X25519PrivateKey.generate`, `public_key` and `exchange`; `Fernet` construction, `generate_key`, `encrypt`, `decrypt` and their `*_at_time` forms; `MultiFernet` construction, `encrypt`, `decrypt` and `rotate`; and `x509.CertificateSigningRequestBuilder` in both spellings, with `subject_name`, `add_extension` and `add_attribute` as config and `sign` as an operation. PyCryptodome and PyCryptodomex: `DES.new`, `DES3.new`, `Salsa20.new` and `PKCS1_OAEP.new` as factories and the `encrypt` and `decrypt` of each cipher as operations, with the key size and cipher mode reported as parameter roles. boto3: the KMS client's `create_key` is an operation. Each entry was checked against every release its file covers: pyca/cryptography 3.0 to 49.0.0 and PyCryptodome 3.0 to 3.23.0.
- Java callgraph contracts for more of Spring Security Crypto, across the 3.1.0 to 7.1.0 releases. `Encryptors.text` and `Encryptors.queryableText` are factories, and `Encryptors.delux` moves to the base contract. `BCryptPasswordEncoder.encode` and `matches` are operations on a `BCryptPasswordEncoder` receiver. The `RsaRawEncryptor` constructors and `getPublicKey`, the legacy `MessageDigestPasswordEncoder`, `LdapShaPasswordEncoder`, `Md4PasswordEncoder` and `StandardPasswordEncoder` constructors, and the `SCryptPasswordEncoder`, `Argon2PasswordEncoder` and `Pbkdf2PasswordEncoder` constructors that 6.0.0 removed are factories. The `MessageDigestPasswordEncoder` algorithm argument is reported as operation-determining. Each contract file now claims only the releases in which every entry exists, and the `RsaSecretEncryptor` five-argument constructor, which no release has, is gone.
- Java callgraph contracts for Azure Key Vault Certificates 4.x (`com.azure:azure-security-keyvault-certificates`). They cover the `CertificateClientBuilder`, the `CertificatePolicy` constructors and `getDefault`, and the policy's `setKeyType`, `setKeySize` and `setKeyCurveName`. The key type argument is operation-determining, and the size and curve arguments are parameter roles. `beginCreateCertificate` on both clients, including the 4.8 `CreateCertificateOptions` form, and `importCertificate` and `importCertificateWithResponse` are operations. The azure-core `SyncPoller.getFinalResult` and `AsyncPollResponse.getFinalResult` are outputs. The Azure Key Vault Keys contract gains the `CreateKeyOptions`, `CreateRsaKeyOptions`, `CreateEcKeyOptions` and (from 4.3) `CreateOctKeyOptions` constructors as factories, with the `KeyType` argument operation-determining, and `setKeySize` and `setCurveName` as config methods whose argument reports the key size or curve.
- Go callgraph contracts for `github.com/golang-fips/openssl/v2` now cover every function its detection rules name. Every released tag, v2.0.0 to v2.0.3, spells the Ed25519 key constructors `NewPrivateKeyEd25119` and `NewPublicKeyEd25119`, which had no contract; they are now keyed beside the `NewPrivateKeyEd25519` and `NewPublicKeyEd25519` spellings of the upstream v2 branch. Also added: the SHA-1, MD5 and MD4 hash factories and one-shots, RSA, ECDSA, ECDH and Ed25519 key generation, `NewPrivateKeyEd25519FromSeed`, the ECDSA and ECDH public-key constructors, PKCS #1 v1.5 and raw RSA encryption and decryption, PKCS #1 v1.5 signing and verification in both the digest and `Hash*` forms, `HashSignECDSA`, `VerifyECDSA`, `HashVerifyECDSA` and `VerifyEd25519`. The hash argument of the signing and verification calls and the curve argument of key generation are reported as operation-determining.
- Java callgraph contracts for the Bouncy Castle TLS, MLS and S/MIME modules. `bctls` 1.57 onwards covers the `TlsClientProtocol`, `TlsServerProtocol`, `DTLSClientProtocol` and `DTLSServerProtocol` engines in each release's constructor form (the DTLS engines took a `SecureRandom` only in 1.57), the `connect` and `accept` handshakes, and the `BouncyCastleJsseProvider` constructors. `javax.net.ssl.SSLContext.getInstance` now carries the factory role, with the protocol reported as operation-determining and a named provider such as `BCJSSE` as a parameter role. `bcmls` 1.78 onwards covers `MlsCipherSuite.getSuite`, whose suite identifier is operation-determining, signature key generation, and the labelled sign, verify, encrypt, decrypt and hash operations. `bcmail` 1.47 onwards and `bcjmail` cover `SMIMESignedGenerator`, `SMIMEEnvelopedGenerator` and, from 1.80, `SMIMEAuthEnvelopedGenerator` construction, their signer, certificate and recipient configuration and `generate` operations, and the `SMIMESigned` and `SMIMEEnveloped` parsers. Because `bcmail` and `bcjmail` build the same classes over `javax.mail` and `jakarta.mail`, the S/MIME `generate` methods declare `java.lang.Object` as their return.
- Go callgraph contracts for `golang.org/x/crypto` now apply to v0.1.0 through v0.53.0, the range over which every contracted function keeps its arity (`ssh.MarshalPrivateKey`, `MarshalPrivateKeyWithPassphrase` and `NewSignerWithAlgorithms` first ship in v0.14.0). They add NaCl `box` (`GenerateKey`, `Precompute`, and `Seal`/`Open` in the direct, precomputed and anonymous forms), `sign` (`GenerateKey`, `Sign`, `Open`) and `auth` (`Sum`, `Verify`), `salsa20.XORKeyStream` with the nonce length as operation-determining, `openpgp/elgamal.Encrypt` and `Decrypt`, `openpgp/clearsign.Encode` and `EncodeMulti`, `ssh/knownhosts.HashHostname`, and `ssh.NewSignerWithAlgorithms` with its algorithm list as operation-determining.
- Rust callgraph contracts for the RustCrypto `rsa` crate across its four API eras, 0.1.0 through 0.10.0-rc.18. Before, only `RsaPrivateKey::new` was contracted. Now every call the `rust/rsa` rules name is keyed as a factory: `RSAPrivateKey::new`, `RsaPrivateKey::new_with_exp`, the `PaddingScheme` selectors of 0.3 to 0.7, the typed `Oaep`, `Pkcs1v15Sign` and `Pss` selectors from 0.8, the `pkcs1v15` and `pss` signing and verifying keys, and the `oaep` and `pkcs1v15` encrypting and decrypting keys. `RsaPrivateKey::{decrypt, decrypt_blinded, sign, sign_with_rng}` and `RsaPublicKey::{encrypt, verify}` are keyed as operations, with the padding or signature scheme argument reported as operation-determining. Modulus sizes passed to key generation and `random`, the public exponent, and PSS salt lengths are exposed as parameter roles. Those operations and `BlindedSigningKey::random` now ship as categorized supporting calls instead of uncategorized ones. Detection is unchanged.
- Java callgraph contracts for JJWT now cover 0.10.0 through 0.13.0 and label its lifecycle. Before, the contract claimed 0.12 onwards, carried no roles, and had no entry for `encryptWith`, the parser signing-key setters or the key factories, so every JJWT supporting call shipped uncategorized and a JWE chain lost its receiver type. `Jwts.builder`, `Jwts.parser`, `Jwts.parserBuilder`, `JwtParserBuilder.build`, `Keys.secretKeyFor`, `Keys.keyPairFor`, `Keys.hmacShaKeyFor`, the `Jwts.SIG`/`ENC` key builders (`KeyBuilderSupplier.key`, `KeyPairBuilderSupplier.keyPair` and their `build`) are factories. `signWith`, `encryptWith`, `JwtParser.setSigningKey`, `JwtParserBuilder.setSigningKey`, `verifyWith` and `decryptWith` configure. `compact` and the `parse*` methods are operations. The algorithm passed to `Keys.secretKeyFor`/`keyPairFor` and the key management algorithm of `encryptWith` are operation-determining, the content encryption algorithm is reported as `contentEncryption`, and `hmacShaKeyFor` exposes its key size. The `JwtBuilder` claim setters are declared without a role so a fluent `Jwts.builder().subject(..).encryptWith(..)` chain keeps its receiver type. Entries are split into era files by the release that introduced or removed them. Detection is unchanged.
- Java callgraph contracts for AWS KMS SDK v1 (`com.amazonaws:aws-java-sdk-kms`) now cover the verify and MAC requests the detection rules match: `VerifyRequest` (1.11.690 onwards) and `GenerateMacRequest` (1.12.250 onwards) construction, their key, message, signature and algorithm setters in both the fluent `withX` and the bean `setX` spellings, and the `VerifyResult.getSignatureValid` and `GenerateMacResult.getMac` results. The signing and MAC algorithm arguments are reported as operation-determining. Before, the supporting calls of a v1 verify or MAC finding shipped uncategorized.
- Java callgraph contracts for Apache Commons Codec digests, HMAC and Unix crypt(3) password hashing, beside the existing BLAKE3 contracts. `DigestUtils` covers the one-shot MD2, MD5, SHA-1, SHA-2, SHA-3 and SHAKE methods and their hex spellings from 1.2 onwards, the `MessageDigest` factories, `updateDigest`, and the 1.11 instance API. `HmacUtils` covers the 1.10 static one-shots and `Mac` factories and the 1.11 instance API. `Crypt`, `UnixCrypt`, `Md5Crypt` and `Sha2Crypt` cover every crypt(3) entry point from 1.7. Where the algorithm is an argument, as in `DigestUtils.getDigest`, the `DigestUtils` and `HmacUtils` constructors, `HmacUtils.getInitializedMac` and the salt of `Crypt.crypt`, that argument is reported as operation-determining, and HMAC keys are exposed as a key-size parameter role. The encoding surface, Base64, Hex, the binary, URL and phonetic codecs, stays uncontracted: it encodes rather than being cryptography.
- `scan --detect-paths-from <file>` limits detection to the files the list names, one path per line relative to the target, or `-` for stdin, while the call graph, reachability, and dependency root discovery still read the whole target. It is meant for incremental scans of changed files: `--exclude` also removes the unchanged files from the call graph, so a changed file's finding could turn from reachable to unreachable because its callers were excluded. Each listed file now reports the same findings, occurrence keys, metadata, reachability, and supporting-call key sizes as a full scan of the same tree, verified by an equivalence test against a full scan. Listed files that no longer exist are skipped, and a directory or a path outside the target is rejected. Listed files still honor `--exclude`, the default exclusions (OpenGrep runs with `--force-exclude`), and untracked files git ignores, so the scope never reaches a file a full scan would skip. An empty scope scans nothing. Long lists are split across OpenGrep invocations to stay under the command-line limit. Dependencies selected with `--scan-dependencies` are still scanned in full. The flag requires the `opengrep` scanner; `semgrep` rejects it with `invalid_arguments`.
- The internal OpenGrep adapter can return a report with native invocation evidence through optional `ScanWithOutcome`. Only the verified OpenGrep 1.29 profile and its exact API-stability notice can certify the native execution scope; unknown diagnostics remain uncertified. Legacy `Scan`, findings and exported report schemas are unchanged.
- `--export-callgraph-project-reachability` classifies first-party reachability in a scan that resolved no dependency set. Without it, every `finding_graphs[].reachability` in such a scan is `not_applicable`, because the target is treated as a library scanned on its own. With it, the scan target's own source packages are the user code, the same set a `--scan-dependencies` run traces first-party findings against, so each first-party finding is `reachable`, `unreachable` or `unknown` and matches the verdict a full dependency scan of the same target gives it. This suits incremental re-scans that skip dependency resolution when no manifest changed. The flag applies only when no dependency set was resolved: a run that resolved one is unchanged, and findings inside dependencies still need `--scan-dependencies`. Every source the scan reads under the target counts as first-party, so a vendored or installed package that the built-in exclusions do not skip (for example under `--no-default-exclusions`) is classified as project code rather than attributed to a dependency. The default output and the `--export-graph-fragment` export are unchanged.
- Java callgraph contracts for Apache MINA SSHD now cover the whole release line from 0.4.0 to the 3.0.0 milestones, including the 0.x package layout. Beyond key generation, fingerprints and algorithm lookup by SSH name, they cover the JCA factories routed through `SecurityUtils`, key loading through `KeyPairProvider`, `FileKeyPairProvider` and `SimpleGeneratorHostKeyProvider`, the `Cipher`, `Mac` and `Signature` lifecycles in both the pre-2.4.0 and `SessionContext` spellings, and the cipher, MAC, signature, key exchange, host key and identity configuration of `SshClient`, `SshServer` and `ClientSession`. The algorithm names passed to the lookups, factories and `set*FactoriesNames` setters are reported as operation-determining, and the key size of generated keys and host keys as a parameter role. Connecting, starting and password identities stay uncategorized: they are session plumbing rather than cryptography.
- Java callgraph contracts for Password4J now cover the whole 1.x line beyond the fluent hash chain: the check chain's salt and pepper configuration, the hash-update chain (`andUpdate`, the `addNew*` setters, `forceUpdate` and `with`), direct use of an algorithm function through `HashingFunction.hash` and `check`, every algorithm function factory (bcrypt, scrypt, PBKDF2, compressed PBKDF2, Argon2, Balloon hashing and message digest, including `getInstanceFromHash`), the `AlgorithmFinder` defaults, and the byte form of the hash result, `Hash.getResultAsBytes`. The 1.0 to 1.5 spellings `withBCrypt`, `withSCrypt`, `BCryptFunction` and `SCryptFunction` resolve alongside the current ones. Each `with<Algorithm>()` terminal delegates to `with(HashingFunction)`, which now carries the operation role, so a finding for one algorithm no longer lists the other algorithms' terminals. Factory arguments are reported as parameter roles: the algorithm or variant as operation-determining, and the cost, memory, iteration, parallelism and output-length settings as metadata.
- Java callgraph contracts for GoogleAuth (`com.warrenstrange:googleauth`) 0.4.3 to 1.5.0, the TOTP library: authenticator construction, shared-secret generation, code calculation and authorization by secret and by user, the generated key, verification code and scratch codes, the provisioning URLs, the configuration builder, and rebuilding a key from a stored secret. The authenticator is contracted both as the concrete class and as its interface, because a call site resolves to whichever type the caller holds. The HMAC hash selection is reported as operation-determining, the configured secret size as the key size, and every secret argument as a parameter role. The credential repository hook and the key-encoding choice are deliberately left uncontracted: they store and encode rather than being an API that performs cryptography.
- Java callgraph contracts for `dev.samstevens.totp:totp` 1.2 through 1.7.1: shared-secret generation, code generation with the selected HMAC algorithm and digit count, code verification with its time period and allowed discrepancy, the system and NTP time sources, recovery-code generation, and the provisioning data builder, factory, otpauth URI and secret. Generation and verification are declared on the `CodeGenerator` and `CodeVerifier` interfaces the library documents, so a scan of the library categorizes its default implementations through the hierarchy. The algorithm is reported from the `HashingAlgorithm` value passed at the call site. The clock read, display text, algorithm names, QR image rendering and Base64 image embedding are deliberately left uncontracted: they format or render rather than being an API a consumer selects.
- Java callgraph contracts for FusionAuth JWT 2.0.0 to 6.0.0: the HMAC, RSA, RSA-PSS, ECDSA and EdDSA signer and verifier factories at every overload arity the range ships, token encoding and decoding with the encoder and decoder factories, and PEM, JSON Web Key and key-generation helpers. Signing and verification are contracted once on the library's `Signer` and `Verifier` interfaces, and every concrete signer and verifier reaches them through the hierarchy, so in a scan that includes the library source a call on a concrete class is attributed as the operation. HMAC, RSA, RSA-PSS and ECDSA signer findings do not yet list their signing call, because their detection metadata names the signer class rather than the factory method. The HMAC factories expose the secret as a key-size parameter role. 2.0.0 published the same API under `org.primeframework.jwt`, so that package is contracted as well. The unsecured `alg: none` signer, unverified header and payload decoding, and claims handling are deliberately left uncontracted.
- Callgraph export schema `6.16`, the local CLI default of `--export-callgraph`, adds optional `scan_metadata.ecosystems`: every call graph the export analyzed, the primary first, each with `ecosystem`, `root_module`, `function_count` and `edge_count`. It is present only when first-party findings span more than one supported ecosystem. `scan_metadata.ecosystem`, `root_module`, `function_count` and `edge_count` keep describing the primary graph, and a single-ecosystem export is unchanged apart from its `schema_version`. The inlined compatibility render (`--export-callgraph-interned-frames=false`) stays on `6.14` without the list, and zero-value SDK/stitch stays on `6.14`; `ScanMeta.InternedFrames` now stamps `6.16`. The published schema is `schemas/callgraph-schema-6.16.json`; `pkg/graphfrag.ExportScanMeta` gains `Ecosystems []ExportEcosystem`.
- `unresolved_reason: "language_not_analyzed"` on a finding graph whose language has no call graph in the scan: the language has no call graph parser (Kotlin, for example), or its graph could not be built. Such a finding used to read `no_containing_function`, which says the code was analyzed and nothing enclosed the finding. Its `reachability` stays `not_applicable`.
- `lockfile_absent`, a `--progress` skip reason of the `dependencies` phase (added to `schemas/scan-progress-schema.json`), reported when the target is a Node package with a `package.json` and no `package-lock.json`.
- Callgraph export schema `6.17`, the local CLI default of `--export-callgraph` (`graphfrag.CallgraphInternedSchemaVersion`), published as `schemas/callgraph-schema-6.17.json`. It declares the optional fields this release adds to the interned render: `finding_graphs[].dependency`, `analysis.paths_total`, `analysis.paths_kept`, `analysis.route_evidence` and `analysis.no_callers_only`, `root_kind` on a chain's first frame, the stitched `unresolved_reason`, and the `unresolved_reason` values `traversal_truncated`, `unresolved_dispatch` and `dependency_without_source`. The `6.15` and `6.16` schemas are unchanged, so artifacts written at those versions still validate against them. The inlined `6.14` render stays `6.14`.
- The class body of a Django migration, a class that extends `migrations.Migration` (or `django.db.migrations.Migration`, imported or aliased) in a file under a `migrations` directory, is now an entry point, since Django's migration loader runs it. Functions it passes to `migrations.RunPython` are reached from it through the callback edge, so crypto in a migration callback no longer reads as reachable only because nothing calls it. A class named `Migration` elsewhere, or a class in a `migrations` directory that does not extend Django's `Migration`, is not an entry point. The catalog's `supertype` shape gains an optional `directory` for Python entries.
- Go: the methods of a gRPC service implementation are entry points (`root_kind` `framework_entry`) when the value is passed to a generated `Register<Service>Server` or grpc-gateway `Register<Service>HandlerServer` call, so crypto in an RPC method is `reachable` instead of `no_callers` even when the type does not embed `Unimplemented<Service>Server`. The value is resolved from a `&T{}` literal, `new(T)`, a constructor (`NewT()`, `pkg.NewT()`) by the types it returns or declares, a local variable, or a parameter or field typed `*T`; a value typed as the generated interface itself (a parameter `srv pb.KeysServer`) is the types that functions declaring that interface as their result build. Only the methods of the service count: the ones the generated interface declares when it is in the scanned tree, otherwise the exported methods with a gRPC signature (`(ctx context.Context, req *Req) (*Resp, error)`, or a stream parameter and `error`). Other methods of the type, other types and a value whose type cannot be resolved stay unrooted. The catalog gains the `server_registration` shape, whose `names` are patterns. A registration counts only with evidence that it is a gRPC one: the generated `<Service>Server` interface or a `*.pb.go` file of the callee's package is in the scanned tree, or the registrar argument (the first, or the second of `Register<Service>HandlerServer`) is a `*grpc.Server`, `grpc.ServiceRegistrar` or grpc-gateway `runtime.ServeMux`, by its type in the file or by the declared result of the function it comes from, or a variable of no known type that comes from a function outside the scanned tree in a file that imports `google.golang.org/grpc`, so a project function such as `httpx.RegisterHTTPServer(mux, srv)` roots nothing. Without the interface, a stream method counts only when its stream parameter is `<Service>_<Method>Server` of the registered service. Constructors found through the interface itself skip test sources, `mock`, `mocks`, `fake`, `fakes` and `testutil` directories and `NewMock*`/`NewFake*` names, and prefer the ones the application calls.
- `analysis.route_evidence` on live and stitched finding graphs (`graphfrag.ExportFindingAnalysis.RouteEvidence`): the strength of the finding's strongest route, rated by its weakest call. `direct` means every call resolved statically; `dispatch` means the best route needs an `interface_dispatch` (or `python_subclass_dispatch`) edge and no `name_only` edge, and the finding stays `reachable`; `name_only` means every route needs a `name_only` edge, the `unresolved_dispatch` case. A stitched finding proven only by a dependency's entry-point index carries none.
- `analysis.no_callers_only` on live finding graphs (`graphfrag.ExportFindingAnalysis.NoCallersOnly`): every root of the routes that support the verdict (those free of `name_only` edges, or all when none is) has `root_kind` `no_callers`, so the crypto is reached only from application code with no known callers. All routes count, not only the kept chains. Omitted when false.
- More entry points are recognized as `root_kind` `framework_entry` or `main`, so a chain starts where a framework or the runtime enters the application, and crypto written directly in such a function is `reachable` instead of `unreachable`. The frameworks and the names they declare are a catalog kept as data, one YAML file per framework under `internal/callgraph/entrypoints/<language>/<framework>.yaml` (adding a framework is adding a file, see `docs/OUTPUT_FORMATS.md`); a name counts only when the file brings it into scope from that framework, never by its bare name. Java: `@PostConstruct`, `@PreDestroy` and `@Bean` methods; servlet, filter and listener callbacks written without `@Override` (`doGet`, `doPost` and the other `do*` methods, `service`, `init`, `destroy`, `doFilter`, `contextInitialized`) on a type that extends a servlet type; Spring `@MessageMapping`, `@ExceptionHandler`, `@StreamListener` and `@TransactionalEventListener`; Kafka and RabbitMQ class-level handlers; WebSocket `@OnMessage`, `@OnOpen`, `@OnClose` and `@OnError`; Micronaut and Quarkus routes and message consumers; and EJB `@Schedule` and `@Timeout`. A Java entry annotation, the request mapping, `@Scheduled`, `@EventListener` and listener annotations above included, now counts only when the file imports it from its framework (a single-type or on-demand import) or writes it qualified, so an annotation of the same simple name from another package is not an entry point. TypeScript and JavaScript: a handler registered with an Express, Koa, Hono or Fastify router (`app.get('/x', handler)`, `router.post`, `app.use`, `app.route('/x').get`, inline or by name, also through one wrapper such as `asyncHandler(fn)`), where the router comes from that package (`app = express()`, `express.Router()`, a parameter typed `Express`), so `cache.get('/x', fn)` is not a route; NestJS `@Get`, `@Post` and the other route, message, event and schedule decorators imported from `@nestjs/*`; Next.js app router `route.ts` method handlers, the default export and data-fetching exports of a page, layout or `pages/` file, and `middleware`, when the nearest `package.json` declares `next`; the exports of the module `package.json` `main`, `module` or `exports` names. The top level of that module, of a `bin` script and of a module that checks `require.main === module` is `main`. Python: Flask, FastAPI, Starlette and Sanic routes and request hooks (`@app.route`, `@app.get`, `@router.post`) on an application or router made by that framework, Celery, Dramatiq and RQ tasks, click and typer commands, Django signal receivers and views a `urls.py` `path`, `re_path` or `url` names, class-based view methods (`get`, `post`, the viewset actions) of a class whose base is a Django, Django REST framework, Flask or Flask-RESTful view, directly or through a class of the same file, and the console and GUI scripts `pyproject.toml`, `setup.cfg` or `setup.py` names (`main`), matched to a module as the manifest spells it or under the project's own root module, never under other leading segments; the top level of a module with `if __name__ == "__main__":` is `main`. A decorator counts only when it comes from its framework, so a `@registry.command()` of the application is not an entry point. Go: `init` functions and package variable initializers (`main`); handlers registered with net/http, gorilla/mux, chi, gin or echo (`HandleFunc`, `Handle`, `Get`, `GET`, `Method`, `Use` and the other method registrations) on a value from that package, by name, as a method value or through a conversion such as `http.HandlerFunc(h)`; `ServeHTTP(http.ResponseWriter, *http.Request)` methods; the exported methods of a type that embeds a generated gRPC `Unimplemented…Server`; and the `Run`/`RunE` functions of a `cobra.Command`. A method value is matched on the type of its receiver, so a method of the same name on another type is not an entry point. A React component is called by each component that renders it as a JSX element, a handler a JSX attribute names is called by the component, and a function written inline as a call argument is called by the function that passes it, so crypto in a Promise executor or an `onClick` arrow is reached through its host. Test code is never an entry point: a method with a JUnit or TestNG annotation, or in a file under a test source location, keeps `no_callers`, so crypto in a test stays `unreachable` when `--include-tests` puts tests in the graph.
- `finding_graphs[].dependency` on the live and stitched callgraph exports (`graphfrag.ExportFindingDependency`): a dependency finding names the dependency it sits in (`module`, `version`, `purl`), whether the application depends on it `direct`ly or `transitive`ly (`relationship`), and its shortest route from the application in the resolved dependency graph (`path`, a direct dependency first and the finding's dependency last, each with `module`, `version` and `purl`). A route through dependencies parsed with source is preferred over a shorter one that is not. First-party findings carry no block, and the top-level `purl` still names the rule's library on first-party findings only. A module the resolution picks at more than one version, as npm does for conflicting ranges, is told apart by version on the live export: each copy has its own route, so the nested copy is not reported `direct` because another copy is. Where the resolver records no versioned edges, `relationship` and `path` are omitted for such a module and for any dependency whose route crosses one. Optional, and new in interned callgraph schema `6.17`.
- A dependency that joined the call graph without source code (a Java dependency with no source JAR, indexed for types only) is no longer silent. On a finding's `dependency.path` it carries `without_source: true`, and a dependency finding that no chain reaches, and whose every route from the application crosses such a dependency, reads `unknown` with `unresolved_reason: "dependency_without_source"` and `analysis.call_chains: "partial"` instead of `unreachable`, since its chain may run through calls the graph does not hold.
- `root_kind` on the first frame of each `call_chains` route of the live callgraph export (`graphfrag.ExportChainNode.RootKind`): `main`, `framework_entry` (a Java `@Override` of a method of a type outside the application, such as `HttpHandler.handle`, or a method with a Spring or JAX-RS request mapping, `@Scheduled`, `@EventListener` or a Kafka, RabbitMQ, JMS or SQS listener annotation), `no_callers` (application code nothing in the application calls; a graph root on a library scanned alone) or `depth_limit`.
- `analysis.paths_total` and `analysis.paths_kept` on reachable live finding graphs (`graphfrag.ExportFindingAnalysis`): how many distinct routes the call graph holds for the finding and how many its `call_chains` show. `paths_total` saturates at the largest int64.
### Changed
- The `m2crypto` callgraph contract now covers every M2Crypto function the detection rules name. 31 had no contract, so the call shipped as an uncategorized supporting call. Added as operations: RSA `verify` and `verify_rsassa_pss`, DSA and EC `gen_key` and signature verification, DH `gen_key`, `MessageDigest.update`, `HMAC.update`, `PKey.sign_update`, `verify_final` and `digest_verify`, X.509 certificate and request `sign` and `verify`, `CRL.verify`, `X509_Store_Context.verify_cert`, S/MIME `encrypt` and `decrypt`, and `m2urllib.open_https`. Added as configuration: `PKey.assign_rsa` and `assign_ec`, `CipherStream.set_cipher`, `SMIME.load_key`, and the TLS context `load_cert`, `load_cert_chain`, `load_verify_locations` and `set_client_CA_list_from_file`. `PKey.get_ec` and `EC_pub.get_key` are outputs. The `CRL` constructor and `load_crl` are added as factories so that `CRL.verify` resolves. The hash argument of the RSA and X.509 signing and verification calls and the cipher name of `set_cipher` are reported as operation-determining, and the `set_cipher` key as a key-size parameter role.
- `graphfrag.GraphAlgoVersion` is now `graph-algo-3` (was `graph-algo-2`). The scan-root fix below changes the function keys in the structural graph: a root no manifest names has no prefix, Python `src/` and `lib/` layout directories are transparent, and an empty package key has no leading `.`. Fragments produced by earlier versions are not interchangeable with new ones, so a consumer that lays annotations onto a structural graph cached under `scan_metadata.graph_algo_version` must re-mine. The wire schema is unchanged and no consumer needs a parsing change.
- The `argon2-cffi` callgraph contract now keys the `import argon2; argon2.PasswordHasher(..)` spelling and the `PasswordHasher.from_parameters(..)` classmethod, and labels `PasswordHasher.hash`/`verify` and the low-level `hash_secret`, `hash_secret_raw` and `verify_secret` as `operation` rather than `output`. A hasher built either way previously left `ph.hash(..)` keyed on the consumer's own variable, so its supporting call shipped with no category; measured on argon2-cffi 25.1.0's own tests, 11 such calls now resolve to `argon2.PasswordHasher.*`. The low-level `type` argument is marked operation-determining, and `version_range` widens to `>=16.0`, the release that introduced `PasswordHasher` and `argon2.low_level`.
- The `bcrypt` callgraph contract labels `hashpw`, `checkpw` and `kdf` as `operation` rather than `output`, so the mined supporting calls of pyca/bcrypt carry the category of the call that runs bcrypt. `gensalt(rounds)` now contributes `cost` and `kdf(.., rounds)` contributes `iterations` to `parameter_roles`, and the `gensalt(rounds, prefix)` and `kdf(.., ignore_few_rounds)` arities are contracted. `version_range` widens from `>=4.0` to `>=1.0`, since `gensalt` and `hashpw` return bytes from 1.0.0 on.
- The `pycryptodome` and `pycryptodomex` callgraph contracts now cover the full lifecycle of the APIs their rules detect, under both the `Crypto` and `Cryptodome` namespaces. They add the SHA-224, SHA-384 and SHA3-224/384/512 hash factories, `DSS.new`, the `sign`/`verify` methods of the pkcs1_15, pss and DSS schemes, the ChaCha20-Poly1305 cipher methods, `update`/`verify` on hashes, HMAC and AES AEAD modes, `RSA.construct`, the `importKey`/`exportKey`/`publickey` spellings and the `from ..Protocol import KDF; KDF.PBKDF2(..)` spelling. Encrypt, decrypt, sign, verify, hash update and every KDF are labelled `operation` rather than `output`, and `RSA.generate(bits)` contributes `keySize`. Measured on pycryptodome 3.9.9's own sources, mined supporting calls rise from 32 to 43.
- Python call graphs now bind a receiver from a conditional contract when the call passes one of the contract's listed literals at its `arg_index`, and exactly one conditional contract matches. `kms = boto3.client('kms')` followed by `kms.encrypt(..)` previously keyed the operation on the consumer's variable (`<module>.kms.encrypt`), so no KMS contract ever applied; it now resolves to `botocore.client.KMS.encrypt`. A variable or keyword service name, or another service such as `'s3'`, still binds nothing. The `boto3` contract adds the `boto3.Session.<init>` and `boto3.session.Session` constructor spellings and `generate_data_key_pair_without_plaintext`, labels every KMS call except `get_public_key` as `operation` rather than `output`, and widens `version_range` from `>=1.0` to `>=0.0.1`.
- The `pyca-cryptography` callgraph contract labels cipher, AEAD, hash, HMAC, signature, key-exchange and KDF calls as `operation` rather than `output`, gives the key-generation and loader entries a `factory` role, and adds `verify` on every KDF, public key and HMAC, `update` on hashes, RSA `decrypt`, EC `exchange`, Ed448 and DSA keys, PKCS7 padding, the serialization key loaders, `x509.CertificateBuilder` with its setters and `sign`, the X.509 certificate loaders, and the `hashes.Hash`, `hmac.HMAC`, `padding.PKCS7` and `x509.CertificateBuilder` module-attribute spellings. `rsa.generate_private_key` and `dsa.generate_private_key` contribute `key_size` as `keySize`.
- Local CLI `--export-callgraph` now defaults to at most 8 sampled paths per finding, no optional `crypto_entry_points` index, and interned schema `6.15`. Consumers must hydrate identity from `functions[]` via `call_chain_indexes`. Opt in to the detailed legacy profile with `--export-callgraph-max-chains 128 --export-callgraph-entry-points=true --export-callgraph-interned-frames=false`. Findings and supporting calls are unchanged; sampled paths are not the complete graph. SDK/stitch defaults remain 128 paths, index enabled, and inlined schema `6.14`.
- Dependency scans reuse successful parameter-condition validation for unchanged rule bytes within one invocation. Every validation gate still discovers and reads files; changed or newly added rules are validated normally, and failures are never cached. Outputs and defaults are unchanged.
- The `pyotp` callgraph contract now resolves the documented `import pyotp; pyotp.TOTP(secret)` idiom. That call emits the attribute path `pyotp.TOTP`, which had no contract, so every later `totp.now()`, `totp.verify()` and `hotp.at()` was keyed on the consumer's own variable and joined nothing. `pyotp.TOTP`, `pyotp.HOTP`, `pyotp.totp.TOTP` and `pyotp.hotp.HOTP` are now declared beside their `.<init>` spellings. Code generation and verification (`TOTP.at`, `now`, `verify`, `HOTP.at`, `verify`, `OTP.generate_otp`) move from `output` to `operation`, the constructors declare their secret, digits, digest and interval parameters, and `OTP.byte_secret`, `random_base32`, `random_hex` and `parse_uri` are added.
- The `paramiko` callgraph contract now resolves the documented `import paramiko` idioms. `paramiko.RSAKey.generate(..)`, `paramiko.Transport(sock)` and `paramiko.SSHClient()` emit re-export attribute paths that had no contract, so every later `key.sign_ssh_data()`, `t.start_client()` and `client.connect()` was keyed on the consumer's own variable and joined nothing. Each constructor is now declared under its three spellings and each static or class method under two, returning the defining-module type. Key generation, loading, SSH signing and verification, fingerprinting and certificate loading are declared on `PKey` and on every concrete key class, since the lookup does not walk the hierarchy. The transport handshake, rekeying and public-key authentication, the `SSHClient` trust-store and host-key-policy calls, `HostKeys` and `util.generate_key_bytes` are added with lifecycle roles. `sign_ssh_data` moves from `output` to `operation`. The contract is bounded to `>=2.0,<6.0`, and `Ed25519Key.generate`, which no paramiko release defines, is removed. SFTP and channel I/O stay uncontracted.
- The `pynacl` callgraph contract now resolves the documented `import nacl.signing; nacl.signing.SigningKey(seed)` idiom. That call emits the attribute path `nacl.signing.SigningKey`, which had no contract, so every later `sk.sign()`, `box.encrypt()` and `vk.verify()` was keyed on the consumer's own variable and joined nothing. Every constructor (`SecretBox`, `Aead`, `PublicKey`, `PrivateKey`, `Box`, `SealedBox`, `SigningKey`, `VerifyKey`) is now declared under both spellings. Encryption, decryption, signing, verification, hashing and password hashing move from `output` to `operation`. `Aead`, `PrivateKey.from_seed`, `Box.decode`, `Box.shared_key`, the Curve25519 conversions, `nacl.hash.*`, `nacl.pwhash.str`/`verify`, `nacl.utils.random`, `randombytes_deterministic` and the `nacl.bindings.crypto_sign` pair are added. Symmetric keys contribute `keySize` by bit length and the KDF `size` by byte length. The contract now claims `>=1.0,<2.0`, since no return type changes across 1.x.
- The `pyopenssl` callgraph contract now covers both halves of the library. Before, it held constructors, loaders and dumps only, so `key.generate_key()`, `cert.sign()`, `ctx.set_cipher_list()` and every other call after a constructor shipped as an uncategorized supporting call. Key and certificate operations are added: `PKey.generate_key` (type and `keySize`), `check`, `to_cryptography_key`, and `X509` `sign`, `digest`, `set_pubkey` and `to_cryptography`. So are `X509Req`, `X509Store` and `X509StoreContext` verification, and `PKCS12` accessors. TLS configuration is added as well: `Context` protocol bounds, options, cipher lists, curves, DH parameters, verify mode, trust anchors and the certificate and key it presents, plus `Connection` handshake, renegotiation, keying-material export and negotiated-parameter getters. `crypto.sign` moves from `output` to `operation`, and `crypto.verify` is added. `version_range` widens from `>=24.0` to `>=0.15,<27.0`, because the file already carried `crypto.sign`, `PKCS12` and `load_pkcs12`, none of which exist from 24.x on.
- `graphfrag.GraphAlgoVersion` is now `graph-algo-4` (was `graph-algo-3`). The dispatch fix below removes call-graph edges between unrelated types and selects overloads by argument type, so structural graphs cached under `scan_metadata.graph_algo_version` must be re-mined. The wire schemas are unchanged.
- `graphfrag.GraphAlgoVersion` is now `graph-algo-5` (was `graph-algo-4`). A `name_only` dispatch edge no longer links a class of one dependency to an unrelated dependency under the same namespace root, a call repaired by a type's simple name no longer lands in a dependency the caller does not compile against, and Java calls on types imported on demand or on methods a type inherits now link (see Fixed), so structural graphs cached under `scan_metadata.graph_algo_version` must be re-mined. The wire schemas are unchanged.
- The chain budget is spent on the strongest evidence first: routes whose every call resolved statically, then routes that need a dispatch edge, then routes that need a `name_only` edge, and only within each of these one route per root first. Before, every kept chain of a finding could cross a `name_only` edge while a route free of one existed, so the chains contradicted the `reachable` verdict. A chain step now names the call site of its strongest recorded resolution, and call-site variants list the most certain site first, so the kept route's frames read the evidence it was chosen by. The stitched export also keeps direct routes before dispatch routes.
- The `finding_id` and `occurrence_key` of a per-value asset (one a parameter condition specialized to a resolved value) now include that value. Before, two values of one rule at one call, for example `SHA-256` and `SHA-512` at one `MessageDigest.getInstance(alg)`, shared both, so a consumer keyed on either merged them and could not address one value's reachability. Ids of per-value assets therefore change on upgrade. Ids of every other finding are unchanged.
- A live finding whose every call chain crosses a `name_only` edge now reads `unknown` with `unresolved_reason: "unresolved_dispatch"` instead of `reachable`. Such a chain rests on a call linked to a same-named method of a class not proven to be a subtype of the receiver's type, so it shows how the crypto may run, not that it does. The chains are still exported, each frame with its `entry_resolution`, together with `analysis.paths_total` and `paths_kept`; the legacy `reachable` flag is omitted. One route without a `name_only` edge keeps the finding `reachable`.
- The stitched export gives the same verdict. A finding the root reaches only when `name_only` edges are counted reads `unknown` with `unresolved_reason: "unresolved_dispatch"`; before, it read `unknown` with no reason. A dependency's mine-time entry-point index, whose depths count `name_only` edges, no longer upgrades such a finding to `reachable`. The stitch still follows no `name_only` edge, so these findings keep no chain. `finding_graphs[].unresolved_reason` is new on the stitched export; the live export already had it.
- The live callgraph export no longer caps chain depth (it was 32 frames) and no longer skips every chain of a finding with more than 100,000 routes, in the live and stitched exports alike. Such a finding now gets its sample of chains and reads `reachable` rather than `unknown`. The route walk skips branches that lead to no root, so its cost follows the chains built, not the routes the graph holds.
- The chain budget is spent on distinct routes first: one shortest route per root, recognized entry points before other roots, then further routes, and only then the same route at another call-site line. Before, a budget of 4 was often filled by one route repeated at different lines of the same caller.
- Call chains walk back through application code to where the program starts, instead of stopping at the first application frame. `TransferService.submit -> IdempotencyKeyHasher.hash` now reads `TransferHandler.handle -> TransferService.submit -> IdempotencyKeyHasher.hash`, and dependency chains start at the application's entry point rather than at the nearest application caller. An application function follows only its application callers; the function holding the crypto follows every caller. `crypto_entry_points[].root` marks these roots. A function nothing calls that holds the crypto itself stays `unreachable` unless it is a recognized `main` or framework entry, so a handler doing crypto inline now reads `reachable`.
### Fixed
- The GnuTLS C callgraph contracts now publish the HMAC key length of `gnutls_hmac_init` and `gnutls_hmac_fast` as `keySize` (derived from bytes), which key-length evidence reads, instead of the unread `keyLength`. The libjwt contracts no longer attach a key-length role to the key buffer of `jwt_set_alg` and `jwt_decode`, which is a PEM document for the RSA and EC algorithms, and the s2n-tls contract no longer attaches one to `s2n_config_add_ticket_crypto_key`, whose key is expanded into an AES-256-GCM key.
- Rules with a `parameterCondition` are now indexed for call-site specialization whatever semgrep shape they use: a top-level `pattern-either`, a sink `pattern` or `pattern-either` without `patterns`, and `patterns` nested inside `pattern-either`, at any depth. A `$FUNC(...)` callee, a `new $T(...)` constructor or a `Type.$M(...)` method now gets a key for each name that a `metavariable-regex` with a finite, `$`-anchored set of identifiers (`^(gcm_init|gcm_memory)$`) or a `metavariable-pattern` of plain identifiers allows. A typed receiver, `(AESEngine $E).init(...)`, keys as `AESEngine.init`. The key is now the callee of the outermost call, so `require("lib").build($X)` no longer keys as `require`, and a method on a call result (`Widget.make(...).with($F)`) no longer keys as the first call in the chain. A callee behind an unconstrained metavariable (`$CRYPTO.createHash(...)`), an open-ended regex or a case-insensitive regex still gets no key.
- Conditioned rules now specialize Rust and Go calls. A rule's API key is compared with the call the way each language spells it. Rust keys keep `::` (`openssl::hash::MessageDigest::from_name`, or a shorter `MessageDigest::from_name`) and match the resolved path on segment boundaries; before, no Rust conditioned rule ever matched. A Go key's qualifier (`jwt.GetSigningMethod`) is the package's name: the package clause of parsed source, or the name an unaliased import binds, so it matches `github.com/golang-jwt/jwt/v5` and aliased imports. A qualified key (`jwt.NewWithClaims`) no longer matches a Go call whose qualifier the parser could not resolve unless the call is spelled that way; a bare key (`NewWithClaims`) still matches any call to that function. A conditioned rule now applies only to calls in an ecosystem its `languages` target: the catalog holds every language's rules under shared keys, so a Rust `bcrypt::hash` call could otherwise take a Python passlib rule's condition and metadata. Key matching in other languages is unchanged.
- Python: a call from one module to a function, class or method defined in another module of the same project now links to that declaration, so call chains and reachability cross module boundaries. Declarations were keyed by their package directory without the module (`app/digest.py`'s `digest` was `app.digest`, its import spells `app.digest.digest`), and a project named by its `pyproject.toml` prefixed that name, which no import spells, onto every key (`probe.app.digest` against a callee `app.digest.digest`). Absolute and relative imports, `import pkg.mod` then `pkg.mod.f()`, flat layouts, and a pyproject name equal to or different from the package all had no cross-module caller. Every Python declaration is now keyed by the module that defines it: `pkg/mod.py`'s `f` is `pkg.mod.f`, `pkg.mod.(C).m` for a method and `pkg.mod.(C).<init>` for a constructor, and only `pkg/__init__.py` defines names at `pkg.f`. Under a pyproject name the prefix stays (`probe.app.digest.digest`), and an absolute import of one of the project's own modules is qualified with it; a call into the standard library or a dependency keeps its spelling. A root-level module at an unnamed root keys `bench.(Benchmark)._random_bytes`, and pycryptodome's `lib/Crypto/Hash/HMAC.py` keys `Crypto.Hash.HMAC.new`, the path `import Crypto.Hash.HMAC` spells. The `<package>.<stem>.<name>` alias that only a name collision between sibling modules used to add is gone, because every module now has that key; the unaliased `<package>.<name>` it shadowed, which carried no callers, is gone with it. A name a package's `__init__.py` imports with `from module import name`, relative or absolute, is its public path: a call to `jwt.encode` links to `jwt.api.encode` while its callee keeps the public spelling contracts key on, through chains of nested packages and for dependencies too, and rule-backed entry-point synthesis finds a declaration by the public path a rule api names. Exported `function_key`, `function_name`, display symbols, signatures and the occurrence keys of findings inside Python functions change with the keys. This is part of the `graph-algo-3` structural change listed above.
- A conditioned rule now specializes a finding with every value its callers pass, not only the values on the sampled call chains. A helper such as `getDigest(String algorithm)` called with many algorithm constants used to lose the values whose routes did not fit the chain budget. The values are found by following the parameter through every caller, up to the chain depth cap, and at most 256 distinct values per parameter; reaching the value bound is logged as a warning, and the depth cap at debug level. Each parameter is specialized on its own, so a rule whose condition reads two forwarded parameters is still specialized only from the sampled chains. The exported call chains are unchanged. A specialized finding whose value comes from a caller outside the sample keeps only the chains whose argument did not resolve, and when none is left its `analysis.call_chains` is `partial`.
- Java: a call argument naming a String constant declared in another class (`DigestUtils.getDigest(MessageDigestAlgorithms.SHA_1)`) now resolves to the constant's literal (`"SHA-1"`) instead of its name, so rule parameter conditions on the value match. A constant is a `static final` field or an interface field initialized from a string literal or from another such constant. The owner type is resolved through single-type, on-demand and static imports, the same package, nested types and fully qualified names; ambiguous or unknown references, non-final fields and non-String constants keep their name.
- Node: a variable assigned from an awaited call, `const key = await ec.genKeyPair()`, is now typed from that call's contract like an unawaited one, and so is a parenthesized value. The calls made on it resolve to the library's type and carry their contract role. Before, `await` (the norm for async factories such as `await SEAL()` or `await PointG2.hashToCurve(m)`) left every later call on the result keyed to the consumer.
- Interim reports of scans run with `--scan-dependencies` keep the `rules` block (source, name, version and checksum of the ruleset). The merge of user and dependency findings dropped it, so those reports had no ruleset stamp.
- A scan now builds a call graph for every supported ecosystem that has first-party findings, and resolves each finding against the graph of its own language. It used to build one graph, for the language with the most files, so in a Java-dominant repository with TypeScript modules every TypeScript finding was looked up in the Java graph and exported with `unresolved_reason: "no_containing_function"` and `reachability: "not_applicable"`. Those findings now get `reachable`/`unreachable` verdicts and call chains, classified the way the primary ecosystem's first-party findings are: against their own source packages when dependencies were resolved or `--export-callgraph-project-reachability` is set, `not_applicable` otherwise. Dependencies are still resolved for the primary ecosystem only (the dominant language, or `--dep-ecosystem`). Occurrence keys, finding IDs, the interim report, and every finding graph of the primary ecosystem are unchanged for the same input. The additional graphs are built only when `--export-callgraph` is requested; the graph fragment export still covers the primary ecosystem.
- The Node callgraph parser resolves relative imports (`import { f } from '../lib/a'`, `require('./a.js')`, a directory's `index` module) to the module path of the file they name. The specifier was kept verbatim, so the callee named a module no file declares and every cross-file call in first-party TypeScript or JavaScript had no edge: reachability stopped at the file boundary. Bare package specifiers keep their name. This is part of the `graph-algo-3` structural change listed above.
- `--scan-dependencies` on a Node package that has a `package.json` but no `package-lock.json` no longer fails the whole scan with `dependency_resolution_failed`. The npm resolver needs the lockfile to know which versions are installed, so the dependency phase is skipped with reason `lockfile_absent`, the package's own code is still scanned and analyzed for reachability, and the process exits 0. A package with both files resolves as before, and a module root below the scan root still needs both files to qualify.
- Node calls in anonymous callbacks, in functions declared by assignment or as object-literal properties, and at module scope now belong to a function, so their findings get supporting calls and contract roles. Before, the parser declared no function for `new Promise(function (resolve) { .. })`, a route handler, `exports.derive = function`, `EC.prototype.sign = function` or `module.exports = { sign: function (..) {..} }`, and recorded nothing a module runs when it loads. Each such function is now a declaration of its own: an assigned or object-literal function under its name (a prototype method under its class), and any other under `<anonymous>@line:column`, so one handler's calls never join another's lifecycle. A module's top-level calls belong to a synthetic `<module>` declaration, as they already do in Python. A variable the module binds, such as `const ec = new EC('secp256k1')`, types the calls a function makes on it when the function does not declare that name itself. On eccrypto 1.1.6, 7 of its 8 elliptic findings now resolve a crypto call, up from none, and 5 of its 7 supporting calls carry a role. Other languages are unchanged.
- The contract roles of the Node knowledge bases now reach the export. A Node consumer holds a library object in a variable (`const ec = new EC('secp256k1'); const key = ec.genKeyPair(); key.sign(h)`), and every call on it was keyed to the consumer's own file, so no Node supporting call carried a category. Four gaps are closed. The parser now names the export an import binds, through `require('m').x`, aliased destructuring, aliased ESM imports, and tsc's `__importStar`, `__importDefault` and `(0, ns.fn)(..)` output. `new C(..)` on an imported class is a constructor call. A variable is typed from the contract of the call that assigns it, so the calls made on it resolve to the contract's receiver type. Fluent chains such as `hash.sha256().update(m).digest()` resolve link by link. On an elliptic consumer written in each import style, a finding on `key.sign` now lists `elliptic.ec.<init>` and `elliptic.ec.genKeyPair` as factories and `elliptic.KeyPair.verify` as an operation. Other languages are unchanged.
- `annotate` now derives the supporting calls of a factory finding. The lifecycle selector reads a variable's calls only after the call that bound it, and annotate handed it the cached fragment's edges in target order, so a lifecycle call whose target sorted before the factory's was dropped. A Go `chacha20poly1305.NewX` finding annotated no supporting calls against one in the full export. Annotate now reads each function's edges in source order. On the repository's Go and Java fixture projects it reports 4 of 4 and 14 of 19 supporting calls, up from 0 and 11. Scan exports are unchanged.
- A JavaScript or TypeScript string argument now resolves, and matches a rule's `parameterCondition`, whatever its spelling. Before, only a double-quoted argument resolved: `initialize('QQ', ...)` and ``initialize(`QQ`, ...)`` kept no value, so `param[0]=="QQ"` could never select them, and most JavaScript code uses single quotes. The parser now records a single-quoted string, a template literal without substitutions and an escaped spelling such as `'Q\u0051'` as the double-quoted literal of the same value, so the argument expression reads `"QQ"` in the call graph and graph fragment exports. A template literal with a `${...}` substitution stays unresolved and selects nothing. Other languages are unchanged.
- `--export-graph-fragment` no longer expands the provenance of a recursive method exponentially. A method that returns a call to itself, such as a helper that unwraps a nested exception from several branches, had its return provenance inlined into itself again at every level up to the depth limit, so one argument could carry hundreds of thousands of copies of the same few source nodes. Return provenance is now inlined once per call path. On the Apache MINA SSHD `sshd-common` 2.4.0 sources the fragment shrinks from 2.0 GB to 17.7 MB and peak scan memory from 4.8 GB to 274 MB; on `sshd-core` 1.2.0 it shrinks from 4.9 GB to 39.5 MB. Findings, functions, edges, supporting calls and entry points are unchanged. Provenance keeps every distinct source node and only loses the repeated copies, so resolved parameter values do not change.
- C free-function calls now join the lifecycle of the object they operate on, so the contract roles of the C knowledge bases reach the export. C APIs pass their object as the first argument (`EVP_DigestUpdate(ctx, ...)`, `crypto_secretstream_xchacha20poly1305_push(&state, ...)`) rather than through a receiver, and the supporting-call derivation only followed receivers, so a C scan exported no supporting calls at all. The first argument now counts as the call's object when it is the address of a variable or a variable the function declares as a pointer or passes by address. A return code passed first, as in `ASSERT_STATUS(status, ...)`, stays unbound. A finding on `EVP_DigestInit(ctx, EVP_sha256())` now lists `EVP_MD_CTX_new` as a factory and `EVP_DigestUpdate` and `EVP_DigestFinal_ex` as operations. Other languages are unchanged.
- The M2Crypto Python callgraph contracts now apply from 0.11 instead of 0.40. Each contract sits in a file whose range starts at the first release whose signature matches it, checked against every release from 0.11 to 0.48.0, and the ENGINE contracts skip 0.45.0 to 0.46.2, where those APIs were absent. RSA encrypt, decrypt and sign, DSA and EC signing, DH and ECDH key agreement, digest and HMAC finalisation, `EVP.hmac`, `EVP.pbkdf2`, `EVP.PKey.digest_sign`, cipher and RC4 update, and S/MIME sign and verify are now operations instead of outputs. Contracts for `EVP.PKey.sign()`, `SMIME.SMIME.public_encrypt` and `SMIME.SMIME.public_decrypt`, which no release defines, are gone, and `EVP.PKey.digest_sign` and `EC.pub_key_from_params` now carry their released arities of 1 and 2. `EC.EC.verify_dsa_asn1`, which the detection rules now report, is contracted as an operation from 0.16.
- The Azure Key Vault Keys Java callgraph contract no longer claims ten later APIs for every 4.x release. `CryptographyClientBuilder.jsonWebKey`, the async `encrypt`/`decrypt` taking `EncryptParameters`/`DecryptParameters`, `KeyClient.createOctKey` and `KeyAsyncClient.createOctKey`, and `EncryptResult.getIv`/`getAuthenticationTag` move to `azure-keyvault-keys-java-4.3` (4.3.0 onwards). Both `disableChallengeResourceVerification` builders move to a new `azure-keyvault-keys-java-4.5`, and `CryptographyClientBuilder.disableKeyCaching` to a new `azure-keyvault-keys-java-4.9`. Scan results do not change.
- Supporting calls on a Java class now take a contract declared on its superclass or interface. A call such as `generator.generate(..)` on a `DefaultCodeGenerator`, or `encoder.encode(..)` on a `LdapShaPasswordEncoder`, carried no category, no parameter roles and a partial canonical signature, because the contract is declared once on `CodeGenerator` or `PasswordEncoder` and the lookup read only the called class. The lookup now walks the contract hierarchy and uses the nearest declaration, so a contract on the class itself still wins. Constructors are not inherited, and other languages are unchanged.
- Python call graphs keep a variable's type through a chain that re-assigns it, the form the pyca/cryptography builders are written in: `builder = builder.subject_name(..).issuer_name(..).public_key(..)`. The assignment was handled before the chain's first link read `builder`, so every link and every later call on `builder` keyed on the local name and carried no category. Consecutive statements of this form resolve too. On a consumer with three such statements, categorized supporting calls rise from 1 to 9 of 9.
- Go call graphs now resolve calls through an unaliased import of a module with a major-version suffix. The parser named such an import after the last path element, so `import "github.com/golang-fips/openssl/v2"` bound `v2` rather than `openssl`, and every `openssl.X(..)` call stayed a bare `X` that no contract or package could match. An unaliased import now binds the element before a `/vN` suffix of `/v2` or above, the only major-version suffix the module path rules allow, so `k8s.io/api/core/v1` still binds `v1`; a `gopkg.in` `.vN` suffix is stripped at every version, so `gopkg.in/yaml.v3` and `gopkg.in/yaml.v1` both bind `yaml`. Measured on golang-fips/openssl v2.0.3 scanned with its tests, the call-graph symbols of 170 of 229 findings are now package-qualified (22 before), and 20 entry points carry parameter roles (7 before). Detection is unchanged, but the occurrence key of a finding inside a function whose signature names a type from such a package changes once, because that signature now spells the type with its import path.
- Supporting calls on Go methods now carry their contract category and parameter roles. The export looked a call up by its display name, `crypto/cipher.AEAD.Seal`, while Go contracts are keyed by the method identity `crypto/cipher.(AEAD).Seal`, so every Go receiver-method call (an AEAD `Seal` or `Open`, a stream `XORKeyStream`, a `hash.Hash` `Write`, `Sum` or `Reset`) shipped uncategorized. The optional `crypto_entry_points` index and graph fragments now also report parameter roles for Go methods.
- Rust findings now join their callgraph contracts when deriving contract-role supporting calls. Rules spell an api's path with dots (`rsa.pkcs1v15.SigningKey.new`) or with `::`, the Rust call graph joins a declaration's module, type and name with dots, and the Rust KBs key both as `rsa::pkcs1v15::SigningKey.new`, so the exact comparison matched almost nothing. Both sides now take the KB spelling. An api the KB declares as a method joins as that method; otherwise an api that names a type the KB knows, such as `aes_gcm_siv.AesGcmSiv`, joins as that type and carries its lifecycle. Across the current Rust rules, the api values that join a contract rise from 107 of 1,540 to 1,360: 1,299 as a method and 61 as a type. Supporting calls still attach only when the method is declared at the path the KB names, so a type re-exported from a private submodule, such as rsa's `pkcs1v15::SigningKey`, gains none yet (#585). The `api` field, `matched_operation.symbol` and other ecosystems are unchanged.
- Rust findings now pick up the contract roles of a type the crate declares in a private module and re-exports. The Rust KBs name the path a consumer imports, such as `rsa::pkcs1v15::SigningKey`, while the call graph keys the declaration by its defining module, `rsa::pkcs1v15::signing_key`, so the two never met and no contract-role supporting call was emitted for such a type. The Rust parser now records the public path of every type a plain `pub use` re-exports, following re-export chains across the crate, and the export indexes each declaration under those paths as well. `pub(crate)` and private `use` items create no public path. On rsa 0.9.8 scanned directly, contract-role supporting calls go from 0 to 2. Findings are unchanged.
- Scanning a Rust crate now surfaces the public API methods its detection rules name as rule-derived entry points. The rule api (`rsa.pkcs1v15.SigningKey.new`) and the declaration key (`rsa::pkcs1v15::signing_key.SigningKey.new`) never matched, because the declaration keeps `::` in its module path and a re-exported type is keyed by its defining module. Both sides are now compared with `.` between every segment, each declaration is also found under the public paths of its type, and an api spelled with `::` counts as qualified. On rsa 0.9.8 scanned on its own, 41 entry points are synthesized where there were none, and contract-role supporting calls go from 2 to 35.
- Exported symbols no longer carry the scan root's directory name. When no manifest named the root module, `DetectRootModule`, the pip resolver and the multi-root merge each fell back to the target directory's basename, so a package unpacked into a temporary directory such as `pkg_pypi_pycryptodome-3.23.0-448642030` exported `pkg_pypi_pycryptodome-3.23.0-448642030.lib.Crypto.Hash.HMAC.new`, and every occurrence key of a first-party finding was hashed against that name: the same tree scanned from two differently named directories produced two sets of symbols, and nothing from one scan matched the next. C and C++ had no manifest case at all and always leaked the name. The root module is now only what a manifest declares: the `go.mod` module path, the Cargo `[package]` name, the Maven groupId or Gradle project name, the pyproject `[project]` or `[tool.poetry]` name, and, newly, the `package.json` name, which is the prefix a consumer's `require("name/sub")` resolves to and the same root a dependency scan reports. With no such manifest the root module is empty and symbols are keyed at the scan root with no prefix. A Python `bench.py` at the root exports `Benchmark._random_bytes` (function key `(Benchmark)._random_bytes`), a Go tree without `go.mod` exports `main` and `pkg.Run`, a C tree `main` and `crypto.kx`, a C++ tree `src.run`, a Rust tree without `Cargo.toml` `run`, and a Node tree without `package.json` `index.hash` and `src/util.helper`. Python's `src/` and `lib/` layout directories are transparent when they are not packages themselves, so pycryptodome's `lib/Crypto/Hash/HMAC.py` is keyed `Crypto.Hash.new`, the path `import Crypto.Hash.HMAC` spells; a `lib/__init__.py` is a real package and keeps its name. This applies under a manifest name too: with `[project] name = "mylib"` and `src/mylib/core.py`, `mylib.src.mylib.run` is now `mylib.mylib.run`, and the occurrence keys of the findings inside those functions change with it. A layout directory keeps its segment when a module it would promote is already defined at the root, by a root module or package or by the other layout directory, so `src/a/__init__.py` beside `lib/a/__init__.py` keys `src.a.f` and `lib.a.f` instead of merging both into one `a.f` that points one finding at the wrong function. A directory defines a module when a `.py` file sits anywhere below it, so `src/a/b/x.py` beside `lib/a/b/x.py` keys `src.a.b.f` and `lib.a.b.f` too, while `__pycache__` and a directory of C sources name nothing. Two sibling modules that define the same name, such as several root scripts each defining `main`, keep both under the module stem: `a.f` and `b.f` at an unnamed root, where the alias was previously joined with the empty package into `.a.f`. Python's earlier special case (an empty root when exactly one top-level package existed, the directory name otherwise) is gone with the fallback. An empty root module is a state, not a failure: `scan_metadata.root_module` is empty, occurrence keys hash against an empty subject, and a dependency scan still classifies first-party reachability from the packages of the functions under the project tree, where the empty package is one member matched exactly and never as a prefix. The function-key grammar changes with it: an empty package emits no leading separator, so an unanchored callee that rendered `.name` now renders `name`, and `ParseFunctionID` accepts `(Type).name` and a bare `name` while rejecting every key whose package starts with the separator: `.name`, `.(Type).name` and, newly, `.a.name`, which it used to parse as package `.a`. The Python contract lookups spell a packageless function the same way, `name` or `Type.name`, so a root-level declaration is looked up under the key the export shows. It also accepts Python chain keys such as `(hashlib.sha256(b)).hexdigest`, so those external calls now carry `method_name` and `target_canonical_signature` in the callgraph export.
- Python call graphs key `from pkg import submodule; submodule.Class.method(..)` with the submodule in the path. `ed25519.Ed25519PrivateKey.generate()` after `from cryptography.hazmat.primitives.asymmetric import ed25519` previously keyed `cryptography.hazmat.primitives.asymmetric.Ed25519PrivateKey.generate`, which no contract or rule `api` names.
- Python call graphs bind a variable assigned from a call chain: `padder = padding.PKCS7(128).padder()` or `enc = Cipher(..).encryptor()` followed by `padder.update(..)` now resolves to the chain's contracted return type instead of keying on the local name. On cryptography 49.0.0's own sources, uncategorized supporting calls fall from 17 to 4.
- `--scan-dependencies` no longer aborts the scan when the target carries no manifest its ecosystem's resolver can read. A Java tree with no root `pom.xml` or Gradle build file, a Go tree with no `go.mod`, and a Node tree with no `package.json` each failed AFTER detection had already succeeded: the progress stream ended `dependencies:failed` then `scan:failed`, the process exited 1, and no output file was written, so a project whose cryptography had just been found reported nothing at all. Measured on six layouts, all of which exited 1 with zero output files: a lone `Use.java` at the target root, `Use.java` under `services/payments/src/` with no manifest anywhere, `services/{a,b}/pom.xml` with no root pom, a bare `use.go`, a bare `use.js`, and a single `.java` file passed as the target with a `pom.xml` beside it. Each resolver now states whether the target carries the inputs it needs before it runs, and it is asked about the path the scan targets rather than the directory containing it, because that path is what the resolver itself receives: a single file passed as the target is not mistaken for the directory holding it. When the inputs are absent the dependency phase reports `skipped` with reason `manifest_absent` (added to the `--progress` event schema; the schema version is unchanged, because ADR 0001 states skip reasons as an open set within a schema version and requires a consumer to treat an unrecognized reason as skipped rather than as invalid), the scan continues exactly as it does without the flag, the interim report and a requested callgraph export carry the findings detection produced, and the process exits 0. Go answers for the nearest `go.mod` or `go.work` at or above the target, the same upward search the go tool performs, so a package directory below a module root still resolves the whole module rather than skipping. Rust's resolver answers the same question for a root `Cargo.toml`. Python's resolver reads the packages installed in the interpreter it locates through `VIRTUAL_ENV`, a project venv, or `PATH` rather than a manifest, so a Python target with no manifest at all still resolves that interpreter's package set: measured at 526 findings across 55 packages both before and after this change, while the resolved package count is the live interpreter's and therefore varies by machine. A Python target with no interpreter reachable at all, which previously exited 1 with the same lost output, now skips the dependency phase with the same reason. A resolver that does run and then fails is still fatal, exactly as before: a malformed `pom.xml`, a Maven or Gradle invocation that crashes, or a root that holds both `pom.xml` and a Gradle build file (`java_build_tool_ambiguous`) all end the scan with the same structured failure they did.
- `--scan-dependencies` now resolves a repository whose build manifests sit below the scan root, instead of failing the whole scan. A monorepo laid out as `services/<name>/pom.xml` with nothing at the top exited 1 with `java_build_tool_unknown` and wrote no report at all, so the detection findings already computed were thrown away with it. Every resolver in the tool expands a workspace by reading a member list that a manifest at the scan root declares -- Maven `<modules>`, `cargo metadata` workspace members, the `package-lock.json` packages map -- and nothing looked downward, so a root with no manifest had nothing to read. When the scan root holds no manifest for the selected ecosystem, the module directories below it are now discovered with one bounded walk, each is resolved by the same resolver, and the results are merged into one dependency set whose members are the discovered modules. Maven and Gradle modules in the same repository are both resolved, because the build tool is chosen per directory. A directory qualifies up to four levels below the scan root and at most 16 are resolved, which bounds how many build-tool invocations one scan can start; when more qualify the shallowest are resolved and the count is reported. Build output, dependency, hidden, test and fixture directories are not searched, and a qualifying directory is not searched further, since its own build tool reports the modules it declares. Directories excluded with `--exclude` are not searched either, matched against the path relative to the scan root, because resolving a module directory runs `mvn`, `gradle`, `cargo` or `go` inside it and those dependencies would otherwise land in the CBOM. A scan root that already holds a manifest, and a Python target, take exactly the code they took before, including their existing errors. A Go target does too when its module is declared above it: `go list` locates a `go.mod` or `go.work` by searching the ancestors, so a directory inside a module already resolves with no manifest of its own, and searching below it would resolve a nested tooling module such as `examples/*/go.mod` and lose the parent module's entire dependency list. The `manifest_absent` dependency skip the entry above introduced now runs after this downward search rather than before it, so `services/{a,b}/pom.xml` with no root pom -- one of the six layouts that entry measured, and one it reported as skipped -- resolves instead, while the skip still covers every layout with no manifest anywhere at or below the scan root, which is the other five. The `dependencies` progress phase keeps the counters and the place in the `--progress` stream it already had.
- `supporting_calls[].supporting_call.resolved_key_length` now resolves `bits` when a Java key size is a `final` field with a literal initializer, such as `private static final int RSA_BITS = 2048;` passed to `KeyPairGenerator.initialize(RSA_BITS)`. The export already promised `bits` for "a literal or simple propagated constant", and a local `final int bits = 2048;` resolved, but the parser handed a field reference to the export with its name and declared type only: class fields reached method parsing as a name-to-type map, and a field's declarator initializer was never carried with it, so the same constant declared one scope up came back `provenance: unknown` with no `bits`. Only `final` fields are read this way, because a mutable field can be reassigned from any method and its initializer is not its value; an initializer on a non-final field still resolves nothing, and interface constants written without the `final` keyword are not yet covered.
- npm dependency scans exclude each package's nested `node_modules/` tree, so child sources are scanned under their own dependency identity instead of again under the parent. Authored package sources, including `dist/`, remain in scope. Existing npm findings caches are rebuilt once to discard reports containing nested-package sources.
- A Java nested type written through its imported outer type, such as `new GoogleAuthenticatorConfig.GoogleAuthenticatorConfigBuilder()` or `Map.Entry.comparingByKey()`, now resolves to the outer type's package, the same identity a direct import of the nested type produces. The outer type's simple name was previously taken as the package, so the call matched no contract and no declaration.
- A function passed as a value to an API that runs it now has an edge from the function that registers it, so crypto inside the callback is reachable when its registrar is. Before, no edge led to it and its crypto read unreachable. The callback is not made an entry point: a registrar nothing reaches leaves it unreachable, and a function nothing registers or calls stays unreachable. The edge is recorded as `exact`, and only when the API is a known one at a known argument and the argument is a bare name, `module.fn` of an imported module, or `self.method` / `this.method` that resolves to a declared function. Supported APIs:
  - Python: `threading.Thread` and `multiprocessing.Process` (`target=`), `threading.Timer`, `atexit.register`, `signal.signal`, `functools.reduce`, the builtins `map`, `filter` and `sorted`/`min`/`max` (`key=`), `submit`/`map`/`apply_async` and the like on a `concurrent.futures` executor or `multiprocessing.Pool` the same function builds, and Django `migrations.RunPython` (registered from the class body, which reaches as a root that nothing calls).
  - Go: `sort.Slice`, `slices.SortFunc`, `time.AfterFunc`, `sync.Once.Do`, `errgroup.Group.Go`, `filepath.Walk` and `WalkDir`, and a few more standard calls; the argument must be a function of the package or `pkg.Func`. A handler field assigned after the struct is built (`cmd.RunE = run` on a `cobra.Command`) is now an entry point, as the `&cobra.Command{RunE: run}` form already was.
  - JavaScript and TypeScript: `setTimeout`, `setInterval`, `setImmediate`, `queueMicrotask`, `process.nextTick`, `new Promise(fn)`, Electron `ipcMain.handle`/`on`, and, matched by method name because the receiver's type is unknown, `.map`/`.forEach`/`.filter`/`.reduce`/`.flatMap`, `.then`/`.catch`/`.finally` and `.on`/`.once`/`.addEventListener`. `.find`, `.findIndex`, `.some`, `.every` and `.sort` are not matched: they are as likely a domain method as an Array one.

  Still unresolved, with no edge: a callback handed to a function that is not in these lists (`register(fn)`, `api.handle(path, fn)`), a call result, a lambda stored in a variable, a method value on a typed receiver in Go, a name bound in the registering function or in a function around it (a parameter, a local, a loop, `with`, comprehension or destructured variable, a nested definition, a named result), and registrations at Go package level.
- A finding specialized by a parameter condition now fills its metadata placeholders (`$family`, `$mode`, `$padding`, ...) by name. The names come from the rule's own named groups applied to the resolved value, so `AES/GCM/NoPadding` reads family AES and mode GCM, and `RC4` keeps its name. Before, the names were taken from the position of the condition's groups, which shifted fields (family `CBC`, mode `PKCS5Padding`) or left them blank when the condition captured fewer groups than the rule names. The blank generic anchor of a dynamic selector call is no longer reported beside the per-value assets that replace it. It stays when no value resolved, and when any route into the call is not accounted for by a per-value asset: a caller whose value is dynamic, a value no rule variant matches, or an enumeration cut short. The rule's own regexes bind the way semgrep's `metavariable-regex` does, from the start of the value: a regex that does not end in `$` binds on a prefix, and one that does is matched in full.
- A finding specialized by a parameter condition now rates `analysis.route_evidence` and `analysis.no_callers_only` from the chains that survive the condition. Before, both came from the containing function's unfiltered trace, so a finding whose condition refuted the direct route still read `route_evidence: direct`. With no chain left, both are absent.
- A finding whose selector value enumeration was cut by the walk's depth cap or by its value bound now reads `analysis.call_chains: partial` in the callgraph export, and the cut is logged as a warning. Before, the cut dropped caller values without any mark, so a specialized finding could look complete while a caller's value was missing.
- Java interface and abstract-class dispatch now links a call only to methods of real subtypes of the receiver's declared type. Before, a call whose target the graph could not find exactly was linked to every method with the same name and argument count under the same two-segment package root, so `TikaInputStream.get(File, Metadata)` reached `org.apache.cxf...JaxrsResponseFuture.get(long, TimeUnit)` and chained on through unrelated libraries to findings that no caller reaches.
- Subtypes for that dispatch come from the extends and implements clauses of the parsed sources, followed transitively and resolved through each file's imports. The bytecode type hierarchy is not consulted at this stage, because the call-graph build runs dispatch before it resolves types from bytecode. An ancestry that passes through a type only a jar defines therefore counts as incomplete, and the edge stays and reads `name_only`.
- A superclass method is still a dispatch target when some implementing subclass inherits it without overriding.
- An edge is dropped only when the candidate's whole ancestry is known and excludes the receiver type. When some ancestor's supertypes are not in the graph (an unindexed library base class, a language whose parser records no base classes), or a supertype's simple name is shared by several known types, the edge stays as before and its chain step reads `name_only`.
- The graph can still miss a subtype relation it has no record of at all, for example one that goes through a member type inherited from a supertype in an unindexed jar when a graph type of the same simple name sits in the caller's package, so a missing hierarchy can in rare cases still hide a path.
- Go interface dispatch links only types that declare every method of the interface. Methods promoted from an embedded field are not seen.
- A call on a class that inherits the method links, as exact edges, to every inherited declaration of that name and arity not overridden by a nearer class, so an overload declared further up stays reachable past a nearer overload. The edges then narrow by argument type. The Node parser now records `class Sub extends Base` clauses for this.
- An overloaded Java method is resolved by the static types of the call's arguments before any dispatch fallback. `tika.parseToString(stream)` with an `InputStream` argument links to `parseToString(InputStream)` only, not also to the `File`, `Path` and `URL` overloads. A Java type name counts as certain only when the source spells it fully qualified, or when the file declares no type parameter or local class of that name and at most one type of that simple name exists in the graph (source types including nested ones, and indexed bytecode types); Java's scoping is not modeled beyond that. An overload wins outright only when every argument's type is certain and equals its parameter type; otherwise every overload that accepts the known types is kept, except one that another accepted overload beats whatever the untyped arguments turn out to be (the same parameter types at the untyped positions, the exact types at the typed ones). Argument types come from declared variables, literals, string concatenation, constructors and the return type the graph records for a called method; an argument whose type the call site does not establish constrains nothing. An argument or parameter whose type is not certain, or whose class hierarchy is not fully in the graph, is assumed to fit, so it never rules an overload out. When no overload accepts the recorded types, all same-arity overloads are kept as before.
- `--export-callgraph` now fills `call_chains[].entry_resolution` and `entry_declared_type` in the local CLI export, as schema `6.13` defines them and the stitched export already did: `exact`, `interface_dispatch`, `python_subclass_dispatch` or `name_only` for how the call arriving at each frame was resolved, and the static type a dispatch expanded. A consumer can keep the certain part of a route and discount the rest. The schema version is unchanged.
- A Go call through an interface now links to implementers declared in other packages, not only the interface's own package. Before, a method reached only through an interface whose implementer lived in a sibling package or module had no callers, and its finding read `no_callers`.
  - The edge stays `interface_dispatch`, and a type still has to declare every method of the interface by name and arity.
  - When more than 8 types in other packages implement the interface (a small one such as `Close() error` is satisfied by many), those edges are recorded as `name_only`, so a route through them reads `unknown`, never `reachable`. Implementers in the interface's own package are not counted and keep `interface_dispatch`.
  - An interface with an unexported method is linked only to types of its own package, since no other package can implement it.
  - With dependencies resolved, a dependency's type implements an interface of its own artifact or of one it depends on, and never one of the scanned project.
  - Other ecosystems keep their namespace-root bound unchanged.
- A Go call through a struct field, `r.cache.Get()` or `s.discovery.get()`, now links to the method it calls. Before, the call was recorded with no callee type, so a method reached only that way had no callers and its finding read `no_callers`.
  - The field's declared type comes from the struct declaration, resolved through the file's imports (aliased imports included), in this or another package.
  - A concrete field links to the method with an `exact` edge. A field of interface type links to the interface method and to every implementer, as `interface_dispatch` edges.
  - The receiver must be the method's own receiver or a typed local or parameter, and the field a named, non-generic field of a struct the graph declares once.
  - These shapes stay unresolved, as before: a longer chain (`r.a.b.M()`), a promoted embedded field, a func-typed field, a field typed by a type parameter or a generic type, an indexed element, a field two or more declarations of the same struct (build-tag variants) type differently, and an unqualified field type under a dot import (`import . "x"`).
  - A field whose type is not declared in the graph (`error`, `sync.Mutex`) records a call to that type's method but adds no name-based fallback edge.
  - Behavior change: a Go receiver typed `pkg.Type`, where `pkg` is not an import of the file, now resolves to no type instead of `<package>.pkg.Type`, so that call stays untyped rather than carrying an identity that matches nothing.
- In Go, a call on a loop variable now has an edge when the ranged collection's element type is known: `for _, s := range m.sources { s.Load() }` over a slice, array or map struct field (and `xs[i].M()` on one), or over a typed local, parameter or composite literal. A concrete element type links exactly to the method, and an interface element type fans out to its implementers. Before, the loop variable had no type and the call got no edge, so code reached only through such a loop read unreachable. A channel, string, integer or function range, an `any` or `interface{}` element, a named slice type, a call result and a name redeclared inside the loop stay unresolved. The parameters of a function literal now shadow outer names inside it.
- A Java `name_only` dispatch edge now stays inside the artifacts that could hold the subtype it guesses. A class whose ancestry is only partly known is linked only when its artifact is the receiver type's artifact, is the scanned project, or depends on the receiver type's artifact in the resolved dependency graph (for an abstract-class call, either direction). Before, the two-segment namespace root was the only bound, so `WriteOutContentHandler.toString()` in `tika-core` linked to `Vector1D.toString()` in `commons-math3` and chained through POI, PDFBox, Log4j, CXF and Ehcache to BouncyCastle findings that no caller reaches. A proven subtype is linked across artifacts as before. Without a resolved dependency graph, a guess stays in the receiver type's own artifact or the project.
- A Java call the bytecode index repairs by the type's simple name now links only to a class the caller's artifact compiles against: its own, the project's, or a dependency's in the resolved dependency graph. The parser keys a call on a private nested class, such as `new Holder(queue)` inside ehcache's `VicariousThreadLocal`, as a same-package type no graph declares, and the index then rewrote it to the only other `Holder` it knew, BouncyCastle's `org.bouncycastle.asn1.x509.Holder`. That edge had no `entry_resolution` and made BouncyCastle findings reachable from ehcache.
- A Java call on a type imported only on demand (`import com.nimbusds.jwt.proc.*;`) now links to the type in the package that declares it. The parser keyed such a type on the calling file's own package, or on its first on-demand import, without knowing which package declares it; the call now moves to the one package, among the file's own and its on-demand imports, that declares the type in the scanned source, the file's own package first. A name two on-demand imports both declare is left as it was. A call on a type that declares no method of that name now links to the method the type inherits and to the implementations in its known subtypes also when the type is an interface, or declares no method at all. Together these left the HS256 ID token check of `oauth2-oidc-sdk`'s `IDTokenValidator.validate` with no edge into `nimbus-jose-jwt`: `ConfigurableJWTProcessor.process` and `SignedJWT.verify` named types in the wrong package, and `ConfigurableJWTProcessor`, an empty interface, took `process` from `JWTProcessor`. The route to `MACVerifier.verify` now holds with `exact` and `interface_dispatch` edges.
- A JavaScript or TypeScript import written with a file extension into another directory (`import { f } from "./lib/a.js"`, `from "../bootstrap.ts"`) now links the call to the function declared in that file. Before, the callee was keyed under the importing file's directory instead of the target's, so the call reached nothing and a finding in the imported file read as having no callers. Imports without an extension, `require` calls, and imports of a file in the same directory were not affected.
- JavaScript and TypeScript files that run as scripts are now program entry points, so crypto at their top level (`<module>`), or reached only from it, is reachable with root kind `main`. A script is a file whose first line is a shebang naming `node`, `bun`, `deno`, `tsx` or `ts-node` (also through `env -S`), or a file a `package.json` script runs with one of those runtimes (`tsx scripts/seed.ts`, including commands chained with `&&`). Plain library modules, and files only a linter or test runner names, stay non-entries. Also fixed: two files of one directory with the same name and different extensions (`run.ts` and `run.mjs`) shared one module identity, so one of them lost its top-level declaration and its findings came out `not_applicable` with `no_containing_function`; the file Node resolves for `./run` keeps the identity and the other keeps its extension (`run.mjs`).
- A `bin`, `main` or script target written with an extension that exists on disk (`node scripts/cli.mjs`) now roots only that file, not a same-named sibling (`scripts/cli.ts`) or a `src/` or `index` candidate; the `dist/` to `src/` mapping applies only when the named file is missing. An import written with its extension (`./run.mjs`) resolves to that file.
- Importing a project module now reaches the code it runs when it loads. A JavaScript or TypeScript module's top level runs when another module imports it, but nothing linked the importer to it, so crypto at the top level of the imported module, or in a callback it registers there (`api.handle('channel', async () => ...)`), read as a root nothing calls even though an entry point imports it. The importer's top level now has an `exact` edge to the imported module's top level for a relative `import './x'`, `import a from './x'`, `export ... from './x'`, `export * from './x'` and a top-level `require('./x')`, resolved as other relative imports are (explicit extensions, `index` files). A module nothing imports stays unreachable. No edge is added for a package import, a dynamic `import()`, or a `require` inside a function (which runs only when that function does). TypeScript erases some imports, and those add no edge either: `import type` / `export type ... from`, a clause whose specifiers all carry the inline `type` keyword, and, in a `.ts`/`.tsx`/`.mts`/`.cts` file, an import whose names are never used as a value. A name used only as `typeof X` in a type counts as a value use and keeps the edge, as does any import in a JavaScript file; a bare `import './x'` always counts.
- The JavaScript and TypeScript call graph now types the receiver of `x.m()` from what the code declares, so a call on an object of a project class links to that class's method and crypto inside such methods no longer reads as unreachable or `no_callers`. A receiver is typed from `const x = new X()` in a function or at module level (used by functions of the same module), `new X().m()`, a parameter or variable annotation `p: X`, a class field (`h: X`, `h = new X()`, a constructor parameter property, or `this.h = new X()` in the constructor), and the declared return type of a function (`function make(): Base`, then `const t = make(); t.run()`, across modules too). X resolves through the file's named, default and namespace imports of project modules, or to a class of the same file. The edge is `exact`; a call on an abstract class whose method is declared abstract also reaches the subclasses' overrides as `interface_dispatch`, across modules when each subclass's bases, resolved through imports, lead to the class.
- An imported singleton now resolves to its class: with `export const projectService = new ProjectService()` or `export default new X()` (or `export default x` for a module variable of known class) in one module, `projectService.createProject()` in a module that imports it links to `ProjectService.createProject`. Only `const` exports count.
- A TypeScript `abstract class` is now parsed: its concrete methods are declared, and an abstract class with only abstract methods is still known to the graph and to the dispatch that fans out to its subclasses.
- Left unresolved, with no edge: a receiver whose type the source does not settle, that is an interface, a type alias, a generic, a union or `any` annotation, one that is rebound (`let x = new A(); x = other()`, in the function or in a nested function), shadowed by a parameter or destructuring, typed by a class from a package outside the scanned tree, or declared twice with different classes. Also unresolved: path-alias imports (`@/service`), barrel re-exports of a singleton, `export { x }` and CommonJS `module.exports = new X()`, a `static` field, a field inherited from a base class, the return type of a method (`this.make()`) or of a function with a generic or union return type, a variable of an enclosing function used inside a callback or closure (a module variable is read there only when no enclosing function declares the name), a default import named differently from the class the module exports by default (the module's own default-export class is used, and none when it has none), an unannotated class field that code outside the class assigns (`svc.h = value`), and a base class that is not resolved through the file's imports (a library's `Base` is never taken for a project class of the same name).
- A Python class with a call in its body (`queryset = Model.objects.all()`, `template = load()`) lost its base classes for entry-point matching, so its framework methods, such as Django REST framework `ModelViewSet.create` or Django `View.get`, were no longer entry points and crypto in them could read as unreachable. The class body now carries the class's bases like its methods do.
- A Python method called on an object built by a constructor now links to that class's method in the call graph, so a finding inside it is no longer reported unreachable when its only callers reach it that way. This covers a local bound to the constructor call (`s = Scanner(cfg); s.scan(p)`), a call made directly on it (`Scanner(cfg).scan(p)`) and a chain such as `A().b().c()`, for a class imported from another module, re-exported by its package, or defined in the same file. A constructor annotated `-> None` no longer hides the class. A receiver typed from a function's declared return annotation (`x = make()` with `-> Scanner`) is linked too. The receiver is typed only from a class the scanned tree declares: a rebind to a call of unknown type, a function that shares the class's name (local or imported), a name that is no class, a class named in a subscripted annotation such as `Optional[Scanner]`, or an annotation naming a class from another module links nothing. A class with no methods of its own and a chain split across several lines are not typed, so they link nothing.
- A Python project nested below the scan root (a monorepo's `packages/<name>/src/<import_name>/`) is now keyed by its import name, so `from <import_name>.module import X` links to the declaration. Before, the modules kept the `packages.<name>.src.` prefix, no import matched, and crypto reached only through such an import read as having no callers. A directory is re-rooted only when all of these hold: it has a `pyproject.toml`, `setup.py` or `setup.cfg`; it has a `src` or `lib` directory holding Python, or its manifest declares `packages` or `package-dir`/`package_dir`; no project file imports a module through the directory's own prefixed path (`packages.<name>...`); and every top-level module it defines is not already defined by the scan root, a dependency, or an earlier project. Anything else keeps the directory-prefixed keys it had, so a root-level `from tools.x import mod` still resolves. Names every project has its own copy of (`tests`, `docs`, `examples`, ...) never count as a clash. Known limit: when sibling projects define the same top-level name, imports link to the first one in path order only; the later project keeps its prefix and its imports do not link.
- A finding whose rule has a `parameterCondition` that every route contradicts now reads `unreachable` (`reachable: false`) instead of `reachable` with no chain. Each route's caller passes an argument that refutes the condition, for example `MessageDigest.getInstance(alg)` reached only with `"SHA-1"` and `"SHA-256"` under a rule for `param[0]==EXAMPLE`, so the crypto the rule describes runs on no known route. This is the answer the graph fragment's `crypto_entry_points` already gave by not listing the finding. When the chain budget left a route or a call site into the function unexamined, the finding reads `unknown` with `unresolved_reason: "traversal_truncated"`, because an unexamined call may satisfy the condition. When every route found crosses a `name_only` edge, the refuted routes are guesses, so the finding reads `unknown` with `unresolved_reason: "unresolved_dispatch"` as it would without the condition, never a definite `unreachable`. A route whose argument did not resolve still keeps the finding `reachable`.
- A finding on a fluent call chain whose rule has a `parameterCondition` keeps its `call_chains`. The condition was read against the outermost link of the chain instead of the call the rule matched, so `createHash('md5').update(email).digest('hex')` tested the first-argument condition for `md5` against `'hex'`, and the finding read `reachable` with no chain. The same held for Java (`MessageDigest.getInstance("MD5").digest("salt".getBytes(UTF_8))`) and Python (`hashlib.new("sha256", data).hexdigest().encode("ascii")`) whenever the outer link's argument resolved to a value. `matched_operation.symbol` and `occurrence_key` are unchanged: both still name the outermost link.
- A depth limit that cuts every route of a finding before a root now reads `unknown` with `unresolved_reason: "traversal_truncated"` and `analysis.call_chains: "partial"`, instead of `unreachable` with the analysis `complete`. A chain the limit cuts inside application code is marked `depth_limit` and the analysis `partial`. The live export has no depth limit by default; the limit applies to SDK callers that set one.
- A parameter condition now matches a string literal written with single quotes or a plain backtick template. `hashlib.new('sha1')` and `createHash('sha1')` satisfy a first-argument condition for `sha1`; before, only double-quoted literals had their quotes stripped, so the quoted text never equalled the rule's value and the value also reached asset names with its quotes. The quote handling is the same function the entry-point guard matching uses, so a guard on a selector value also matches a single-quoted or backtick literal now.
- A per-value asset (one a parameter condition specialized to a resolved value) now reads its reachability from the routes that carry that value. Before, the verdict came from the enclosing function's trace, so a value that arrived only through a `name_only` guessed edge read `reachable` whenever another value of the same call had an exact route. It now reads `unknown` with `unresolved_reason` `unresolved_dispatch`, `route_evidence` `name_only` and no `reachable` flag, as any finding whose routes are all guesses does. A value reached only from a caller nothing calls is unchanged: it reads `reachable` with `analysis.no_callers_only` set, the same as a finding reached only from such a caller.

## [0.27.2] - 2026-09-17
### Changed
- Dependency scans using OpenGrep now also reuse successful ignore-file capability discovery within a run. Preferred scan help and global help fallback behavior are preserved; failed or canceled discovery remains retryable, and every selected source target is still scanned.
- Dependency scans using OpenGrep now reuse successful executable version discovery within a run. Each source target is still scanned, configuration stays isolated, and executable or ambient probe-context changes trigger fresh discovery. Canceled and failed probes remain retryable.
- A published package whose compiled output is its only source is now scanned instead of skipped. `dist` and `build` are in the default exclusions because in a CHECKOUT they hold generated copies of the sources beside them, but in a published npm tarball they are frequently everything there is, and excluding them left the scanner with nothing to read. Measured on `@azure/cosmos` 4.10.1, which ships only `dist/`: the same scan with the same rules reported 0 findings by default and 6 files with the exclusion lifted -- and a zero meaning "nothing was read" is indistinguishable in a report from one meaning "no cryptography here". The exclusion is now dropped only when the directory holds the target's only source: one source file anywhere the scan would actually read, including under `src/`, keeps the defaults exactly as they were, a `dist` nested below real source stays excluded, and `package.json`, `README`, `LICENSE` and TypeScript declaration files do not count as source. Installed `node_modules`, vendored copies and test directories do not count either, since the scan excludes them too and a package would otherwise stop being rescued the moment its dependencies were installed. Pointing the scanner at the built output itself (`scan pkg/dist`, or a file inside it) reads it. The check abstains and keeps the defaults whenever it cannot finish -- an unreadable directory or a tree past its entry cap -- because a partial answer is indistinguishable from "this is all there is". `--no-default-exclusions` is unaffected.
- Node/npm projects now resolve their dependencies for `--scan-dependencies`. A node target previously fell through to `No resolver for ecosystem, skipping dependency scan` and exited 0, so a Node project with a full cryptographic dependency tree looked identical to one with none. `NpmResolver` reads `package.json` and `package-lock.json` (v1 and v2/v3 shapes) and maps each dependency to its installed directory, resolving edges through node's own lookup order so a nested copy resolves to the nested copy. Dev dependencies are included, matching the cargo, go and pip resolvers. Absent packages are classified: optional platform packages and omitted dev packages are expected, while a missing required package fails and is named. Workspace members are reported as `WorkspaceMembers`, and the workspace root's own source now reaches the callgraph via the new `PackageDir.ExcludeDirs`, which keeps members from being parsed twice. npm dependency findings now carry a PURL (`purl.Dependency` returned an empty string for node, which also disabled rule-PURL version enrichment).
- The Node/JavaScript callgraph parser now scopes a function's identity to its MODULE rather than its directory, and binds a containing function for methods written outside a `class_declaration`. Two files in one directory declaring a same-named function previously produced one function, with the loser reported `no_containing_function` and its call site carrying no reachability at all -- `index.js` beside `utils.js`, each with a `hash()`, is ordinary Node layout, and the failure is a wrong answer rather than a missing one, since the emitted key is well formed. The file's extension is dropped so `a.js`, `a.ts` and `a.tsx` remain one module as a Node resolver treats them, and a dotfile whose whole name is its extension keeps that name so `a/b/.js` does not take the key of `a/b.js`. Separately, a class expression bound to a variable, a shorthand method in an object literal, and a class field initializer each matched at the rule layer and bound no function; field initializers are now attributed to one synthetic per-class `<clinit>` whose span covers the class body, following the Java parser's precedent, so a call inside a real method still resolves to that method by tightest span. A 23-construct grammar matrix is committed as a regression test: 19 of the 23 already resolved, the three shapes above are fixed here, and `crypto['createHash'](..)` stays unmatched at the rule layer.
- CycloneDX CBOM output now declares and validates schema 1.7, including the `key-wrap` primitive. Exact registered OIDs are shared by interim JSON, CBOM, graph fragments, annotations, and callgraph matched operations; ambiguous family and branch identifiers are omitted.
- The `pyjwt` callgraph contract now covers the PyJWS layer, the `PyJWT`/`PyJWS`
  constructors under both import spellings, and the algorithm-registry
  configuration calls, and labels `encode`/`decode` as `operation` rather than
  `output`. A consumer that builds an instance into a local variable
  (`inst = jwt.PyJWT(); inst.encode(..)`) previously had that call keyed on its
  own variable path and joined nothing; the factory entries give it the
  library's key. The `>=2.0,<3.0` range is unchanged and is bound by the return
  type — `encode` returns `bytes` in the 1.x line and `str` from 2.0.0.

### Added
- A callgraph contract KB for the `liboqs-python` PyPI package, so a consumer's post-quantum call sites resolve to a declared signature instead of an uncataloged frame. liboqs-python is a ctypes binding over the liboqs C library, so these entries type the PYTHON API only and no C symbol is claimed. 43 entries for 18 methods across the three entry-point classes `KeyEncapsulation`, `Signature` and `StatefulSignature`: arity is an exact match key for Python, and each constructor needs FOUR keys because the module re-exports every public name from `oqs/oqs.py` through `oqs/__init__.py` -- `import oqs; oqs.Signature(..)` and `import oqs.oqs; oqs.oqs.Signature(..)` emit no `.<init>` while the two `from`-import spellings do, and all four are ordinary consumer code. `__enter__` is contracted on all three classes and that is load-bearing rather than plumbing: `with oqs.KeyEncapsulation(alg) as kem` is the library's only documented idiom and the `as` target takes its type from `__enter__`. Enumeration and interrogation helpers, `free`, `__exit__` and the stateful signature counters are deliberately not contracted -- they perform no cryptography -- and `oqs/rand.py` and `oqs/serialize.py` are outside this KB, the latter on a measured basis: one call site in the library's own author code and none across 854 files of a 21-package consumer draw.
- A callgraph contract KB for the `Pyfhel` PyPI package, so a consumer's homomorphic-encryption call sites resolve to a declared signature instead of an uncataloged frame. Pyfhel is a Cython wrapper over a C++ backend, so these entries type the consumer's request through the Python API and claim none of the backend's symbols. The package and the class share the name `Pyfhel`, which is why the constructor needs THREE keys rather than the usual two: `import Pyfhel; Pyfhel.Pyfhel(...)` emits no `.<init>`, `from Pyfhel import Pyfhel; Pyfhel(...)` emits `Pyfhel.Pyfhel.<init>`, and the submodule spelling the distribution's own `__init__.py` writes emits a four-segment `Pyfhel.Pyfhel.Pyfhel.<init>`. Those entries are what makes the other 101 join -- without them the graph emits the consumer's own variable name. 116 entries for 65 keys because arity is an exact match key for Python and this library's signatures change shape between its 2.x and 3.x lines, so both eras' spellings are declared with their own arities. `decrypt`, `decryptInt` and `decryptFrac` carry `confidence: low` and no `canonical_return_type`, because their return type differs between the two eras (or by argument) at the same arity. Homomorphic evaluation, the plaintext encoder, the context serialization and the property readers are deliberately not contracted.
- A callgraph contract KB for the `python-gnupg` PyPI package, so a consumer's OpenPGP call sites resolve to a declared signature instead of an uncataloged frame. python-gnupg implements no cryptography -- it builds an argv and runs the `gpg` binary -- so these entries type the consumer's REQUEST and every return type is one of the library's own status-line parsers (`Crypt`, `Sign`, `Verify`, `GenKey`, `AddSubkey`, `ImportResult`, `ListKeys`, `ScanKeys`, `SearchKeys`, `SendResult`, `AutoLocateKey`). The whole distribution is one module, so there is no submodule spelling to declare, but the constructor still needs TWO keys: `import gnupg; gnupg.GPG(...)` emits no `.<init>` while `from gnupg import GPG; GPG(...)` does, and both are ordinary consumer code. Those two entries are what makes the other 116 join -- without them the graph emits the consumer's own variable name. 118 entries for 24 methods because arity is an exact match key for Python and eight of these methods forward `**kwargs` to a `_file` sibling, so one method is callable at up to nine argument counts; every method's range is derived from its declared signature. `export_keys` carries `confidence: low` and no `canonical_return_type`, because it returns `str` or `bytes` depending on its `armor` argument. Key deletion, ownertrust writes, recipient listing and the argv/validation helpers are deliberately not contracted.

### Fixed
- Cached dependency findings now distinguish the current analysis engine/version, crypto-finder version, effective scan settings and execution context. Scanner validation runs before cache reuse, unavailable version identity bypasses caching, pre-canceled scans cannot race a warm hit, and legacy keys incur one cold rescan. Executable/source content changes at unchanged versions are not fingerprinted; use `--findings-cache none` for those comparisons.
- Concurrent dependency scans now isolate scanner configuration per invocation, so executable paths, exclusions, arguments, environments, and deduplication settings cannot leak between scans. Scan configuration maps and slices are copied during initialization.
- Docker image builds (and therefore tagged GitHub Releases) no longer fail because Debian Trixie replaced `curl` `8.14.1-2+deb13u4` with `8.14.1-2+deb13u5`. Images pin the currently published package.
- A Python `with <call> as name:` binding is now treated as an assignment for type propagation, so a receiver held by a context manager resolves against a contract instead of joining nothing. The walker already BOUND the name as a local, but `pythonAssignedVarFromParent` recognized only assignment statements, so no `AssignedVar` was recorded and the callee's return type had nothing to attach to: every call on a context-managed receiver emitted the CONSUMER'S OWN VARIABLE NAME. Measured on a probe package whose modules differ only in import spelling, with the constructors contracted: the `with`-statement module's call sites emitted `probeconsumer.k.generate_keypair()`, `probeconsumer.k.encap_secret(?)`, `probeconsumer.s.generate_keypair()` and `probeconsumer.s.sign(?)` -- the uncontracted shape -- and now emit `oqs.KeyEncapsulation.generate_keypair()`, `oqs.KeyEncapsulation.encap_secret(?): builtins.tuple`, `oqs.Signature.generate_keypair()` and `oqs.Signature.sign(?): builtins.bytes`. The three sibling modules, which use plain assignment, resolved correctly before and after. This affects every Python library whose API is context-managed. The multi-item form `with A() as a, B() as b:` binds each target to its own call, and `except E() as e:` reaches the same path. Plain, `self.`-attribute and unassigned call shapes are unchanged and are pinned by test.
- Maven root-module detection now returns `groupId:artifactId` instead of groupId alone, so artifacts sharing a groupId (e.g. BouncyCastle's `bcprov-jdk18on`/`bcutil-jdk18on`) get distinct dependency identifiers in exported findings instead of colliding. (#520)

## [0.26.0] - 2026-09-10
### Fixed
- `StitchWithOptions` no longer runs a full backward walk for every dependency
  entry point when composing cross-component reachability; it skips any entry
  point a shared forward pass already proves can't reach the root component.
  Components whose dependency closure includes a crypto-heavy library (a
  provider publishing thousands of entry points) stitch dramatically faster,
  with identical output.
- An aliased Python `from`-import is now keyed on the name the LIBRARY exports rather than on the consumer's alias, so an aliased call site resolves against a contract instead of joining nothing. `FileAnalysis.Imports` records only the module a name came from, so wherever the local binding was spliced into a callee key the result carried the consumer's spelling: `from eth_hash.auto import keccak as kek; kek(d)` emitted `eth_hash.auto.kek`, `from eth_hash.main import Keccak256 as K; K(b)` emitted `eth_hash.main.K.<init>`, and `from jose import jwt as jose_jwt; jose_jwt.encode(..)` emitted `jose.jose_jwt.encode`. No contract can enumerate a consumer's aliases, so every aliased site loaded a key nothing could join -- indistinguishable from having no contract. This affects EVERY Python library, not only the one that surfaced it: over a 170-file Python fixture corpus spanning 36 libraries, **33 resolution sites move** across four already-merged families -- coincurve (`PrivateKey as DeepPrivateKey`), eth-account (`Account as EthAccount`), python-jose (`jwt as jose_jwt`) and authlib (`jwt as authlib_jwt`) -- while the DISTINCT `occurrence_key` set is byte-identical before and after (798/798: no crypto asset gained, none lost), crypto entry points hold at 107 and supporting calls at 94. The imported symbol's type-ness now follows the ORIGINAL name in BOTH directions, which takes `delete(analysis.ImportedTypes, alias)` and not only an add: `recordImportedPythonSymbol` runs first with only the alias to go on, so without the delete a capitalised alias of a lowercase function kept its constructor binding and the key gained an `<init>` the library has no constructor for -- `from eth_hash.auto import keccak as Keccak; Keccak(d)` emitted `eth_hash.auto.keccak.<init>`. A lowercase alias of a class keeps its `<init>`; a capitalised alias of a function does not gain one. The shape is ordinary in real code: eth-utils 1.9.5 `eth_utils/crypto.py:3` writes `from eth_hash.auto import keccak as keccak_256`.

  Measured independently on the `py-ecc` corpus, which is wider than the one above and is quoted here as that family's measurement rather than this one's: a symbol diff over 864 files and 20443 sites changed 3467 rows on the py-ecc sdists, 45 sites on the merged python fixtures and 39 over seven real consumers. It ACTIVATES entries in three already-merged contracts that were dead under alias keying -- `pycryptodome.yaml:83` `Crypto.Hash.SHA256.new`, `python-jose.yaml:90,187` `jose.jwt.encode` / `jose.jwk.construct`, and `authlib.yaml:61` `authlib.jose.jwt.encode`, the last three reachable from jwcrypto's own false-positive fixture, where `authlib.yaml:28-29` had documented an expectation that did not previously hold. It also corrects real consumer code: `lido 1.1.0 lido/validate_keys.py:62,74` and `geode-finance 1.0.0 geode/utils/bls/validate.py:68` move `bls.Verify` from the unjoinable `py_ecc.bls.bls.Verify` to `py_ecc.bls.G2ProofOfPossession.Verify`.

  ONE DISCLOSED REGRESSION IN MARGIN, NOT IN CLASS. A name rebound at MODULE level -- `def`, `class` or assignment -- still resolves to the import, so the library's key is attributed to the consumer's own object. That over-propagation is PRE-EXISTING and already landed for the unaliased spelling on the previous revision (`from m import f` plus a module-level `def f` emitted `m.f` there too); what changes is that the ALIASED spelling used to over-propagate an unjoinable alias-shaped key and now over-propagates a joinable one, so the wrong attribution reaches a contract. A rebind by assignment inside the same function is honored correctly. Both the limitation and its scope are pinned by `TestPythonModuleLevelShadowOverPropagates_KnownLimitation`, which says to delete itself if module scope ever becomes visible.
- A Python consumer that constructs a crypto object into a local variable and calls a method on it on the NEXT line now resolves that method against the library's contract, instead of keying it on the variable name. `propagatePythonAssignedVarTypes` took a variable's type only from an in-graph `FunctionDecl`, which cannot exist for a DEPENDENCY's factory when the consumer's own code is the scanned tree, so `key = PrivateKey(secret)` followed by `key.sign(msg)` emitted `<module>.key.sign` and joined nothing while the single-expression `PrivateKey(secret).sign(msg)` resolved correctly. Since every Python contract's operation entries hang off a factory's return type, that made most of them unreachable for the call shape real code writes -- measured on both the coincurve and the already-merged ecdsa contracts. The KB is consulted only where the previous lookup returned nothing, so an in-graph declaration still wins and no result that already resolved can change. The KB is queried with the contract's own `Package.Type.Name` spelling rather than `FunctionID.String()`, which renders a type-qualified id as `Package.(Type).Name` and matches no key. A rebind whose callee has no knowable return type invalidates the tracked entry, so a stale type cannot reach a later call on the same name; a rebind that is not a call — a `for` target, a `with ... as`, a tuple unpack, or a nested `def`'s parameter — is invisible to a pass that walks only a decl's calls, and is pinned as a known limitation rather than papered over. THE BLAST RADIUS IS IN SYMBOLS, NOT ASSETS: over a 160-file python fixture corpus spanning 34 crypto libraries, the asset set is byte-identical before and after (0 lost, 0 gained) while **157 of 677 callee resolution sites change** — 172 of 815 counted as call-chain node occurrences — across ten already-merged libraries: m2crypto 83, azure-keyvault-keys 26, eth-account 14, ecdsa 11, google-cloud-kms 7, authlib 6, azure-keyvault-secrets 5, jwcrypto 2, pyopenssl 2, cryptography 1. Every change replaces a consumer-variable key with the library's own contracted key, which is the intended effect and was sampled against source; but it means asset identity is INVARIANT to this change and cannot detect a mis-propagation regression in it. The instrument that can is a callee-symbol diff over an exported call graph, and the unit matters: distinct call sites and call-chain node occurrences give different numbers for the same change, so state which one a figure counts.
- A Rust crate root that writes `pub use crate::x::*;` now re-exports that module, as `pub use self::x::*;` and the 2015-edition `pub use x::*;` already did. Every item of a crate written the third way previously kept the declaring module's segment, so its synthesized API entry-point FQN carried an extra path component, matched no rule `api`, and the crate scanned as zero-finding. Measured on rusoto_kms, four of whose 26 published versions are written that way: 0.39.0 through 0.42.0 produced 0 entry points against 6 for the 0.38.0 immediately before them, and produce 6 with the fix. The `crate::` form is accepted at the crate root only — from a nested `mod.rs` it names a top-level module rather than a child, and treating it as one would strip a segment other crates' items legitimately carry.

### Added
- A callgraph contract KB for the `fastecdsa` PyPI package (ECDSA over prime-field elliptic curves, backed by two C extensions), so a consumer's key-generation, public-key-derivation, signing, verification, key-recovery and SEC1/DER encoding call sites resolve to a declared signature instead of an empty one. THE CURVE IS A CALLER ARGUMENT IN THIS LIBRARY, not a property of the package, so every arity a signature permits is declared rather than the ones a probe happened to reach: a Python keyword argument occupies an arity slot, real consumers write `sign` at 2, 3 and 4 and `verify` at 3, 4 and 5 including all-keyword calls, and a missing arity does not fail loudly -- `ContractsForTolerant`'s name-only fallback resolves it carrying another entry's parameter types and confidence, which reads as a successful join. `fastecdsa/__init__.py` is empty in all 46 published sdists, so unlike py-ecc there are no package-root re-exports and the flat modules need ONE key per method: measured with one probe function per spelling, five ways of writing `keys.gen_keypair` all emit `fastecdsa.keys.gen_keypair`. THE NESTED `fastecdsa.encoding` PACKAGE IS THE EXCEPTION AND NEEDED THREE KEYS PER METHOD -- `from fastecdsa.encoding.sec1 import SEC1Encoder` emits the true path, `from fastecdsa.encoding import sec1` drops the `sec1` segment, and `from fastecdsa import encoding` drops `encoding`; five of the subpackage's eight reachable spellings rendered as `name(?)`, the absent-contract form, and joined nothing while the rules matched them perfectly well. That asymmetry is only visible by exporting a call graph and could not have been found from the rules side. The underlying resolver behaviour is reported rather than changed here, since it would affect every Python library with a nested package. The library's point and group arithmetic, its `_ecdsa` and `curvemath` C-extension primitives, its RFC 6979 nonce derivation, its byte plumbing and its seventeen curve constants are deliberately not declared: `ecdsa.sign` calls `_ecdsa.sign` itself, so contracting both would make one signature two entry points. The declared range starts at 1.1.0 rather than the first release, because 1.0.0b1-1.0.3 expose the whole API as a `KeyPair` class and are Python 2 only -- `ecdsa.py:6` is `from util import RFC6979`, an implicit relative import that is a SyntaxError under Python 3.
- A callgraph contract KB for the `py-ecc` PyPI package, so a consumer's BLS12-381 signature, pairing, hash-to-curve and secp256k1 ECDSA call sites resolve to a declared signature instead of an empty one. Each ciphersuite method is declared under BOTH module spellings (`py_ecc.bls.X` and `py_ecc.bls.ciphersuites.X`) because the Python callgraph key follows the consumer's import and neither spelling resolves the other, and the four curve-flavor modules are keyed separately because they export identical names over two different curves. THE DEEP DEFINING-MODULE PATH IS ALSO DECLARED FOR EACH, eleven keys in all -- `py_ecc.{bn128.bn128_pairing,optimized_bn128.optimized_pairing,bls12_381.bls12_381_pairing,optimized_bls12_381.optimized_pairing}.{pairing,final_exponentiate}` and `py_ecc.secp256k1.secp256k1.{ecdsa_raw_sign,ecdsa_raw_recover,privtopub}` -- because the graph keys the consumer's LITERAL module path and the shallow re-export entry does not resolve a deep import. Measured with `--export-callgraph` over a probe importing each deep path unaliased: before these entries every one rendered as `name(?, ?)` with empty `parameter_types`, the absent-contract rendering, while the shallow spellings in the same run came back fully typed -- so eleven rule arms matched call sites that joined nothing. The contract previously asserted the OPPOSITE, that the graph keyed both spellings on the shallow module, and cited a wiring test that did not exist; `internal/callgraph/python_py_ecc_contract_wiring_test.go` now drives every key through the real builder and reads them off the graph rather than hand-typing them. The library's point and field arithmetic, base points, curve constants, serialization and hash-to-curve's internal steps are deliberately not declared: contracting them would synthesize an entry point for every consumer that touches a point.
- A callgraph contract KB for the `gpg` PyPI package (the GnuPG project's own GPGME binding), so a consumer's OpenPGP and CMS encrypt/decrypt/sign/verify call sites, its key and subkey generation, and its keyring import, export and lookup resolve to a declared signature instead of to the consumer's own variable path. Both module spellings are declared, because a Python callgraph key follows the consumer's import: `from gpg import Context` and `from gpg.core import Context` emit different keys and neither resolves the other. The `create_key`/`create_subkey` `algorithm=` argument is declared as `keyType` evidence, so the requested key type reaches the export.
- A callgraph contract KB for the `pgpy` PyPI package (PGPy, a pure-Python OpenPGP implementation), so a consumer's key-generation, signing, verification, certification, encryption, decryption and passphrase-protection call sites resolve to a declared signature instead of the consumer's own variable path. Both module spellings of every type are declared -- `pgpy.PGPKey.*` for the package-root re-export and `pgpy.pgp.PGPKey.*` for the defining module -- because the Python key the call graph emits follows the CONSUMER'S IMPORT and neither spelling resolves the other; the keys were read off an exported call graph and re-exported until nothing moved. The legacy `pgpy.keys.PGPKeyring` surface is declared separately: `pgpy/keys.py` is deleted at 0.3.0, so its `sign`/`verify` entries are the only crypto surface releases 0.1.0 - 0.2.3 have, and the module path is what bounds them. NOTHING HERE CLAIMS `cryptography`: PGPy delegates every primitive to it, and no entry names a `cryptography` symbol. Two resolver limitations are declared honestly rather than worked around and are pinned by tests that say to delete themselves -- a tuple-unpacked `key, _ = PGPKey.from_file(p)` target and a `with keyring.key(fp) as k` binding are both left untyped, measured with and without the accurate tuple `canonical_return_type` (identical either way).
- A callgraph contract KB for the `eth-hash` PyPI package (the Ethereum Keccak-256 hashing function), so a consumer's one-shot and incremental Keccak-256 call sites resolve to a declared signature instead of an uncataloged frame. Covers the `eth_hash.auto.keccak` instance, the `Keccak256` hasher under both its re-export and its defining-module path, the preimage protocol's `update`/`digest`/`copy`, and each backend module's own `keccak256`, `preimage` and `backend` handles. Backend selection is deliberately not contracted, and no entry names a pycryptodome or pysha3 symbol: those belong to their own libraries.
- A callgraph contract KB for the `eth-keys` PyPI package (the common API for Ethereum secp256k1 key operations), so a consumer's key-loading, public-key-derivation, ECDSA signing, verification and public-key-recovery call sites resolve to a declared signature instead of an empty one. FIVE module spellings are declared per constructor, because the Python key the call graph emits follows the CONSUMER'S IMPORT and this package exposes its types five documented ways -- `eth_keys.datatypes.PrivateKey.<init>` for the deep import, `eth_keys.datatypes.PrivateKey` for the written-out module-attribute call, `eth_keys.keys.PrivateKey` for the module-level `lazy_key_api` instance the README uses, and `eth_keys.KeyAPI.PrivateKey` / `eth_keys.main.KeyAPI.PrivateKey` for the class-attribute path its own API headings use -- and none of them resolves any other. The return types are unified onto the `eth_keys.datatypes.*` spelling, so each OPERATION is declared once and all five constructor spellings reach it; the keys were read off an exported call graph and re-exported until nothing moved, which is also how the one-segment collapse of `keys.PublicKey.from_private` was found to follow the IMPORTING module rather than the defining one. NOTHING HERE CLAIMS THE BACKEND: eth-keys is a thin layer over a pluggable ECC backend whose default is coincurve, its own `backends/coincurve.py` reaches libsecp256k1 through a `self.keys = coincurve.keys` attribute, and those methods belong to `pkg:pypi/coincurve` -- a dedicated test asserts no coincurve or `BaseECCBackend` method name is keyed under this library. Backend selection, the Ethereum address surface and the byte-encoding surface are uncontracted by decision, each with its reason in the file header.
- A callgraph contract KB for the `eth-account` PyPI package, so a consumer's Ethereum account, signing, keystore and BIP-39/BIP-32 call sites resolve to a declared signature instead of an empty one. `LocalAccount`'s methods are keyed on the directory path the Python parser emits (`eth_account.signers.LocalAccount.*`), not the import path a consumer writes, and the nine signing entries carry `confidence: low` because their return type changed at 0.8.0.
- Callgraph contract KBs for the `alloy-primitives` crate (the Ethereum ecosystem's primitive types), so a consumer's Keccak-256 hashing and ECDSA-secp256k1 recovery call sites resolve to a declared signature instead of an empty one. The digest is Keccak-256 with ORIGINAL padding and never FIPS 202 SHA-3, and no entry claims otherwise. Nine files rather than one, because `version_range` is declared per library and may claim only versions for which every entry holds: this crate's crypto surface arrives in eight distinct, nested windows between 0.1.0 and 1.6.0, and two of the nine files share the widest of them (`>=0.6.0,<1.7.0`) because the incremental hasher and the recovery surface arrive together but are separate concerns; both import spellings of every re-exported item are declared, since the emitted key follows the consumer's import and the crate re-exports selectively. Each version boundary and each symbol's signature was confirmed by compiling a probe against the exact published release -- see the per-file headers for the windows, their negative controls, and what is deliberately left uncontracted.
- Callgraph contract KB for the `certbot` PyPI package, covering the public `certbot.crypto_util` key, CSR, certificate and signature-verification helpers and `certbot.ocsp.RevocationChecker`, so a consumer's call sites into them resolve to declared signatures and parameter types instead of empty ones. `RevocationChecker.ocsp_revoked` carries two entries because it changed arity and parameter type inside the supported range: two path strings up to the 0.3x line, a single certificate object from 0.40.1 onward.
- A callgraph contract KB for the `coincurve` package (Python CFFI bindings to libsecp256k1), so a consumer's ECDSA, BIP-340 Schnorr, ECDH, recoverable-ECDSA and key-material call sites resolve to a declared signature instead of an empty one. Every method is declared under BOTH module spellings -- `coincurve.PrivateKey.sign` and `coincurve.keys.PrivateKey.sign` -- because the Python key the call graph emits follows the CONSUMER'S IMPORT and neither spelling resolves the other: `coincurve/__init__.py` re-exports the three key types from the package root while they are defined in `coincurve.keys`, and both forms occur in real code, the package's own tests using the deep path. A class called as a module attribute (`coincurve.keys.PrivateKey(secret)`) emits a key with no `.<init>` segment, so each type carries that spelling as well. One arity per method: `ContractsForTolerant` falls back to a name-only match for Python, and every method here takes optional trailing arguments (`context`, `hasher`, `custom_nonce`), so the declared arity is the required-argument count. `coincurve.get_valid_secret` is deliberately absent -- the package root re-exports six names and that is not one of them, in any published release -- as are the EC point and scalar arithmetic, the byte-encoding surface and the libsecp256k1 context, none of which performs cryptography. `coincurve.ecdsa.recover` and `deserialize_recoverable` return an `ffi.CData` handle with no importable Python type, declared `builtins.object` at `confidence: low` rather than a fabricated name.
- Callgraph contract KBs for the current stable releases of the `dsa` and `ecdsa` crates, so a consumer's DSA and ECDSA key-generation call sites on those releases resolve to a declared signature instead of an empty one. Each crate now carries TWO files with abutting, non-overlapping ranges rather than one widened range, because both crates moved their constructor across a boundary and a KB entry holds one value per method plus arity. `dsa.yaml` (>=0.6.0,<0.7.0) keeps `SigningKey::generate(rng, components)` at arity 2 and gains `Components::generate` at arity 2, and `dsa-0.7.yaml` (>=0.7.0,<0.8.0) declares the arity-0 `generate()`/`try_generate()` and arity-1 `generate_from_rng`/`try_generate_from_rng` that replaced it, plus `try_generate_from_rng_with_components` and the matching `Components` constructors; widening the first range would have asserted the arity-2 entry over every 0.7 release, where compiling it fails. `ecdsa.yaml` (>=0.16.0,<0.17.0) gains `random`, `from_bytes` and `from_encoded_point` -- `random` is that era's ONLY key generator and was previously undeclared -- and `ecdsa-0.17.yaml` (>=0.17.0,<0.18.0) declares the arity-0 `generate()`/`try_generate()` that arrive with `impl<C> Generate for SigningKey<C>` plus the renamed `VerifyingKey::from_sec1_point`. The arity-0 and arity-1 constructors of both crates are DEFAULT METHODS on `crypto_common::Generate` and so appear in no `pub fn` listing; every symbol here was verified by compiling it against the exact published version. The new entries declare the CONCRETE key type in `return.type` even where the constructor returns a `Result`, because that field types the receiver for chain resolution rather than describing the declared signature. Two keys are deliberately undeclared because their return changes under one name and arity, which is a hard load error rather than two scoped claims: `ecdsa`'s `sign_prehash_recoverable` (arity 1, `Result<(Signature, RecoveryId)>` becoming a bare tuple at 0.17.0) and `dsa`'s `Signature::from_components` (arity 2, `signature::Result` becoming `Option` at 0.7.0).
- Callgraph contract KBs for the `jwt` crate (mikkyang/rust-jwt: JOSE JWT and JWS for Rust), so a consumer's token signing, verification and parsing call sites resolve to a declared signature instead of an empty one. The crate has TWO eras that answer the same question oppositely, and the entries record that rather than averaging it: from 0.6.0 the algorithm comes from the KEY'S TYPE through `SigningAlgorithm::algorithm_type()` and is not knowable at the call site, while 0.1.0-0.9.0 takes the digest as an ARGUMENT (`token.signed(key, Sha256::new())`), which is why the legacy digest parameter is declared operation-determining and contributes `algorithmName` by `argument_type` -- the 0.6.0+ legacy path names the parameter `_digest` and ignores its VALUE, resolving the algorithm from the type through `TypeLevelAlgorithmType`, so `argument_value` would have been wrong. FOUR files rather than one, because `version_range` is declared per library and this crate's surface arrives in four disjoint waves: `jwt.yaml` (>=0.6.0,<0.17.0) holds the modern `Token` lifecycle and the `SigningAlgorithm`/`VerifyingAlgorithm` traits, `jwt-store.yaml` (>=0.7.0,<0.17.0) the `Store`, `SignWithStore` and `VerifyWithStore` surface that arrives together one release later, `jwt-legacy-root.yaml` (>=0.1.0,<0.6.0) the `Token::signed`/`verify`/`parse` API while it sits at the crate root, and `jwt-legacy.yaml` (>=0.6.0,<0.10.0) the same four methods after 0.6.0 moves them under `jwt::legacy` and until 0.10.0 removes the module. The last two are split rather than merged because their ranges are DISJOINT: from 0.6.0 `jwt::Token` is the modern token and carries no `signed`, so one file spanning both would claim `jwt::Token.signed` for five releases where it does not exist. Both spellings are declared because the emitted key follows the CONSUMER'S import path and not what the type resolves to. `Token::as_str` is present only because the keys were read as a FIXED POINT -- it does not appear in a pre-contract export at all, since `Token::new(h, c).sign_with_store(store)?.as_str()` keys its last call in the scanned crate until `sign_with_store` has a contracted return type. `Token::verify` is the one entry whose return is a bare `bool` rather than a `Result`: the legacy verifier swallows every error into `false`. Four keys the graph really emits are deliberately absent and each absence is a reading rather than an omission: `SignWithKey.sign_with_key` and `VerifyWithKey.verify_with_key` are generic in the RETURN type; `Token::header` and `Token::claims` return the caller's own type parameters; and the BLANKET-RECEIVER spelling -- which is the majority shape in real consumers -- keys on the caller's own claims type (`std::collections.BTreeMap.sign_with_key` for a `BTreeMap`), so no entry under a `jwt::` key can join it and the contract serves the minority `Token::new(..).sign_with_key(..)` chain. `PKeyWithDigest`, the crate's RSA/ECDSA key wrapper, is uncontracted for a different reason -- it is a plain two-field struct with no constructor function, every consumer builds it with a struct literal, and no Rust struct-literal pattern compiles on the opengrep version this project pins, so no rule match exists to contract.
- A callgraph contract KB for the `rustls` crate (the pure-Rust TLS implementation), so a consumer's TLS configuration, connection-establishment, trust-anchor and crypto-provider call sites resolve to a declared signature instead of an empty one. NO entry declares an algorithm or a protocol version: a rustls session's cipher suite and version are chosen by negotiation at run time and are not knowable at any of these call sites, and the only statically knowable facts -- a pinned `rustls::version::TLS13` or a named `cipher_suite::TLS13_AES_256_GCM_SHA384` -- are constants rather than calls and so have no method key to contract. The 22 entries span `>=0.1.0,<0.24.0`, the crate's whole published history, and four configuration eras read from the archives per symbol rather than off the newest release: `ClientConfig::new`/`ServerConfig::new` (0.1.0-0.19.1, with `ServerConfig::new` gaining its client-certificate-verifier argument at 0.12.0 and declared at both arities), the typestate `ConfigBuilder` from 0.20.0, and `builder_with_provider`/`builder_with_protocol_versions` from 0.22.0. BOTH Rust key shapes appear in one file, because this crate produces both: a type method emits two dots and is authored with the second-to-last rewritten (`rustls::ClientConfig.builder`), while a module-scoped free function emits one and is authored unchanged (`rustls::crypto::ring.default_provider`) -- applying the substitution mechanically to the second would load without error and join nothing. The keys were read off an exported call graph and re-read after every edit until they stopped moving, and three of them DID move: with no contract loaded a builder method emits `rustls.ClientConfig.with_root_certificates`, and once the factory's return is typed the same line emits `rustls.ConfigBuilder.with_root_certificates`, so the set here is the fixed point rather than the first export. `with_single_cert` is declared for the same reason and was absent from a first draft written against that first export: contracting the factories is what made the direct-chain and `let`-bound spellings resolvable, while a receiver arriving through an intermediate uncontracted builder call is still attributed to the consumer crate and is recorded as the residual. Four returns carry `confidence: low`, each because it genuinely differs under one name and arity -- `ClientConfig::builder`, `ServerConfig::builder`, `with_single_cert` and `with_root_certificates`: `ClientConfig::builder` and `ServerConfig::builder` return `ConfigBuilder<_, WantsCipherSuites>` through 0.21.12 and `ConfigBuilder<_, WantsVerifier>` from 0.22.0, and `with_single_cert` returns `Result<ClientConfig, Error>` on the pre-0.22 client builder and `Result<ServerConfig, Error>` on the server one.  `set_certificate_verifier` is a known uncontracted gap rather than an oversight: the rule matches `cfg.dangerous().set_certificate_verifier(v)`, the graph attributes it to the CONSUMER crate, and the chain cannot be contracted into resolution because the intervening `with_no_client_auth` returns `ClientConfig` on the client builder and `ConfigBuilder<ServerConfig, WantsServerCert>` on the server one under one method and arity in every release, which is a hard load error as two entries and false half the time as one. `rustls::pki_types::*` is deliberately uncontracted -- it re-exports the separate `rustls-pki-types` crate -- as is every `webpki::` path including rustls' own internal `src/webpki/` module, which belongs to the rustls-webpki family; the primitives themselves come from `ring` and `aws-lc-rs`, both separate KBs, and a line that is genuinely theirs stays theirs.
- A callgraph contract KB for the `pgp` crate (rPGP: pure-Rust OpenPGP key generation, message encryption and decryption, and signing), so a consumer's OpenPGP call sites resolve to a declared signature instead of an empty one. One hundred and twenty-nine entries covering BOTH of the crate's key spellings, because the callgraph key follows the consumer's import and this crate can be reached two ways: `use pgp::composed::Message;` is valid in every release and is the only spelling from 0.16.0 on, while `use pgp::Message;` works up to 0.15.0 through `pub use self::composed::*;` (0.15.0 lib.rs:53) and emits a key one module segment shorter. Both occur in real published consumers, so contracting one alone would silently join nothing for the other. Per-symbol version windows are intersected rather than inherited: `from_file` and `from_armor_file` arrive at exactly 0.16.0, the release that removed the crate-root re-exports, so `pgp::SignedSecretKey.from_armor_file` compiles in no published release and is deliberately absent; `Message::sign` disappears at 0.16.0 and the builder's arrives, so the two are separate keys at separate arities; and `Message::encrypt_to_keys`, the 0.14-0.15 `*_seipdv1`/`*_seipdv2` pair and the 0.16+ `MessageBuilder::seipd_v1`/`seipd_v2` are three eras of one operation rather than aliases. `decrypt_session_key_with_password` is the single-dot case in both spellings -- it is a module free function, so `rustAuthoredKey` returns its key unchanged and authoring it with a `::` would load cleanly and join nothing. `CleartextSignedMessage::verify_many` is declared at arity 1 AND arity 3: its source signature takes one argument, but the parser counts a multi-parameter closure literal's parameters as separate call arguments, and the crate's own bound (`Fn(usize, &Signature, &[u8])`) makes the three-parameter closure the documented spelling. Of the multi-item entry points only `from_bytes_many` changes its return under one name and arity (`Box<dyn Iterator<..>>` up to 0.15.0, `Result<Box<..>>` from 0.16.0), so it names the current era at `confidence: low`; `from_armor_many`, `from_reader_many`, `from_string_many` and their `_buf` siblings are all stable across the range and are declared normally. `from_packets` is deliberately NOT declared, for a narrower reason than a version window: no rule's matched-method set names it, so an entry for it would type a call that nothing in this family reports. The floor is 0.2.0 and not the matrix's 0.1.0: 0.1.0 is a different library under the same name, with no `composed` module, no `crypto` module and no key or message API for any entry to join.
- A callgraph contract KB for the `josekit` crate (JOSE for Rust: JWT, JWS, JWE, JWA and JWK over OpenSSL), so a consumer's JOSE call sites resolve to a declared signature instead of an empty one. josekit's algorithm is a SELECTOR rather than a method name -- `signer_from_pem` says nothing on its own while `josekit::jws::RS256.signer_from_pem(..)` names RSASSA-PKCS1-v1_5 with SHA-256 -- so one method name serves fourteen JWS algorithms and nineteen JWE ones, and which key shape the graph emits depends on how the consumer imported the selector. Three of the four shapes the crate produces are declared, because all three are spellings real published consumers write: the selector's ENUM TYPE (`josekit::jws::alg::rsassa::RsassaJwsAlgorithm.signer_from_jwk`, which the fully qualified, the type-imported and the `let`-bound spellings all emit and which is also the key the rules' `api` names), the crate-root ALIAS CONSTANT (`josekit::jws::RS256.signer_from_pem`, whose type position holds a re-exported enum variant), and the SUBMODULE FREE FUNCTION, which is the single-dot case -- `josekit::jwt.encode_with_signer` carries one dot, so `rustAuthoredKey` returns it unchanged and one entry serves both the module-`self` and the fully qualified call. The fourth shape is deliberately absent and recorded as such: importing the variant bare (`use josekit::jws::alg::rsassa::RsassaJwsAlgorithm::Rs384;`, which logto-rs 0.1.0 writes) pushes the enum into the package position and keys the call on a variant name. The range `>=0.2.0,<0.11.0` spans the crate's whole published history, and the per-symbol windows are intersected rather than cross-producted -- the `*_from_bytes` constructors and the key-pair types arrive at 0.4.0, the uppercase JWE aliases at 0.4.1, `Jwk::generate_*_key` at 0.5.0 and every selector `generate_key_pair` / `key_pair_from_*` only at 0.6.0 -- with each boundary bracketed by two adjacent sampled versions so it is exact. Arity is read from the line rather than the pattern: `EcdsaJwsAlgorithm::generate_key_pair` takes no argument, `EcKeyPair::from_der` / `from_pem` take a second `Option<EcCurve>`, and all four `RsaPssKeyPair` constructors take four because the PSS parameters are explicit. `Jwk::generate_oct_key` contributes `argument_byte_length` and not `argument_value`, because its argument is documented as a key BYTE length and declaring it as bits would report a 256-bit key as 32. The `Jwk` and `JwkSet` getters and setters, `Jwk::new`, the `JwtPayload` and header claim plumbing, `jwt::decode_header` and `jwe::zip` DEFLATE are uncontracted: they select no algorithm and mint no key material. So are `jwt::encode_unsecured` / `decode_unsecured` and `UnsecuredJwsAlgorithm::None`, where the crate guarantees the ABSENCE of a signature and an entry would invent a cryptographic asset.
- A callgraph contract KB for the `rustls-webpki` crate (X.509 certificate path validation for rustls), so a consumer's chain-verification call sites resolve to a declared signature instead of an empty one. The crates.io package is `rustls-webpki` and every published release builds a library named `webpki` -- the same library name briansmith/webpki builds -- so the keys are authored under `webpki::` while the library block names the package, and only `EndEntityCert::verify_for_usage` is declared: it is the one entry point that exists in this crate (from 0.101.2) and in no published briansmith/webpki release, so it is the only key that can be attributed to this package without ambiguity. The shared surface -- `EndEntityCert::try_from`, `verify_signature`, `verify_is_valid_tls_server_cert` and `verify_is_valid_tls_client_cert` -- is spelled identically in both crates and stays with `webpki.yaml`; a re-declaration with a divergent signature would be a hard load error, while an identical one would merge silently, so a test asserts that this library declares none of those keys and that they still resolve. `RawPublicKeyEntity::verify_signature` (RFC 7250 raw public keys, 0.102.7+) is a known uncontracted gap: its method name is shared with `EndEntityCert::verify_signature`, and every anchoring measured either put two library attributions on one line or matched none of the real call sites. `verify_for_usage` is declared at both of its arities because the 0.102.0 break changed the call and its result together: arity 6 takes a CRL slice and returns `Result<(), Error>`, arity 7 takes `Option<RevocationOptions>` plus a `verify_path` callback and returns `Result<VerifiedPath, Error>`. The `usage` parameter is declared at its 0.103 spelling, `impl ExtendedKeyUsageValidator`, which 0.102 wrote as the concrete `KeyUsage` and 0.104.0-alpha as `&dyn`; one value is storable per method and arity. No `parameters:` block is declared: the only argument that could contribute metadata is `usage`, and at every real call site it is a call expression rather than a literal, so no derivation the schema allows could read it. `anchor_from_trusted_cert`, the CRL decoders, `RevocationOptionsBuilder` and `verify_is_valid_for_subject_name` are deliberately uncontracted -- they decode, configure or compare names rather than perform cryptography.
- A callgraph contract KB for the `ml-kem` crate (RustCrypto's ML-KEM, FIPS 203), so a consumer's key-encapsulation call sites resolve to a declared signature instead of an empty one. The range `>=0.1.0-alpha,<0.4.0` starts above `0.0.1`, which is an empty placeholder whose `src/lib.rs` is zero bytes, and spans three API eras: `KemCore::generate`/`generate_deterministic` with `MlKemNNN` as type aliases through 0.3.0-pre.2; a transitional shape at 0.3.0-pre.3 to pre.5 whose keygen is `DecapsulationKey::generate_from_rng` and whose key decoder is renamed `from_encoded_bytes`; and the `kem` crate's `Kem`/`FromSeed` traits -- `generate_keypair_from_rng`, `generate_keypair`, `from_seed` -- with `MlKemNNN` as unit structs from 0.3.0-pre.6. Which (type, method) pairs are declared follows the per-symbol windows rather than their cross product: the `EncapsulationKeyNNN` aliases arrive at pre.4 while a public `from_bytes` on the key types goes `pub(crate)` after pre.3, so that combination is compilable in no release and is absent. All four key shapes the crate produces are declared, because all four are spellings real consumers write: the crate-root form, the `ml_kem::ml_kem_NNN` submodule form, the `ml_kem::kem` module form era 1 emits for `from_bytes`, and the turbofish form, whose key drops the parameter set entirely (`DecapsulationKey::<MlKem768>::from_seed` emits `ml_kem.DecapsulationKey.from_seed` while `DecapsulationKey768::from_seed` keeps the size). `decapsulate`, `encapsulate_deterministic` and `encapsulate_with_rng` carry `confidence: low` and name the current era, because each changed its return under one name and arity; `encapsulate` needs no such treatment, since the era that takes an rng and the era that takes nothing are different arities. The `<MlKem768 as KemCore>::EncapsulationKey::from_bytes(..)` spelling the crate's own benches write is deliberately absent: an exported call graph keys it in the SCANNED crate's namespace, so no entry here could join it.
- Callgraph contract KBs for the `native-tls` crate (the facade over the platform TLS stack: SChannel on Windows, Secure Transport on macOS, OpenSSL elsewhere), so a consumer's TLS session, trust-anchor and server-identity call sites resolve to a declared signature instead of an empty one. The crate performs no cryptography of its own and NO entry declares an algorithm: the cipher suite, key exchange and signature algorithm are chosen by the platform backend at run time, and the only statically knowable cryptographic fact is the explicit `min_protocol_version` / `max_protocol_version` selector. Twenty-two entries across SEVEN files rather than one, because `version_range` is declared per library and may claim only versions for which every entry holds, and this crate's surface arrives in six waves: `Pkcs12` exists in 0.1.x alone, `Certificate` and `add_root_certificate` arrive at 0.1.2, `Certificate::from_pem` at 0.1.5, the whole `Identity` / `TlsConnector::new` / protocol-selector surface at 0.2.0, `Identity::from_pkcs8` at 0.2.9 and `Certificate::stack_from_pem` at 0.2.16 -- each boundary read by enumerating `pub fn` in `src/lib.rs` for all 25 published archives in the range. NO entry carries `confidence: low`, and that is deliberate: where 0.1 and 0.2 declare different returns under one name and arity -- `TlsConnector::builder` and `TlsAcceptor::builder` stop returning a `Result` at 0.2.0, `identity` and `add_root_certificate` do the same while swapping `Pkcs12` for `Identity` -- the entry lives in the file whose range it is true for rather than being marked low, because `parameter_types` and `canonical_return_type` carry no confidence field and a low-confidence marker on the return does not stop the 0.2 parameter types being served to a 0.1 call site. The keys were read off an exported call graph TWICE, because they move: with no contract loaded a builder method emits `native_tls.TlsConnector.min_protocol_version`, keyed on the type whose associated function produced the receiver, and once `TlsConnector::builder`'s return is typed the receiver resolves and the same line emits `native_tls.TlsConnectorBuilder.min_protocol_version` -- so keys authored from the first export stop joining, and the set here is the fixed point. `unwrap`, `expect` and `Vec::len` are deliberately uncontracted: they belong to `core` and `alloc`, and the graph merely attributes them to the crate type that produced the value. `danger_accept_invalid_certs` and `danger_accept_invalid_hostnames` ARE typed, reversing an earlier decision to skip them as hostname policy: security-framework already ships the identical pair as a CWE-295 warning, so declining to claim them here was inconsistent with the repository's own standard rather than a principled boundary.
- Callgraph contract KBs for the `jsonwebtoken` crate (JWT signing and verification), so a consumer's `encode`, `decode`, `jws::encode`/`jws::decode`, `Header::new`, `Validation::new`, `Validation::new_for_family`, `crypto::sign`/`verify` and `EncodingKey`/`DecodingKey` call sites resolve to a declared signature instead of an empty one. Eight files rather than one, because each symbol's version window is intersected with its file's rather than inherited from it: the key types arrive at 7.0.0, Ed25519 PEM/DER keys at 8.0.0, the JWK and coordinate constructors at 8.2.0, the `jws` module and the url-safe secret constructor at 10.0.0 and `new_for_family` at 10.4.0, while `Header::new` has been unchanged since 0.1.0 and the root re-exports of `sign`/`verify` exist only in 2.0.0-6.x. `jws::encode`/`jws::decode` are keyed apart from the crate-root pair because they are different functions with different signatures, not aliases. No parameter contributes the algorithm: a JWT's `alg` header is chosen by whoever minted the token, so naming it is left to the rules, which require a literal at the call site.
- Callgraph contract KBs for the `oath` crate (HOTP, TOTP and OCRA over HMAC-SHA1/SHA-256/SHA-512), so a consumer's one-time-password call sites resolve to a declared signature instead of an empty one. Every entry point is a crate-root free function, so each key is authored with a single dot rather than the usual Rust `::` separator. Four files rather than one, because the crate's 0.0.3-0.1.4 and 0.10.x APIs share only two identifiers and `totp_custom` changes arity across the break, so a single `version_range` would over-claim; the digit count, time step, selected hash and OCRA suite are declared as metadata-contributing parameters, while the shared secret deliberately is not.
- Callgraph contract KBs for the `otpauth` crate (HOTP/TOTP over a hard-coded HMAC-SHA1), so a consumer's one-time-password call sites resolve to a declared signature instead of an empty one. Four files rather than one, because the crate's identifiers each compile in a different window and `version_range` is declared per library: `otpauth.yaml` (>=0.2.0) holds the crate-root `HOTP`/`TOTP` core API, `otpauth-0.1.yaml` the pre-rename `OtpAuth` type that exists only in 0.1.0, `otpauth-0.2-modules.yaml` the `otpauth::hotp` / `otpauth::totp` module spellings that stop compiling when both modules go private at 0.4.0, and `otpauth-0.4.1.yaml` the `from_base32` / `from_bytes` / `base32_secret` additions. The module-qualified spellings of the 0.4.1 additions are deliberately absent: the modules are already private by then, so that combination is not compilable Rust in any published release. Arity is what separates the two protocols at every shared method name -- `HOTP::generate` takes a counter and `TOTP::generate` a period and a timestamp -- so each is declared at its own arity and a neighboring arity resolves to nothing.
- A callgraph contract KB for the `hyper-rustls` crate (the rustls-backed HTTPS connector and TLS acceptor for hyper), so a consumer's TLS session-establishment and trust-anchor call sites resolve to a declared signature instead of an empty one. The crate performs no cryptography and selects no cryptographic parameter -- across the 104 `src/*.rs` files of the 28 releases read there are zero occurrences of `cipher_suites`, `kx_groups`, `SignatureScheme`, `SupportedCipherSuite` or `ProtocolVersion`; the single `dangerous()` call installs rustls-platform-verifier's verifier rather than choosing an algorithm; and the provider is forwarded through Cargo features (`ring = ["rustls/ring"]`, `aws-lc-rs = ["rustls/aws_lc_rs"]`, `fips = ["aws-lc-rs", "rustls/fips"]`) rather than chosen -- so the entries type the adapter boundary and declare no algorithm. The range `>=0.2.0,<0.28.0` spans the crate's whole published history and five entry-surface eras the entries record rather than paper over: `TlsClient`/`TlsServer` (0.2.0-0.6.2), `HttpsConnector::new` at three successive arities (two arguments 0.7.0-0.12.0, one 0.13.0-0.18.0, none 0.19.0-0.21.0), `HttpsConnector::with_native_roots`/`with_webpki_roots` after `new` is removed at 0.22.0, `HttpsConnectorBuilder` from 0.23.0, and the `with_provider_and_*` and platform-verifier additions at 0.25.0 and 0.27.0. `acceptor` is a `pub mod` where `connector`, `config` and `stream` are private in every release, so its two types are declared under both the crate-root and the module-qualified key while everything else carries the bare form only. Both acceptor entries cover `with_tls_config` as well as `with_single_cert`: the server-side mirror of `HttpsConnectorBuilder::with_tls_config` is the only path by which a consumer hands the acceptor an assembled rustls `ServerConfig`, and it needs a key of its own rather than sharing the client method's. Two returns carry `confidence: low` and no canonical type because they genuinely differ across the range under one name and arity -- `HttpsConnectorBuilder::with_native_roots` becomes fallible at 0.25.0, and `HttpsConnector::from` becomes generic at 0.13.0. `AcceptorBuilder::with_single_cert` changes its parameter types within its own two-release era, moving to the pki-types newtypes at 0.25.0; the declared types are that release's. `ConfigBuilderExt` is deliberately uncontracted: it is an extension trait implemented on a rustls `ConfigBuilder`, so a call to it emits a `rustls.ClientConfig.*` key and an entry under a hyper_rustls key would never join. ALPN (`enable_http1`, `enable_http2`, `with_http2_alpn`, `with_alpn_protocols`) is likewise absent -- it selects an application protocol and carries no cryptographic operation.
- A callgraph contract KB for the `pairing` crate (the trait vocabulary for pairing-friendly elliptic curves), so a consumer's bilinear-pairing call sites resolve to a declared signature instead of an empty one. It spans the crate's one hard API break at 0.16.0 -> 0.17.0, which removes `Engine::miller_loop` and the bundled `pairing::bls12_381` curve and adds `MultiMillerLoop` and `MillerLoopResult`, so the two eras contribute different keys. Both key shapes the crate produces are authored as the graph emits them: the four traits live at the crate root and carry no module segment, while the 0.9.0-0.16.0 bundled BLS12-381 engine keeps `pairing::bls12_381`. Five methods are declared at BOTH of their arities -- `MillerLoopResult::final_exponentiation`, `PairingCurveAffine::pairing_with`, `CurveAffine::pairing_with` and the bundled curve's `G1Affine`/`G2Affine` `pairing_with` -- because the UFCS spelling counts the receiver and the method spelling does not, and contract lookup is exact-arity outside Python, so a key declared once resolves for one spelling only. `pairing_with` is declared under TWO trait names: it lives on `CurveAffine` from 0.10.1 and moves to `PairingCurveAffine` at 0.15.0 with an unchanged signature, and the trait name is part of the key, so a consumer on either side of that move resolves. One entry deliberately declares neither `parameter_types` nor `canonical_return_type` and carries medium confidence: `Engine::pairing` is the only key the version break does not split -- the trait never moves modules -- and it returns `Self::Gt` over two references from 0.17.0 and `Self::Fqk` over two generic by-value parameters before it, so publishing either declared signature as canonical would be false for half the supported range.
- A callgraph contract KB for the `google-cloud-kms` crate (the Google Cloud Key Management Service gRPC client for Rust), so a consumer's Cloud KMS call sites resolve to a declared signature instead of an empty one. Every key carries a module segment because the crate re-exports nothing from its root -- `lib.rs` is `pub mod` lines and nothing else -- so the client surface is `google_cloud_kms::client::Client.encrypt` and the Ethereum signer's is `google_cloud_kms::signer::ethereum::Signer.sign_digest`. The service is remote and the crate performs no cryptography locally, so the entries type the client and declare no algorithm, key size or protection level: the algorithm-bearing enums belong to the separate `google-cloud-googleapis` crate and reach this one only through a re-export, and no argument here contributes a cryptographic property, which is why the file carries no `parameters:` block and a test asserts it stays that way. The range `>=0.1.0,<0.7.0` spans the crate's whole published history and two API-shape changes it records rather than papers over: the six cryptographic operations arrive at 0.2.0 (0.1.0 exposes key management and `generate_random_bytes` only) and the `signer` module at 0.3.0 behind the non-default `eth` feature. `asymmetric_decrypt` is deliberately absent -- the Cloud KMS service has the RPC and this client never wrapped it.
- A callgraph contract KB for the `rustls-native-certs` crate (loading the platform's native root certificate store for rustls), so a consumer's trust-anchor call sites resolve to a declared signature instead of an empty one. The crate performs no cryptography — its whole consumer-callable surface is three crate-root FREE functions — so all three keys are the single-dot form the graph emits and `rustAuthoredKey` leaves unchanged, and the entries are split across three files because two of the three exist in almost none of the published range: `build_native_certs` is 0.5.0-only and `load_certs_from_paths` arrives at 0.8.2, while `load_native_certs` spans every release. `load_native_certs` carries `confidence: low`, and both of its return fields name the current era rather than one being declared and the other withheld: its declared return takes five distinct forms across six eras of 0.1.0-0.8.4 (`Result<RootCertStore>`, `PartialResult<RootCertStore>`, `Result<Vec<Certificate>>`, `Result<Vec<CertificateDer>>`, then a bare `CertificateResult`) without a name or arity change, and a KB entry holds one value per method+arity. `CertificateResult::expect` and `::unwrap` are deliberately uncontracted: an exported call graph attributes `res.expect(..)` to the CONSUMER crate, because the parser does not resolve the receiver's type across a `let` binding to a foreign type, so an entry keyed on that type would join nothing.
- A callgraph contract KB for the `getrandom` crate (the Rust interface to the operating system's cryptographic random byte source), so a consumer's entropy call sites resolve to a declared signature instead of an empty one. It covers both of the crate's surfaces, which are disjoint by version rather than alternatives: `getrandom` and `getrandom_uninit` exist only in 0.1.0-0.2.17, and 0.3.0 renamed the whole API to `fill`, `fill_uninit`, `u32` and `u64` with no deprecated alias. Every entry point is a crate-root free function, so all six keys are the single-dot form the graph emits and `rustAuthoredKey` leaves unchanged. The destination buffer's length is declared as `dataLength` rather than `keySize`: these calls return raw OS entropy whose use the call site does not determine, and `keySize` is the property that becomes served `resolved_key_length` evidence. `SysRng` (0.4.0+, behind the non-default `sys_rng` feature) is deliberately uncontracted -- it is a unit struct, so naming it is a value expression and not a call, and an entry keyed on a type name would join nothing.
- A callgraph contract KB for the `ethers-core` crate, so a consumer's Keccak-256, EIP-191 message-hash, EIP-712 typed-data and ECDSA-secp256k1 recovery/verification call sites resolve to a declared signature instead of an empty one. Two key shapes are authored side by side because the crate exposes both: its FREE functions emit a single-dot key that is looked up raw (`ethers_core::utils.keccak256`), while its methods emit two dots and are authored with the second-to-last rewritten (`ethers_core::types::Signature.recover`). The declared range `>=0.1.0,<2.1.0` spans an API break the entries record rather than paper over: `PrivateKey::{new,sign,sign_transaction}` exist only in 0.1.0-0.1.3 before the signing surface leaves the crate for ethers-signers and the backend re-export switches from `secp256k1` to `k256`, `Eip712` and `EIP712Domain::separator` arrive at 0.5.5, the free `hash_struct`/`hash_type` at 0.16.0, and `recover_typed_data` at 1.5.0. The four `Eip712` trait entries carry `confidence: medium` because the error half of their `Result` is the implementor's associated `Self::Error` and only the `[u8; 32]` half is concrete. The ABI, RLP and address surface is deliberately uncontracted -- `utils::id`, `to_checksum` and `get_create2_address` each compute a Keccak-256 digest internally and are still selector and address derivation rather than cryptography.
- A callgraph contract KB for the `dryoc` crate (a pure-Rust libsodium/NaCl implementation), so a consumer's box, secretbox, secretstream, signature, generic-hash, SHA-512, auth, one-time-auth, key-derivation, password-hash, short-hash and key-exchange call sites resolve to a declared signature instead of an empty one. 268 entries cover BOTH of the crate's APIs -- the libsodium-shaped `dryoc::classic::<module>` free functions and the rustaceous types -- and BOTH of its layouts, because 0.1.0-0.2.3 place the classic functions flat under `dryoc::crypto_box` with no `classic::` segment and at different signatures: `crypto_secretbox_easy` takes three arguments and RETURNS the ciphertext there, where 0.3.0 onward takes four and writes into an out-parameter. Those are separate keys at their own arities rather than a widened range. `KeyPair` is contracted under all three paths it is re-exported from -- `dryoc::keypair`, `dryoc::dryocbox` and `dryoc::kx` -- because the callgraph key follows the consumer's import rather than the crate's canonical path. `parameter_types` is declared for the classic API, where every parameter type is concrete, and omitted for the rustaceous one, where each method is generic over the caller's byte-array type and a declaration would name a type parameter rather than a type; the generic `Output` returns are declared at the crate's own default alias with `confidence: low` for the same reason. The `protected` module is deliberately uncontracted: it is mlock/mprotect page management and performs no cryptography.
- A callgraph contract KB for the `crypto_box` crate (RustCrypto's port of NaCl `crypto_box`: X25519 key agreement feeding a NaCl secretbox AEAD), so a consumer's box construction, encryption, decryption, key and sealed-box call sites resolve to a declared signature instead of an empty one. The crate ships two AEAD variants — `SalsaBox` is XSalsa20Poly1305 and `ChaChaBox` is XChaCha20Poly1305 — and they are contracted as separate types with self-referential returns, because from 0.9.0 both are aliases of one generic `CryptoBox<C>` and merging them would make the served variant a guess rather than a reading. The declared range is `>=0.1.0,<0.11.0`: 0.0.0 is a name reservation whose `src/lib.rs` holds fourteen lines of doc comment and no API, and the upper bound admits the 0.10 pre-release. Methods that exist in only part of the range are declared once and simply never match elsewhere — the sealed-box entries sit behind the crate's non-default `seal` feature and arrive as free functions at 0.8.2 before becoming `PublicKey::seal` / `SecretKey::unseal` at 0.9.0, and both spellings are declared.
- A callgraph contract KB for the `concrete` crate (Zama's Concrete: TFHE over the torus), so a consumer's FHE key-generation, encryption, decryption and circuit-evaluation call sites resolve to a declared signature instead of an empty one. One crate name carries three unrelated APIs and the 109 entries cover all of them under three key shapes, because the module structure differs: the 0.1.x LWE/RLWE types are crate-root re-exports (`concrete::LWE.encode_encrypt`) and 0.1.4-0.1.5 additionally expose them through `concrete::crypto_api`, while the 2.10/2.11 compiler bindings are reachable only through their modules (`concrete::client::ClientFunction.prepare_input`) because `mod ffi` is private. `Keyset::new` is declared at both arities -- three in 2.10.1-rc1, four in 2.11.0 -- and the three `Pin<&mut Self>` methods at both the receiver and the explicit-self path arity. Every entry declares `parameter_types` and both return fields, with `return.type` carrying the crypto object and `canonical_return_type` the declared one, so a chain walk gets the `T` while the rendered signature keeps the `Result<..>` or `cxx::UniquePtr<..>` the API actually returns. The range starts at 0.1.4: releases 0.1.0-0.1.2 are a different project published under the same crate name and have no API to type.
- A callgraph contract KB for the `bls12_381` crate (the zkcrypto implementation of the BLS12-381 pairing-friendly curve), so a consumer's pairing, scalar-sampling, hash-to-curve and point-encoding call sites resolve to a declared signature instead of an empty one. All 23 entries declare `parameter_types` and `canonical_return_type`, and they cover both routes into the pairing: the crate-root free functions `pairing` and `multi_miller_loop`, and the `pairing::Engine`/`MultiMillerLoop` implementations on `Bls12`. The declared range is `>=0.5.0,<0.9.0`, narrower than the crate's published history because `version_range` is declared per library and may claim only versions for which every entry holds: `hash_to_curve` arrives at 0.5.0, and before 0.3.0 the four `random` entries take `&mut R` rather than the declared `impl RngCore`. Note that `hash_to_curve` sits behind the crate's non-default `experimental` feature, so those four entries describe a surface a consumer opts in to compile; the other nineteen are on by default.
- A callgraph contract KB for the RustCrypto `chacha20` crate (ChaCha8/12/20, XChaCha, the legacy 64-bit-nonce djb variant, and the crate's own rng-feature adapters), so a consumer's stream-cipher construction, keystream, seek and RNG call sites resolve to a declared signature instead of an empty one. 81 entries span `>=0.1.0,<0.11.0`: the type names are stable across that range, so constructor spellings follow the trait crate each era re-exports (`new` everywhere, `new_var` through 0.6.0, `new_from_slices` from 0.7.0, and `XChaCha8`/`XChaCha12` postdate `new_var`, so those two combinations are deliberately absent). Where method plus arity does not identify one declared signature across the range, the era-varying field is omitted rather than declared for one era: `apply_keystream_b2b` returns `Result` under `cipher` 0.4 and is infallible under `cipher` 0.5, `SeedableRng::from_rng` returns `Result` under rand_core 0.5/0.6 and `Self` from 0.9, `seek`/`try_seek` take a `SeekNum` that real consumers spell as both `u32` and `u64`, and `hchacha`'s 16-byte input moved from `GenericArray` to hybrid-array `Array`. `rand_chacha` publishes the same `ChaCha20Rng` type names from a different crate and never resolves here, because the callee identity carries the consumer's crate path.
- `Self::Variant(binding)` match arms now bind the variant's payload type instead of the enclosing enum. `rustVariantKey` built the facts key from the written path (`Self::Cha`) while a variant's fields are recorded under the declared name (`Stream::Cha`), so the lookup failed and the binding fell back to the enum type itself. A dispatch wrapper that matches on `self` — the shape a KeePass database reader publishes around its salsa20 and chacha20 streams — therefore had every arm's receiver typed as the consumer's own enum, and the foreign-receiver filter dropped the genuine dependency calls made through it. The `Enum::Variant(binding)` spelling is unaffected and is pinned alongside the fix.
- A callgraph contract KB for the `boringtun` crate (Cloudflare's userspace WireGuard), so a consumer's tunnel construction and data-path call sites resolve to a declared signature instead of an empty one. `Tunn` is never re-exported from the crate root, so every key keeps its `boringtun::noise` module segment. Both data-path eras are declared as distinct keys, because 0.3.0 renamed `tunnel_to_network`/`network_to_tunnel` to `encapsulate`/`decapsulate` and no version ships both; `Tunn::new` is declared at both of its arities (five at 0.2.0, six from 0.3.0). The arity-6 constructor declares no `canonical_return_type` and no `parameter_types`, and both omissions are the honest option rather than a gap: its declared return changed at 0.7.0 (`Result` to `Self`) and its key parameter types changed at 0.5.0 (the crate's own `X25519SecretKey` to `x25519_dalek::StaticSecret`) without a name or arity change, and a KB entry holds one value per method+arity. `return.type` still declares `boringtun::noise::Tunn`, which is what a chain walk needs. The range starts at 0.2.0: release 0.0.0 is a name placeholder with no library at all.
- A callgraph contract KB for the `rcgen` crate (X.509 certificate, CSR and CRL generation), so a consumer's certificate issuance and signing-key call sites resolve to a declared signature instead of an empty one. Every type is re-exported from the crate root, so the keys carry no module segment; the free function `generate_simple_self_signed` is authored in the dot form because a single-dot key is looked up raw rather than rewritten. Six methods are declared at two arities each, because rcgen moved its signing verb twice: `KeyPair::generate` takes the signature algorithm through 0.12.1 and none from 0.13.0; `signed_by` loses an argument at 0.14.0 on `CertificateParams`, `CertificateSigningRequestParams` and `CertificateRevocationListParams` alike, when an explicit `Issuer` absorbs the issuing key; and `CertificateParams::from_ca_cert_pem` / `_der` drop their key-pair argument at 0.13.0. `CertifiedIssuer`, which arrives at 0.14.3, is contracted at both of its associated functions. The encoding methods are declared with `role: output` and are matched by no rule, because `serialize_der` signs on a `Certificate` receiver in 0.1.0-0.12.1 and only encodes on a `KeyPair` one — a distinction a rule cannot make and a contract does not need to, since it is reached only through a receiver already typed as this crate's. The range starts at 0.1.0: release 0.0.2 publishes no `src/lib.rs` at all.
- A callgraph contract KB for the `blstrs` crate (BLS12-381 over the blst assembly backend), so a consumer's pairing, Miller-loop and point-codec call sites resolve to a declared signature instead of an empty one. All 34 entries declare a return type and, where the call takes arguments, `parameter_types`. The declared range is `>=0.4.0,<0.8.0` rather than the crate's whole published history, and the bound is the honest one rather than a convenient one: blstrs changes the RETURN of `pairing` (`Fp12` to `Gt`) and of every point decoder (`Option` to `subtle::CtOption`) at 0.4.0 without changing name or arity, a KB entry is keyed by method plus arity, and declaring one era's return over the whole range would publish something false for half of it. 0.1.0-0.3.1 is therefore uncontracted and says so in the file. Declaring `multi_miller_loop`'s return is what types a chained `.final_exponentiation()` on `MillerLoopResult` rather than on `Bls12`, which is where the parser put it while the return was unknown.
- A callgraph contract KB for the `rusoto_kms` crate (the deprecated rusoto AWS SDK client for AWS Key Management Service), so a consumer's KMS call sites resolve to a declared signature instead of an empty one. Every operation takes exactly one request struct in all 26 published versions, so each is declared at arity 1; `new` is declared at BOTH of its arities, because 0.25.0-0.32.0 constructs the generic client from (dispatcher, credentials, region) and 0.33.0 onwards takes the region alone, and recording only the modern one would leave every early consumer unresolved. The declared `return.type` is `core::result::Result`, which is correct for the synchronous 0.25.0-0.31.0 era and for the async 0.43.0+ era; on the intervening `RusotoFuture` era the link simply does not propagate rather than resolving to a wrong type. `canonical_return_type` names the modern `RusotoError`-wrapped signature, which is narrower: that type does not exist in the crate before 0.40.0, and the file records the divergence rather than splitting a second library file for seven versions no published consumer uses. `generate_mac` and `verify_mac` are absent from this KB because they are absent from the crate: KMS HMAC keys shipped after rusoto was archived. This is a separate family from `aws-sdk-kms` and shares no key with it, since that crate's operations are zero-argument fluent builders.
- A callgraph contract KB for the RustCrypto `hkdf` crate (RFC 5869 extract-and-expand), so a consumer's key-derivation call sites resolve to a declared signature instead of an empty one. It covers all five spellings a consumer writes across the published range -- `Hkdf`/`HkdfExtract`, the `SimpleHkdf`/`SimpleHkdfExtract` aliases added in 0.12.1, and the `GenericHkdf`/`GenericHkdfExtract` types that became the real ones in 0.13.0 -- because the parser keys a call by the path the consumer wrote. `new` is declared at both of its arities: 0.1.0 selects the digest by name and takes three arguments, every release from 0.8.0 takes an optional salt and two. Returns follow the `return.type` / `canonical_return_type` split, so `extract` declares the crypto object it yields rather than the tuple that wraps it.
- A callgraph contract KB for the `md5` crate (pkg:cargo/md5), so a consumer's one-shot and incremental MD5 call sites resolve to a declared signature instead of an empty one. It covers the crate-root `compute` free function, the `Context` lifecycle including the `io::Write` input path, and `Digest::from`, and it declares `finalize` (0.8.0) beside the deprecated `compute` it replaced rather than treating either as an era replacement. This crate is NOT RustCrypto's `md-5`, and both compile to the lib name `md5`, so a consumer writes `md5::` for both and the crate name never appears in the source; the two KBs are separated by their key sets alone -- `md-5.yaml` keys on `md5::Md5`, this one on `md5::Context`, `md5::Digest` and `md5.compute` -- and a test asserts the two sets stay disjoint. It ships as two files because `version_range` is declared per library and may only claim versions for which every entry is true: `Context::finalize` and `Context::default` arrive at 0.8.0, so they live in `md5-0.8.yaml` with their own range rather than widening the main file's.
- A callgraph contract KB for the `secp256k1` crate (Rust bindings to libsecp256k1), so a consumer's ECDSA, BIP-340 Schnorr, ECDH and BIP-324 ElligatorSwift call sites resolve to a declared signature instead of an empty one. It carries both module spellings and both arities wherever the range disagrees: `secp256k1::key::SecretKey::new` is the only spelling that compiles on 0.1.0-0.20.x and a different key from the crate-root re-export, `SharedSecret::new` takes the context as its first argument up to 0.14, and `KeyPair` becomes `Keypair` at 0.28.0. Sixteen entries declare no `parameter_types`: the message argument changed twice inside the range -- `&Message` to `impl Into<Message>` at 0.31.0 for the ECDSA methods, and `&Message` to `&[u8]` at 0.30.0 for the Schnorr ones -- so method plus arity does not identify one signature there, and declaring one era's would be wrong for the other. Their roles and return types are still declared, which is what a chain walk needs.
- A callgraph contract KB for the `blake3` crate, so a consumer's BLAKE3 hashing, keyed-hashing and key-derivation call sites resolve to a declared signature instead of an empty one. All 42 entries declare `parameter_types` and `canonical_return_type`, which is what fills that signature -- without them a contracted call still renders as `name(?)`, because the export reads only those two fields. It covers the inherent API, the hasher lifecycle including the `io::Write` input path that was the only way to stream a file in before 1.5.0, the extendable-output reader through both `fill` and its `XofReader`/`Read`/`Seek` trait forms, the 1.8 `hazmat` tree primitives, the three `HasherExt` chunk methods, and the RustCrypto `Digest`/`Mac` surface -- `blake3::Hasher` is a full RustCrypto MAC, so `new_from_slice` and `verify_slice` are contracted on the keyed side and `new_with_prefix`, `digest` and the `finalize_*` family on the unkeyed one. `derive_key` is declared at both of its arities, because it wrote the derived bytes into a caller-supplied buffer through 0.3.8 and returns them from 1.0.0, and that buffer's length is declared as the derived key size since it is the only place that length is knowable. The `hazmat` entries keep their `blake3::hazmat` module segment while the crate-root `Hasher` and `OutputReader` carry none. Returns are read from the source rather than by symmetry: `merge_subtrees_root` yields a `blake3::Hash`, only the non-root form yields a `ChainingValue`, and the xof form an `OutputReader`.
- A callgraph contract KB for the `bls-signatures` crate (BLS signatures over BLS12-381, as used by Filecoin), so a consumer's signing, verification, aggregation and key call sites resolve to a declared signature instead of an empty one. All twenty entries declare `parameter_types` and, where method plus arity identifies one signature, `canonical_return_type`, which is what fills that signature. It fixes wrong attributions as well as absent ones: on a probe consumer, mis-attributed symbols fall from 7 to 3, and the four it closes were all typed on `std::Vec` — including the receiver of `sk.public_key().verify(sig, msg)`, so a served report named Vec's method for a BLS verification. That particular outcome needs a consumer that declares a same-named `public_key()` of its own returning `Vec<u8>`, which a wrapper layer around any signature scheme tends to have; without one the same call resolved to the consumer's own package instead. The whole `Serialize` trait is covered on all three types, `write_bytes` included. Three curve-point types are declared crate-unqualified on purpose: `pairing` and `blst` are mutually exclusive features and the point types come from whichever is compiled, so naming one crate would publish a dependency the scanned build may not have. The declared range is `>=0.7.0,<0.16.0` — 0.6.1 and below lack `verify_messages` or have an infallible `aggregate`, and 0.15.0 is the crate's last published version.
- A callgraph contract KB for the `biscuit` crate (JOSE — JWT, JWS and JWE for Rust), so a consumer's signing, verification, encryption and key-wrapping call sites resolve to a declared signature instead of an empty one. Every type is contracted under TWO spellings because `JWT` and `JWE` are type aliases for `jws::Compact` and `jwe::Compact` and the Rust parser keys a call by the path the consumer wrote: `JWT::new_decoded(..)` emits `biscuit.JWT.new_decoded` while `jws::Compact::new_decoded(..)` emits `biscuit::jws.Compact.new_decoded`, and both are in real use — the crate's README uses the aliases, its own tests use the full paths. It ships as four files rather than one because `version_range` is declared per library and may only claim versions for which every entry is true: the core API goes back to 0.0.8, `decode_with_jwks` arrives at 0.5.0 (`biscuit-jwks`), the `Signable`/`SignedData` surface at 0.6.0 (`biscuit-flattened`), and `decode_with_jwks_ignore_kid` -- which reads like a sibling of `decode_with_jwks` and is not -- only at 0.7.0 (`biscuit-jwks-ignore-kid`). `SignedData::verify_flattened` is declared at arity 3, because it is an associated function taking `(data, secret, algorithm)` and not a method on the signed value; `Signable::new` carries `serde_json::Error` rather than the crate's own error type, because it fails while serializing the protected header before any crypto happens. `unverified_payload` is deliberately uncontracted: it returns the caller's own claims type, so there is nothing to declare.
- A callgraph contract KB for the `bcrypt` crate, so a consumer's password hashing and verification call sites resolve to a declared signature instead of an empty one. The crate's callable surface is free functions in a single-segment module, so every key is the `bcrypt.<fn>` dot form. Eleven of the fourteen entries declare `parameter_types` and `canonical_return_type`; the three that do not are the three where method plus arity does not identify one signature across the range — `hash` and `verify` changed their password type at 0.2.2 and `hash_with_salt` its salt type at 0.13.0. Cost is declared as an argument rather than encoded: every hashing function takes it at the call site. The stored digest that `verify` checks against is `passwordHash`, the same property `golang-x-crypto`'s `CompareHashAndPassword` uses for the same argument, rather than `ciphertext`. The raw Eksblowfish primitive is declared at both of its arities, because it wrote into a caller-supplied buffer through 0.12.1 and returns the digest from 0.13.0, and recording only the modern arity would leave every pre-0.13 call site unresolved while looking complete.
- A callgraph contract KB for the `balloon` crate (Balloon memory-hard password hashing), so a consumer's hashing, verification and instance call sites resolve to a declared signature instead of an empty one. The two crate-root free functions emit a one-dot key (`balloon.balloon`) and the `Balloon<D>` struct emits two (`balloon.Balloon.new`), so both spellings are authored as the graph emits them. The declared range is `>=0.0.14` even though five of the six entries already hold at 0.0.13: `verify` returns `Result<bool, Error>` at 0.0.13 and only becomes `Result<(), Error>` at 0.0.14, and `version_range` is declared per library rather than per entry, so it cannot cover a version for which any one declared signature is false.
- A callgraph contract KB for the `aws-sdk-kms` crate (the generated AWS SDK for Rust client for AWS Key Management Service), so a consumer's KMS call sites resolve to a declared signature instead of an empty one. Without it the client method resolves and every later link of the builder chain comes back as the consumer's own package, which is what an absent contract looks like in an exported call graph. It covers both builder generations, because the type was renamed and moved at 0.39.0, and each generation's method set is extracted from that generation's sources rather than copied across: the pre-0.39.0 builders have no `dry_run` and no `recipient`, and no legacy `DeriveSharedSecret` exists, because that operation arrives at 1.32.0 after the legacy module was deleted.
- A callgraph contract KB for the `security-framework` crate (Apple Security.framework bindings), so a consumer's SecKey, SecTrust, SecPolicy, SecRandom, PKCS#12 and Secure Transport call sites resolve to a declared signature instead of an empty one. The crate re-exports nothing from its root, so every key keeps its defining module segment — `security_framework::key::SecKey.create_signature`, `security_framework::os::macos::encrypt_transform::Builder.mode`.
- A callgraph contract KB for the `ssh2` crate (Rust bindings to libssh2), so a consumer's SSH handshake, public-key and password authentication, host-key and known-hosts call sites resolve to a declared signature instead of an empty one. It spans the whole published range across the 0.4.0 cutover: `handshake` is declared at both of the arities its signature took, because it takes a raw socket in 0.1.0-0.1.7, a `&TcpStream` in 0.1.8-0.3.3 and nothing from 0.4.0 on, and recording only the modern arity left every pre-0.4.0 consumer unresolved for the one call the family is about. Where method plus arity does not identify one signature -- `handshake` at arity 1 spans two different parameter types -- `parameter_types` is omitted rather than declared as one era's and wrong for the other. `host_key` and `host_key_hash` carry `role: output` rather than `operation`, since both hand back material the session already holds.
- A callgraph contract KB for the `snow` crate (the Noise Protocol Framework in Rust), so a consumer's handshake, transport and key call sites resolve to a declared signature instead of an empty one. It covers both eras of the crate: the 0.3.0+ `Builder`/`HandshakeState`/`TransportState` surface and the 0.1.x/0.2.x `NoiseBuilder`/`Session` one, which is not an alias — the older key generator is `generate_private_key` returning `Result<Vec<u8>>`, and `generate_keypair` arrives only with the rename. `StatelessTransportState` read/write are declared at arity 3, because that variant takes an explicit nonce.
- A callgraph contract KB for the `schannel` crate (Rust bindings to Windows SChannel and CryptoAPI/CNG), so a consumer's TLS handshake, credential acquisition, certificate parsing, fingerprinting and private-key import call sites resolve to a declared signature instead of an empty one. The range starts at 0.1.8 rather than at the crate's first release: 0.0.1 and 0.0.2 are a different crate whose entire source is `lib.rs` plus `hyperimpl.rs`, and 0.1.0-0.1.7 have no `crypt_prov` module, so the key-container and private-key import entries would be unreachable. It also declares the builder config methods and the `ProviderType`/`HashAlgorithm` constructors with their return types: schannel's API is fluent builders end to end, and those are the links a chain walk has to travel to reach an operation.
- A callgraph contract KB for the `tfhe` crate (Zama's TFHE-rs fully homomorphic encryption), so a consumer's key generation, encryption and decryption call sites resolve to a declared signature instead of an empty one. It covers the crate's three consumer-facing layers, whose keys are spelled differently: the high-level API is re-exported from the crate root and emits `tfhe.FheUint32.encrypt`, while the integer layer is not and emits `tfhe::integer.RadixClientKey.encrypt_radix`. The range starts at 0.1.0 because tfhe 0.0.0 is a name placeholder whose entire source is `pub fn placeholder() {}`.
- A callgraph contract KB for the `thrussh` SSH crate, so a consumer's connection, authentication and key call sites resolve to a declared signature instead of an empty one. It spans the whole published range: `load_secret_key` and `generate_keypair` are declared at both of the arities their signatures took, the authentication receiver is declared as both `client::Connection` (up to 0.21.x) and `client::Handle` (0.22.0 onwards), and the pre-rename `authenticate_key` spelling is kept alongside `authenticate_publickey`.

- Callgraph export schema `6.15` is the local CLI default and an opt-in SDK interned render (`ScanMeta.InternedFrames`): `call_chains` frames omit catalog identity and join through `functions[]` plus `finding_graphs[].call_chain_indexes`. Hop-specific fields stay on the frames. **Zero-value SDK/stitch remains schema `6.14`** with identity inlined; local CLI consumers require `6.15` catalog hydration or explicit `--export-callgraph-interned-frames=false`. `HydrateChainIdentities` copies catalog identity onto empty frames so both renders join the same way. The published interned schema is `schemas/callgraph-schema-6.15.json`.
- `--export-callgraph-interned-frames` stamps schema `6.15`. Parsers that only read `call_chains[]` objects must use `--export-callgraph-interned-frames=false` until they gate on `schema_version` and hydrate from `functions[]`.
- Callgraph contract KBs for the RustCrypto hash crates — blake2, md-5, ripemd, sha1, sha2, sha3 and whirlpool — so a consumer's hash call sites resolve to a declared signature instead of an empty one. Each covers both eras in its committed range, including sha2's `Sha512Trunc224`/`Sha512Trunc256` to `Sha512_224`/`Sha512_256` rename, blake2's 0.10 swap of the concrete and generic meanings of `Blake2b`, and the two unrelated upstream projects published under the `sha1` crate name.
- Callgraph contracts for the RustCrypto formats crates: `der` (the zeroizing SecretDocument container), `pkcs8` (the encrypted PKCS#8 decrypt and encrypt operations) and `spki` (the SHA-256 public key fingerprint). `pkcs1` and `sec1` ship documented empty contracts: everything they offer a consumer is a trait method implemented on another crate's key type, so those call sites carry the implementing crate's identity and cannot be typed from here.

### Changed
- Local CLI `--export-callgraph` defaults to 8 sampled paths; stitch keeps 128. Use `--export-callgraph-max-chains` to tune the sample. When explicitly enabled on the CLI, `crypto_entry_points` stays the complete reverse-reach set at any N. The schema 6.x body still includes `call_chains`; `canonical_signature` spelling is unchanged.
- Default scans skip vendored `shaded/` trees and compiler-generated protobuf stubs (`*_pb2.py`, `*.pb.go`, `*OuterClass.java`, protocol-buffer compiler headers, and the matching JS/TS/C/C++ globs). Authored sources in the same tree stay in the graph. `--no-default-exclusions` disables the new patterns. Protobuf runtimes scanned as the target artifact (`protobuf-java`, `google.protobuf`, `google.golang.org/protobuf`) stay in scope.
- Call-graph construction uses the same directory exclusions as language detection (`--exclude`, `--no-default-exclusions`, and `--include-tests`). Per-language skip lists are gone, so Cargo `examples/` and `benches/` are inventoried unless `--exclude` says otherwise.

### Fixed
- A Rust `use` declaration written as a BARE brace group -- `use { crate::config::Version, blstrs::{Bls12, G1Affine} };` with no path in front of the brace -- now binds its items. The whole declaration was skipped before, so every type it brought in resolved to the SCANNED crate rather than the crate it came from: measured on agave-bls12-381 4.0.3, whose `src/pairing.rs` uses this form, the call graph emitted `agave_bls12_381::pairing.Bls12.multi_miller_loop(?)` where the one-import-per-line spelling of the same code emits `blstrs.Bls12.multi_miller_loop(..)` -- a wrong identity that no contract can join, and one that mistypes the receiver of any call chained onto it. Every item shape inside the group now binds exactly as it does written one import per line -- a plain crate name, a `crate::`-rooted path, a braced sub-group, a glob and an alias -- which is what the accompanying test compares, shape by shape. The form is what `rustfmt` produces under `imports_granularity=One`. It also closes the nested-brace gap that left an implemented trait unqualified, which `rust_impl_trait_test.go` had pinned as a known gap with a note to assert the fixed value once it landed.
- Rust findings now carry their supporting calls and their fluent-chain links. The Rust parser was the only one of the seven that emitted neither `ChainID` nor `AssignedVar`, and set `ReceiverVar` only on call shapes whose receiver had NOT resolved -- so on a resolved crypto call, the one that matters, the object had no identity at all. Every reader treats an empty value as "no chain here" rather than "unknown", so `resolveFluentChainCalleesByContract`, `deriveObjectLifecycleCalls` and the chain-root tie-break in terminal selection were not degraded for Rust, they were inert. Measured on `native-tls-gmssl 0.1.0`, a published schannel consumer: the same 8 cryptographic assets, and supporting calls 0 -> 19. Detection is unchanged -- this is the reachability layer, not the rules.
- The contract-driven fluent-chain rewrite now spells a Rust callee the way the Rust parser does. `resolveChainLinkCallees` split the propagated receiver type on the last `.` and appended Java's `#<arity>` suffix, which turned `schannel::tls_stream::Builder` into a callee with an empty package, the whole `::` path in the type field and an arity of -1 -- an identity that joins nothing. The pass was unreachable for Rust until `ChainID` was populated, so nothing had exercised it.
- A Rust associated function's return type now comes from the contract KB before the path it was called on. `rustScopedCallType` returned the path unconditionally, which is right for `Type::new()` and wrong for every builder accessor: `SchannelCred::builder()` typed as `SchannelCred`, so `b.acquire(..)` on the bound variable resolved against a type that does not have the method. The path stays the fallback, and a declared return that names a bare value wrapper with no generic argument (`core::result::Result` with nothing inside, which several RustCrypto contracts honestly declare) is rejected rather than taken, because it loses the type the path already gave. The four mirror entries `schannel.yaml` carried on `SchannelCred` -- methods that type does not own, declared only so the wrong identity would join -- are deleted with this change, as their own note instructed.
- A Rust method call chained onto another method call on a third-party type now resolves to the crate that owns it. Only the scanned source's own declarations were consulted for a receiver's type, so `b.padding(..).mode(..)` typed `padding` correctly and emitted `mode` under the SCANNED crate's package — a wrong identity that looks resolved and matches no contract. The contracts KB now supplies the return type for that hop, reading it from `return.type` (the resolution type) rather than `canonical_return_type` (the full declared one); an uncontracted method still resolves to nothing rather than borrowing the receiver's type, and a comment inside an argument list no longer inflates the arity past the contract lookup.
- A crypto operation the parser attributes to no containing function no longer costs a whole component its reachability. A match inside a `#[cfg(test)] mod`, a macro body or a static initializer has no declared enclosing function, and the stitch self-chain fallback used to fabricate a frame for it with NO identity at all: no function key, no name, no signature. The interned frame form cannot express that frame — identity lives only in the `functions` catalog, so the entry holds nothing to hydrate from — and a consumer that requires hydrated frames rejected the entire component over one unattributable op, dropping the reachability of every well-formed finding in it too. Such findings are now served with empty `call_chains` and `reachability: not_applicable`, which is what a live scan already emits for the same operation; the finding's purl, its dependency-prefixed `finding_id` and the supporting calls on the same node are all preserved. Measured on one crate whose test modules exercise the matched API: 12 of 47 operations are unattributable, and they used to cost the reachability of all 47.
- A Rust rule no longer claims a crate for a FREE FUNCTION the scanned source declares in its own module. opengrep's Rust engine does not distinguish a method call from a path call — measured on 1.12.1 and 1.28.0, `$X.write_message(...)` matches `t.write_message(..)`, `framing::write_message(..)` and `Codec::write_message(c, ..)` alike — so an import-guarded rule also claimed the consumer's own module-level functions, and no receiver constraint written at the rule layer can separate them. The receiver filter judged only calls with an owning type and skipped free functions, so those matches survived: a probe consumer whose own `handshake` and `framing` modules declare `build_initiator`, `generate_keypair`, `psk`, `local_private_key`, `write_message` and `rekey_outgoing` was served six false `pkg:cargo/snow` assets. A free function now takes its crate from the module it is declared in, judged by the same conditions a method gets — so it is dropped only when the scanned source itself declares it under a crate the rule does not name, and a genuine call whose receiver could not be typed is still kept.
- A Rust crate's rules no longer claim crypto performed by a type the scanned source declares itself. A Rust rule identifies its crate with a file-level import guard (`pattern-inside: use $IMPORT; ...` plus a `metavariable-regex`), which anchors the FILE and not the CALL: in any file that imports the crate, a rule matching `$KEY.sign($MSG)` also claimed a same-named method on the consumer's own type, and that attribution reached the served report as a fact about the component. The guard also matches a LOCAL MODULE of the same name, so a crate that writes `mod sha1;` and implements SHA-1 by hand was given sha1's PURL. Matches are now dropped when every call node at the match position resolves to a method the scanned source itself declares, under a crate the rule does not name — the receiver type is knowable from the call graph, which is why this belongs here rather than in the rules. Deliberately one-sided: an unresolved receiver, a chain that reaches the crate through a later link, a method of the crate's own trait implemented on a local type, and a method whose name carries the crate's name (`to_pkcs8_der`) are all kept. Rust only; the construct it compensates for exists in no other language. Verified over 206 published reverse-dependencies (~4,500 files): every drop is a wrong-PURL attribution, none is a lost detection.
- A Rust fluent chain no longer has a correctly-resolved dependency callee overwritten by a same-named local method. The chain pass re-qualifies each link from the previous link's return type through a normalization that reduces `ed25519_dalek::Keypair` to the bare `Keypair`, then looks that name up in an index built only from types the scanned source declares. A wrapper crate that names its own type after the one it wraps — `impl Keypair { fn to_keypair(self) -> ed25519_dalek::Keypair; fn sign(..) { self.to_keypair().sign(msg) } }`, published as tlfs-crdt 0.1.0 — had its `sign` link rewritten from the crate to itself, so the call joined the wrapper's contract instead of the crate's. The pass now carries the module path the return type was declared with and declines to re-qualify when it names a different unit. An unqualified return type keeps the previous behaviour, so Java fluent chains are untouched.
- Rust `impl <Trait> for <Type>` blocks record the trait they implement, with its path resolved through the file's imports. The impl header's trait field was read and discarded, so a crate's trait method implemented on a local type — apple-codesign 0.16.0's `impl EncodePrivateKey for InMemoryPrivateKey`, where `to_pkcs8_der` is pkcs8's API — was indistinguishable from a same-named inherent method. Recorded in a new `OwnerTraits` field rather than `OwnerBases`, which feeds Python subclass dispatch and the fragment export's type-hierarchy recovery; it stays nil for every other ecosystem and for inherent impls.
- Docker dependency-image builds (and therefore tagged GitHub Releases) no longer fail because the live rustup installer at `https://sh.rustup.rs` changed checksum. Images still install the pinned Rust 1.88.0 toolchain, now via a versioned `rustup-init` 1.29.1 binary from the rustup archive with checksum verification.
- Gradle projects that omit a `group` now produce reachability verdicts from their application Java packages, matching the Maven equivalent for the same sources. Previously the Gradle project name was treated as the only user-code identity, so every finding was reported unreachable.
- Directories named `example` or `examples` are no longer skipped by default. The old fingerprinting exclusions matched any path segment of those names, so Java `com.example` packages and shipped SDK samples produced no findings and no skip notice. Operators who still want them excluded can pass `--exclude example` / `--exclude examples`.
- Docker image builds (and therefore tagged GitHub Releases) no longer fail because the OpenGrep installer consults GitHub's first page of releases and no longer lists the pinned `v1.12.1`. Images still ship that same pinned binary, downloaded directly from the GitHub release with checksum verification. Scanner missing/too-old errors now point at that release instead of the installer.
- Four more differential corpora — grpc-go, etcd, caddy and cosign, 62,540 further resolvable call sites — hold the line: 100% of the calls go/types sees are seen (seven etcd sites excepted, an old-grammar misparse of user code that shadows `new` with a generic helper, documented alongside the generic-instantiation limitation), every dynamic site is accounted for, and zero calls resolve to a different member than the official answer. Four shapes were closed on the way: two `init` functions in one file kept colliding (grpc's service_config.go — the discriminator now carries a sequence number); a package's own `print` or `new` survives the predeclared pruning, which moved to the builder where the whole package is in view (etcd declares both); a call of a type-asserted func value (`hook.(func(string) *Result)(arg)`, grpc's internal hook wiring) is emitted honestly instead of vanishing; and a receiver typed by an anonymous composite (`x.(interface{ SetConfig(...) })`, caddy) carries the honest empty identity — its braces would not survive the identity round-trip anyway.
- The Go input set and three more call shapes now match the official toolchain, closing the differential on golang.org/x/crypto and tink-go to full site parity. A directory whose name begins with `_` is excluded, as the go tool excludes it — x/crypto's `_asm` avo generators alone contributed 7,850 call sites that no build contains. An explicitly instantiated generic call (`RegisterKeySerializer[*Key](&s{})`), which the pinned tree-sitter-go grammar misparses as a conversion to a generic type — silently, with no error node — is recovered as the call it is, restoring tink-go's 145 key-serializer registrations; a real conversion to a locally declared generic type is left alone. And an immediately invoked func literal (`go func(){...}()`) is emitted with the honest empty identity instead of vanishing. Differential state on the two libraries: 100% of the call sites go/types sees, every dynamic site accounted for (tink-go 268/268, x/crypto 79/79), zero destinations naming a different member, and x/crypto's only extra rows are the cross-platform files the host-targeted official build cannot see — deliberate for a scanner.
- A Go local shadows an imported package of the same name, as the language requires. `key.AESKeyBytes()` with a parameter `key *Key` next to `import ".../key"` resolved as a call into the package (tink-go's shape), and a name bound with no known type — `hash, ok := HashIdToHash(b)` beside `import "hash"` (x/crypto's shape) — did not shadow at all, because only typed bindings were recorded. Every `:=`- and range-bound name now registers as a local from its binding on; an unknown type stays empty, and the producer's return may still type it. Found by running the go/types differential over two further corpora (golang.org/x/crypto and tink-go): recall is 100% on both, and these were the only kind-level disagreements — zero calls resolve to a different member than the official answer across all four corpora measured.
- Go graph identities survive their collisions and match the official spelling where the corpus allows. Multiple `init` functions — Go permits any number per package — shared one graph key, so only the last one's calls survived; each now carries a file-discriminated identity, like the `<varinit:file>` declarations. Build-tagged platform variants of one function (`command_unix.go` / `command_windows.go`) union their calls instead of the later file silently dropping the earlier body, following the Rust collision-merge precedent. A receiver typed with its type arguments (`Reachable[T]`) erases them, so it joins the erased declarations. And a value-spelled call to a pointer-declared method is respelled to the declared form (`(T).m` → `(*T).m`), which is how go/types reports it — the same member now joins instead of dangling. Verified with a call-site-by-call-site differential against go/types over two corpora: 100% of the calls the official resolver sees are seen (age 1,576/1,576; this repository 9,148/9,148), zero calls resolve to a different member than the official answer, and the remaining spelling differences are confined to external types (method sets unknowable without signatures) and deliberate type-argument erasure.
- Measured against go/types itself — the official resolver, run over the same corpus and joined call site by call site — the Go parser now sees 100% of the calls the official tool sees (1,576/1,576 on filippo.io/age; it started at 94.3%), and 99.2% of resolved destinations match exactly, with every remaining difference being the same member under another spelling (a value receiver for an external pointer-receiver method, or the named interface where go/types reports the embedded declaring one). Three recall classes were closed on the way: a call whose receiver is a field chain (`s.c.XORKeyStream(...)`) was dropped from the graph entirely; a call in a package-level variable initializer (`var errNoMatch = errors.New(...)`) had no containing function and is now carried by a per-file synthetic `<varinit:file>` declaration — per file, because several files of one package collide on one map key and silently drop each other's calls; and binding collection is now in textual order, so `pk, ok := pk.(T)` resolves its own right-hand side against the outer binding, as Go's declared-before-use requires — a scope-level overlay silently typed the receiver against its own assertion.
- Go local bindings are scoped to the block that declares them (Go spec, "Declarations and scope"). One flat map per function let the type assertion in `if r, ok := r.(RecipientWithLabels); ok { ... }` rebind `r` for the whole function, so the outer `r`'s calls after the `if` were typed against the asserted interface — a silently wrong receiver, the same defect the Java parser had with sibling blocks. Bindings now overlay per scope; the assertion also binds its asserted type, in both the one- and two-valued forms.
- The remaining shapes that claimed a corpus identity with no declaration behind it are each handled for what they are: a struct's func-typed field (`DisplayMessage func(...)`) is declared as a member of its type, so calls through it join; an interface embedded in a same-file interface contributes its methods to the embedder; a conversion to a file-declared type (`WriterFunc(fn)`) is not recorded as a call, exactly like `int(x)`; a bare call through a local func value, a literal's parameter, or a func-typed method receiver carries the honest empty identity; and a receiver of predeclared type (`err error`) is never attributed to the caller's package. Measured on filippo.io/age: zero call sites now claim a corpus identity that no declaration backs, from 156 (9.9%) at the start of this series; the genuinely dynamic remainder is emitted unanchored.
- Go interface methods are declared, so calls through an interface-typed receiver now join and expand. An interface method has no body and the walk never produced a declaration for it: `id.Unwrap(...)` with `id age.Identity` had nothing to join, and the builder's generic interface dispatch — which keys off interface-owned declarations exactly as it does for Java — never fired for Go. Interface methods now carry `OwnerType` interface, the call joins them, and the dispatch expansion links the caller to every same-arity implementation, marked as `interface_dispatch` rather than presented as exact.
- A Go method call whose receiver type cannot be established is now emitted with no owner at all instead of under the caller's package. The old spelling — `cmd.StdoutPipe()` as `<caller package>.StdoutPipe` — looks like a package function, can coincide with a real same-package name, and, because an edge with no resolution entry reads as exact, presented an unresolved call as resolved proof. The empty form is the one the Java parser already emits, and the export layer's unresolved reporting picks it up. The assigned-var pass also runs to a fixed point, so a chained binding — `id, _ := age.GenerateX25519Identity(); r := id.Recipient(); r.Wrap(fileKey)` — types each receiver from the previous hop's contract, with pointer markers kept on the type side of the identity. Measured on filippo.io/age, calls claiming a corpus identity with no declaration behind it fall from 156 to 48 (9.9% to 3.1% of call sites).
- Go declared return types are now extracted at all. The declaration walk matched a child node *typed* `result`, but `result` is a field of the declaration node — the child's own type is `pointer_type`, `type_identifier`, or a `parameter_list` for multi-value returns — so the case never fired and every Go function carried an empty `ReturnType`. Reading the field (as the Java parser already does) fixes it, and feeds two consumers that were silently inert for Go: the fluent-chain return-type resolver, and the assigned-var pass below.
- A Go `:=` receiver bound from an in-corpus producer now types through that producer's declared return: `k := NewKeyring()` then `k.Unwrap(data)` joins `(*Keyring).Unwrap` instead of falling back to the caller's package. The first non-error component of a multi-value return is used, pointers and type arguments erased, and the pointer-receiver spelling is preferred when that is where the method is declared. A return spelled through the file's import alias (`*format.Header`) is expanded to its full package path at extraction, so a helper in one package returning a subpackage's type — age's own `Encrypt`/`encryptHdr` shape — types its receiver too. Measured on filippo.io/age, unresolved receivers fall further, 11.9% to 10.3% of call sites.
- A Go call chained on another call's result is now emitted and, when the chain roots at a KB-known producer, typed. `sha256.New().Sum(data)` produced only the `New` link: the selector walk recognized identifier receivers alone, so every chained call vanished from the graph — the crypto operation lost while its factory survived. The link now carries the honest empty-type callee plus the ChainID grouping, and the builder's existing contract pass resolves it (`hash.(Hash).Sum`). Two Go-shaped gaps in that pass were fixed on the way: Go callee names carry no arity suffix, so the contract key's arity now comes from the argument count (exact — the language has no overloading), and the Go KBs key methods on types in the `pkg.(Type).method` spelling, which the lookup never composed.
- A Go method call whose receiver was bound by `:=` from a KB-known producer now resolves through the producer's contract return type. `gcm, _ := cipher.NewGCM(block)` then `gcm.Seal(...)` fell back to the caller's package (`app.Seal`) — and could even join a same-package function that happened to share the method's name. It now resolves to `crypto/cipher.(AEAD).Seal`; the KB-typed receiver wins over the coincidental declaration, while a caller that also calls the plain function keeps that edge. Conservative on rebinding: a variable assigned two different contract types in one function is left alone — the per-function view cannot see block scope, and guessing there is how an AES receiver gets reported as a Mac. Measured on filippo.io/age: 31 previously invisible chained calls now exist, 18 previously unresolved receivers are typed, unresolved receivers fall from 13.3% to 11.9% of call sites.
- A Go method declared on a generic type now carries its receiver's identity. `func (g Gen[T]) Get()` parsed as a receiver shape the extractor did not recognize, so the method was registered with no owning type at all — an orphaned declaration no call could ever join; the pointer form kept the raw `[T]` in the identity, which a call on a `Gen[int]` equally cannot match. Both erase to the bare type name, as Go itself does when forming a method set. Found by running the parser over go/types' own corner-case suite.
- A Go `:=` declaration whose right-hand side states its type in its own syntax — a composite literal, a conversion, `make`, `new`, or `&` of a composite literal — now binds that type to the variable. Only `var x T` and parameters were read before, so a method call on any such local fell back to the caller's package. Binding the result of an ordinary call still needs the callee's return type and is unchanged.
- Go predeclared identifiers are no longer recorded as calls into the caller's own package. `len(x)`, `make(...)`, `copy(...)` and conversions such as `int(x)` were emitted as `<caller package>.len`, `<caller package>.make` and so on: callees that match no declaration, belong to no package, and reach no user code. They live in the universe scope, which the parser did not model. Measured on this repository's own source, 3,025 of 11,824 call sites — 26% — were these; the graph now carries 8,799 real ones. Calls to real functions, including same-package ones, are unaffected.
### Added
- The `--export-callgraph-entry-points` flag defaults to `false` locally, omitting the optional `crypto_entry_points` reverse-reachability index from `--export-callgraph`. When disabled, Crypto Finder skips constructing and writing the index while preserving `finding_graphs`, `functions`, and `supporting_calls`; the optional index is available with an explicit `true` value.
- `--export-callgraph-max-chains` sets the per-finding `call_chains` sample size for local CLI `--export-callgraph` (default 8). Stitch tunes its own sample through `StitchOptions.MaxChains` (zero keeps 128). `crypto_entry_points` remains the full reverse-reach set. When more condensed routes exist than N, `analysis.call_chains` is `partial`. The 100000 path-count skip ceiling and the 32-frame depth cap are unchanged.
- Callgraph export schema `6.14` adds a top-level interned `functions[]` catalog and `finding_graphs[].call_chain_indexes` beside the existing inlined `call_chains` nodes. Index lists reconstruct the same N-sample of routes. Both surfaces can explicitly select this compatibility render. `crypto_entry_points` remains the complete reverse-reach set. Inlined chain frame shape is unchanged.
- Rust contracts KBs may declare `trait_associated_types`, so a generic bound to a known crypto trait (`KeyInit`, `Digest`, `BlockSizeUser`, `AeadCore`) resolves its associated type (`C::KeySize`) instead of stopping at the trait name.
- The Rust `elliptic-curve` crate's `Curve` trait is cataloged, so `C::FieldBytesSize` on a generic bound to `Curve` (as used by `p256`, `p384`, `k256`, `ecdsa`) resolves instead of stopping at the trait name.
- A Rust wrapper the analyzed crate declares `impl<T> Deref for Wrapper<T> { type Target = T; }` for is seen through to `T`, the same as the hardcoded `Box`/`Arc`/`Rc` table, without needing to catalog it — the shape crates like `secrecy` and `zeroize` use to hold key material.
### Fixed
- Condensed call-chain export no longer materializes routes after counting more than 100000 condensed paths for one finding. Those findings emit no chains, keep `analysis.call_chains` partial (including on the mine path), and use `reachability: unknown` instead of claiming unreachable, so a pathological fan-in cannot exhaust process memory before the existing 128-chain emit budget applies. The live `--export-callgraph` path and the stitched export share the same ceiling. SDK/stitch defaults remain 128 chains; local CLI defaults to 8. Both retain a depth cap of 32 frames.
- Dependency-source findings surfaced during API entry-point inference now keep `dependency_info` and source-root-relative paths instead of appearing as direct findings with absolute cache paths.
- Java dependency scans now keep Maven's local repository aligned with the operating-system user home (`HOME` on Unix and `USERPROFILE` on Windows), default Gradle's user home under the same root unless already configured, and warn when every resolved dependency is skipped because source is unavailable.
- Rust receiver types are resolved from the syntax tree instead of the source text of the statement that bound them.
- Rust imports, type aliases and bindings are scoped to the block, function or module that declares them.
- A Rust module the crate declares shadows a same-named dependency, in the declaring file only.
- A Rust path segment the manifest does not declare as a dependency is no longer read as a crate.
- Rust glob imports resolve to the module that declares the name, and only when unambiguous.
- A `use super::*` glob names the parent module, so a test module is not reported as the owner of a public type.
- Rust path roots and spellings resolve to what they name: `crate::`, `self::`, `super::`, `Self::`, `dyn`, a leading `::`, `use crate::{a, b}`, `use x::{self, Y}`, `use PATH as NAME` and `use crate as NAME`.
- `impl Trait for Type` is attributed to the implementing type, and `impl Trait for Box<dyn X>` to the boxed trait.
- An `impl` block's self type keeps the path its header wrote, instead of re-resolving the bare leaf through the file's imports.
- A derive-macro import no longer claims a type of the same name; Rust keeps the macro and type namespaces apart.
- Rust ownership wrappers keep their own identity; only the wrappers implementing `Deref` are seen through.
- A Rust value wrapper constructed with a bare name (`Vec::from`, `Mutex::new`, `RefCell::new`) resolves to the standard library, instead of the analyzed crate's own package.
- A Rust generic bound to a zero-method marker trait (`Sized`, `Send`, `Sync`, `Copy`, `Eq`) no longer supplies a called method's identity; the next real bound does, regardless of write order, and a parameter bound only to markers carries no type.
- Rust crate re-export aliases resolve from sibling files, per directory.
- A Rust item re-export (`pub use path::Item as Name;`, chained across modules or not) now resolves to the crate that implements it, instead of the intermediate module that merely re-exports it.
- A Rust single-file module appears in the package path, as its `mod.rs` form already did.
- Rust declared-type facts are keyed by the declaring module, with conflicting names dropped rather than guessed.
- A Rust generic receiver resolves through its trait bound; an unbounded parameter carries no type, and a glob may not claim one.
- Calls inside a Rust `match`-arm guard are walked again.
- An inline Rust `#[cfg(test)]` module is skipped by default, as a test file already was, so a crate's test-only cryptography is not reported as its own.
- A Rust `#[cfg(test)]` module's declarations stay out of the crate index too, so a factory declared only for tests does not type a receiver in shipped code.
- A Rust `#[cfg(not(test))]` module is production code and is no longer dropped, and a comment between the attribute and the `mod` no longer defeats the gate.
- A Rust name two files of a crate declare differently stays dropped when a third file repeats one of them, instead of directory walk order deciding it.
- The edition-2018 `::` disambiguator no longer survives a renaming or list import into a callee key's package.
- A Rust function declared to return `impl Trait` resolves to the concrete type its body constructs, instead of the trait named in the signature.
- A Rust call written as `Trait::method(receiver, args)` resolves to the same identity as `receiver.method(args)`, instead of losing its receiver.
- A Rust crate above the index file cap is left unindexed rather than half indexed, because a partial index cannot see the conflicts it did not read.
- Two Rust declarations sharing one `Type.method` key are merged instead of one being dropped.
- A Rust trait default method is recorded once, owned by the trait.
- No Rust callee key carries source text, a keyword or a placeholder where a resolved package or type belongs.
- A cargo `path+`/`git+` package ID takes its crate name from the location, not from the fragment.
- A Rust prelude type inferred from a constructor's return (`let v = Vec::from(p); v.clone();`) now resolves to `std`, as a written annotation already did, instead of the analyzed crate's own package.
- Scanning a Rust crate whose manifest name uses hyphens (`aes-gcm`) now attributes its own declarations to the underscore identifier (`aes_gcm`) a consumer's `use` actually resolves to, so a contract can match while scanning the crate itself.
- Java enums, records and annotation types are no longer skipped whole. The class walk dispatched only on `class_declaration` and `interface_declaration`, so an `enum` or `record` produced no function declarations at all: every crypto call inside one was invisible, with no finding, no call chain and no warning. Enum bodies nest their members one level deeper than every other type body, inside `enum_body_declarations`, and that wrapper is now transparent to the member walkers, so methods, constructors, fields and `static` initializers are found in all of them. Constant-specific bodies (`MD5 { MessageDigest get() { ... } }`) are registered as their own type, named `Owner.CONSTANT`, and record compact constructors are parsed as constructors. The enum singleton is the standard Java idiom for a crypto provider or registry, so this was a silent gap in a common shape.
- A Java pattern variable now carries the type it binds. `if (o instanceof Cipher c)` and `case Cipher c ->` left `c` unbound, and the receiver fallback then adopted the variable's own NAME as its type, emitting `com.example.(c).doFinal` — a fabricated identity in the user's package that matches no contract. This produced a wrong edge rather than an unresolved one, and the invented name varied with whatever the developer had called the variable. `instanceof` carries its binding on the expression itself (`right` plus `name`) rather than through a `type_pattern`, so it is read separately from switch labels; record pattern components share the switch-label shape. Ordinary locals, parameters and `catch` variables are unchanged.
- A Java receiver qualified by `this` now resolves. `this` is a keyword and never a type name, but left as receiver text it flowed into the type lookups and became the callee's package or type: `this.cipher.doFinal()` was emitted as `this.(cipher).doFinal` and `this.helper()` as `(this).helper`. Both the bare and the qualified forms (`Outer.this`, JLS 15.8.4) are now substituted before any lookup. The unqualified spellings resolved correctly before and still do; an identifier that merely begins with `this` is untouched.
- A Java type declared in the compilation unit now shadows an on-demand ("*") import of the same simple name (JLS 6.4.1, 7.5.2). The wildcard was consulted first, so a class the project declares itself was attributed to the imported library: BouncyCastle's own `org.bouncycastle.util.Arrays`, sitting next to `import java.util.*;`, resolved to `java.util.Arrays`. Where the shadowed name belongs to a crypto library this invented a finding, with that library's PURL, for code that never calls it. Types are now registered before any call is resolved, so a call written above the class it names is covered too; a single-type import cannot collide, because importing a name the unit also declares does not compile.
- A Java receiver typed by one of its class's type parameters now erases to that parameter's first bound (JLS 4.4). `class C<T extends Cipher>` left a receiver of type `T` unresolved, and it was emitted as `com.example.(T).doFinal` — a fabricated type in the user's package that matches no contract. The bounds were already collected for `TypeParamBounds` but never consulted when resolving a receiver. Only a callee that fell back to the caller's own package is rewritten, so a real class sharing a type parameter's name is untouched. Method-level type parameters are not covered.
- Java local variable types are now scoped to the block that declares them. All declarations in a method were collected into one flat map, so the last declaration of a name won for every call in that method, including calls textually before it. Two sibling blocks that both declared `c` therefore resolved both receivers to whichever came last — reporting an AES `Cipher` as a `Mac`. The same map backs argument tracing, so a shadowed name also traced to the other block's literal: `Cipher.getInstance(alg)` with `alg` bound to `"AES/GCM/NoPadding"` reported the transformation string `"DES/ECB/PKCS5Padding"`. Because rules deliberately leave `algorithmFamily`, `mode` and `padding` to this layer to resolve, that surfaced as a confidently wrong algorithm in the CBOM rather than a missing one. Declarations are now layered per scope, an inner declaration shadowing an outer one inside its own block and nowhere else.
### Added
- Rust callgraph contracts now cover the remaining `ed25519-dalek` signing and verification API spellings selected by Dalek detection: legacy `SecretKey.sign`, `Keypair.try_sign`, and the `sign_prehashed` and `verify_prehashed` operations on the applicable legacy and current key types.
- Rust declarations resolve crate-wide, indexed once per crate and shared across workers.
- Rust dependency renames in `Cargo.toml` resolve to the real crate, including renames inherited from a workspace and 2015-edition `extern crate` aliases.
- Rust inline `mod` blocks, trait default bodies and scoped `use` declarations are walked.
- Rust prelude types are attributed to the standard library rather than the analyzed crate.
- A directory's Rust glob re-exports are read once per directory instead of once per file.
- Java method references are recorded as calls to their target, so `Cipher::getInstance`, `MessageDigest::new`, `this::helper` and `c::doFinal` are no longer invisible. The node was never visited, so a crypto API reached only through a reference produced no edge. The callee name carries no arity suffix: a reference takes its arity from the functional interface it is assigned to, not from the reference site, and the unsuffixed form is the existing "arity unknown" spelling rather than a guessed number that would join the wrong overload.
### Added
- Rust callgraph contracts for the Azure Key Vault Rust SDK: the legacy all-in-one `azure_security_keyvault` client and the generated `_keys`, `_secrets` and `_certificates` crates. The two generations share method names and differ in arity — legacy `encrypt` takes two arguments and the generated one takes three — so a contract keyed on one shape silently fails to resolve the other's call sites, and both are contracted. These type the client surface only: Key Vault is remote and the crates run no cryptography, so nothing here asserts a local algorithm.
### Added
- Rust callgraph contracts for russh and russh-keys: the client connect and authenticate surface, and the key loaders. russh-keys was folded into russh at 0.50.0, leaving its Cargo.toml and reappearing as a `keys` module, so the same loaders are reached as `russh_keys::*` on older pins and `russh::keys::*` on newer ones; both roots are contracted, each to its own crate. The header records what the contracts do NOT recover: the authenticate methods hang off a Handle a consumer obtains as `connect(...).await.unwrap()`, and that chain is not modelled, so such a receiver still resolves to the consumer's own package.
### Added
- Rust callgraph contracts for the PQClean post-quantum crates: pqcrypto-kyber's keypair, encapsulate and decapsulate across every variant module the committed range ships, and the same surface reached through the pqcrypto umbrella. The umbrella's `kem` re-export changes crate mid-range — 0.17.0 is the last version re-exporting pqcrypto-kyber and 0.18.0 replaces it with pqcrypto-mlkem — so both module paths are contracted; a consumer's import root decides which one a call resolves under.
### Added
- Rust callgraph contracts for the Dalek curve suite: x25519-dalek key agreement, ed25519-dalek signing and verification, and curve25519-dalek base-point multiplication and scalar sampling. Each crate's range spans a public API rename, so both the old and the new spellings are contracted — `Keypair`/`PublicKey` alongside `SigningKey`/`VerifyingKey`, and the 0.1.0 free-function X25519 API alongside the key types that replaced it. Raw point arithmetic is deliberately uncontracted: it is group arithmetic rather than an API a consumer selects.
### Added
- Java callgraph contracts for AeroGear OTP 1.0.0, the one-time password library: Base32 secret generation, TOTP construction from a secret and from a secret with a clock, code generation and verification, the provisioning URI, the adjustable clock, and the HMAC primitive underneath. The hash argument of the HMAC constructor is operation-determining, so the algorithm is reported from the value the library passes at the call site rather than assumed, and the secret is exposed as a key-size parameter role. The library's own Base32 alphabet tables and its internal digit-truncation helpers are deliberately left uncontracted: they encode and format rather than being an API a consumer selects.
### Added
- C++ callgraph contracts for PicoSHA2, the header-only SHA-256 implementation: the one-shot hashing and hex-string entry points, the incremental hasher's construction, configuration, streaming update, finalization and byte output. The one-shot functions are contracted at every call-site arity a consumer can reach, since the iterator overload declares a defaulted buffer-size parameter and three further overloads share one arity. The hex-formatting helpers and the very-long-integer style internals are deliberately left uncontracted: they format or implement rather than being an API a consumer selects.
### Added
- C callgraph contracts for micro-ecc: the five named curve selectors, the entropy-source configuration, key generation and public-key derivation, ECDH shared-secret agreement, and both signing spellings with verification. Every operation carries its curve argument as operation-determining, so the curve a consumer selects at the call site is what the finding is attributed to, and the selectors give the curve handle a type so the same identity survives being bound to a variable first. The very-long-integer arithmetic surface is deliberately left uncontracted: it implements the primitives above rather than being an API a consumer selects.
### Added
- Python key-derivation-function key-length resolution (`resolved_key_length`) now covers pyca/cryptography (`PBKDF2HMAC`, `Scrypt`, `HKDF`, `HKDFExpand`, `ConcatKDFHash`, `X963KDF`), the standard library (`hashlib.pbkdf2_hmac`, `hashlib.scrypt`), `argon2-cffi` (`PasswordHasher`, `low_level.hash_secret`), `bcrypt.kdf`, and `pycryptodome`/`pycryptodomex` (`PBKDF2`, `scrypt`, `HKDF`, `PBKDF1`), resolved from both positional and keyword-argument call forms. The field already exists in callgraph schema `6.13`; no schema change.
- Python dependency-mode type resolution: with dependency scanning enabled, a pip-resolved dependency's `.pyi` type stubs and annotated `.py` sources now contribute return types and class hierarchy to reachability, cached on disk per distribution so an unchanged dependency tree is not re-indexed.
- Python entries now carry `visibility`/`owner_visibility` following the naming convention: a dunder name is public, a single leading underscore is protected, a double leading underscore is private.
- Python receiver resolution now covers `@staticmethod`/`@classmethod`/`@property` semantics, `super()` resolved against the enclosing class's first declared base, bounded dynamic dispatch (`getattr(obj, "method")(...)`, `importlib.import_module(...)`, `__import__(...)` with a literal-string argument), `functools.partial` and `__call__` targets, and type-hint-driven resolution from parameter, return, and variable annotations (including `Optional[...]`/`Union[...]`/`X | None` normalization and string forward references).
- Rust callgraph contracts for the RustCrypto MAC crates `hmac` and `cmac`: construction, the streaming update lifecycle, tag output and verification, with the key size exposed as a parameter role on the key argument. Version ranges follow the crates' own sources — `new_from_slice` arrives with hmac 0.11.0 and cmac 0.6.0, and earlier releases spell it `new_varkey` on the previous trait and are recorded as a separate disposition.
### Fixed
- Python KDF key-length resolution now matches an exact keyword role before positional/type metadata, so reordered valid keywords such as `dklen=32, iterations=100000` report the requested output length rather than the value occupying the declared positional slot.
- Python dependency-mode resolution now keeps pip distribution coordinates separate from import namespaces (for example, `argon2-cffi` and `argon2`), excludes implicit method receivers from indexed parameter roles, closes each native parser worker, and invalidates cached signatures when the installed source bytes change.
- Python callgraph scope fidelity: parameters and locals now shadow same-named imports, decorator and default-expression calls stay in their enclosing execution scope, method signature metadata omits implicit `self`/`cls` receivers, and repeated assignments to one `self.attr` no longer merge terminal-operation lifecycles.
- Python parser throughput: each file is now walked once with per-scope deferred call resolution, bringing parse time back to the pre-parity baseline on large Python trees; a node-visit budget test guards against traversal regressions.
- Python callgraph reachability and supporting-call precision now matches Java's structural coverage:
  - A crypto object passed as a function/method parameter now resolves as a call receiver.
  - Non-assignment bindings (`with ... as`, `for ... in`, `except ... as`, the async variants, the walrus operator, tuple/star unpacking) now resolve `ReceiverVar`/`AssignedVar` like plain assignment.
  - `self.attr`/`cls.attr` assigned in any method of a class now resolves as a stable receiver identity across that class's methods.
  - Module-level and class-body statements that call crypto APIs outside any function now get a synthetic `<module>`/`<clinit>` entry point, scoped to that body's own direct statements.
  - Import resolution now recurses into `try`/`except`, `if` (including `TYPE_CHECKING` guards), and function bodies, resolves relative imports (`from . import x`, `from ..pkg import y`) against the current package, and binds a plain dotted import (`import a.b.c`) to its top-level name only.
  - A package's `__init__.py` re-exports (`from .mod import Name`) are propagated so a sibling module's `from pkg import Name` resolves to the declaring module; restricted to project-local packages so a dependency's public knowledge-base-keyed path is never rewritten.
  - An UPPER_CASE local variable now resolves as a call receiver instead of being mistaken for a type reference.
  - No export schema change; `internal/scan/supporting_calls.go` is unchanged.
### Added
- Rust callgraph contracts for `openssl-sys` 0.9.x, the raw FFI bindings to OpenSSL: the EVP digest and cipher selectors, the SHA-1 and SHA-2 one-shot and streaming digests, AES-GCM and AES-CTR selection, AES key wrapping, key agreement, ECDSA, elliptic curve keys and groups, the raw RSA entry points, X.509 certificates, and the TLS and DTLS surface. RSA key generation reports its modulus size from the call site. The padding mode of the raw RSA operations, the cipher passed to `EVP_EncryptInit_ex`, and the curve NID are carried as arguments rather than folded into an algorithm name, because one entry point serves several algorithms.
### Fixed
- A Rust call written through the 2015-edition `extern crate openssl_sys as ffi;` rename now resolves to the renamed crate's own identity. Only `use ... as ...` was handled, so `ffi::EVP_sha256()` was emitted as `ffi.EVP_sha256` and matched no contract. Aliasing an FFI binding crate is the norm, so this affected the shape those crates are normally used in. `extern crate` without a rename, and `extern crate self as ...`, are unchanged.
### Added
- Go callgraph contracts for the `age` file-encryption library: file encryption and decryption, X25519 identity and recipient handling, the scrypt passphrase mode including its work-factor setters, and the v1.3 hybrid post-quantum recipient. The declared range starts at v1.0.0-beta4 because the package is not importable before it — v1.0.0-beta1 and v1.0.0-beta2 keep the library under `internal/`, and v1.0.0-beta3 exposes it at the nested path `filippo.io/age/age` rather than the module root.
- Rust callgraph contracts for the RustCrypto AEAD crates `aes-gcm`, `aes-gcm-siv` and `ccm`, and for the reduced-round `chacha20poly1305` flavors. Each covers construction, the allocating and in-place encrypt and decrypt operations, and both detached-tag spellings, `encrypt_in_place_detached` and the `encrypt_inout_detached` that replaced it in aead 0.6.
### Fixed
- `Key::<T>::generate()`, `Nonce::generate()` and `XNonce::generate()` in the `chacha20poly1305` contract were declared at arity 1 against a zero-argument call, so the served path's exact-arity lookup never matched them. They are now arity 0, and the rng-taking `generate_from_rng(rng)` spelling is contracted alongside.
### Fixed
- The user guide's Rust and C++ callgraph coverage paragraphs rendered as monospaced text inside the "transitive path" code card, whose `<pre><code>` was left unclosed, and the C++ paragraph and the card were duplicated. The paragraphs now sit as prose ahead of the card and the card appears once.
### Fixed
- A Rust local type alias naming an imported type by its bare name now resolves calls made through it to that type's crate: `type Aes256Ccm = Ccm<Aes256, U10, U13>;` then `Aes256Ccm::new(&key)` produced `Ccm.new` with no type segment and no contract match, and now produces `ccm.Ccm.new`. This is the spelling the `ccm` and `aes-gcm` documentation teaches, so that idiom previously carried a detection with no reachability behind it. A renaming import, whose recorded target is already a real path, is unaffected.
### Added
- Rust callgraph contracts for the RustCrypto block ciphers `aes` 0.1.x-0.9.x, `blowfish` 0.1.x-0.10.x and `des` 0.0.x-0.9.x: concrete cipher construction and the single-block and multi-block encrypt and decrypt operations, the encrypt-only and decrypt-only AES types, and the free-function API of the unrelated project that held the `des` name at 0.0.x. Both slice-constructor spellings are inventoried, `new_varkey` for the older trait crates and `new_from_slice` from cipher 0.3 onwards, so an older pinned release is not a silent gap. Construction reports the supplied key as a `keySize` parameter role rather than a declared size, which is the only correct answer for Blowfish: it accepts any key from 4 to 56 bytes.
### Fixed
- Rust calls on a value produced by a turbofish constructor now resolve the receiver type. `Blowfish::<LE>::new_from_slice(key)` left the bound variable typed `Blowfish::`, a name no import resolves, so every later call on it was emitted under the local package as `app.Blowfish::.encrypt_block` instead of `blowfish.Blowfish.encrypt_block`. The call was still produced, so nothing read as a dropped shape; it simply matched no knowledge-base contract and carried no `parameter_roles`. The same applied to a nested-module spelling such as `digest::Context::<u8>::new(..)`, which now resolves to `ring::digest` / `Context`. The non-turbofish spelling, the fully qualified spelling, and a turbofish carrying a generic argument (`Key::<Aes256>::from_slice`) are unchanged. One further shape changes: a generic free function bound with `let` (`let x = compute::<u8>(a); x.finish();`) previously reported the function name as the receiver type; it now agrees with the plain `compute(a)` spelling, which resolved no receiver type. No shipped contract could match the previous form.
### Added
- Rust callgraph contracts for the RustCrypto block modes `cbc`, `cfb-mode` and `ctr`, covering mode construction, the padded block and CFB stream operations, and CTR keystream application. The IV parameter carries `ivSize` evidence derived from the argument rather than a fixed width.
### Fixed
- Rust calls written through a renaming import now resolve to the real library identity, on both the callee and the receiver path. `use cbc::Encryptor as CbcEnc;`, the same clause inside a use list, `use cfb_mode as cfb;` and `use cbc::{self as c};` were all dropped before, leaving the local name in the callee identity so no contract matched.
### Fixed
- A Rust local type alias (`type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;`) now resolves calls made through it to the aliased path, so a detection made through that spelling carries reachability instead of none.
### Fixed
- The ghash and poly1305 contracts now target the versions the coverage matrix lists, 0.6.x and 0.9.x. Both previously declared ranges ending immediately below them. The ghash `new_with_init_block` contract is removed: that constructor no longer exists in 0.6.0.
### Fixed
- The ed25519 contract now targets the 3.x line and covers `Signature::from_components`. It previously declared a range ending before 3.0.0, which excluded the version the coverage matrix lists.
### Added
- Rust callgraph contracts for the RustCrypto signature crates `dsa`, `ecdsa` and `ed25519`: key construction for each, and the Ed25519 signature type the crate exposes in place of an implementation. Signing and verification reach these crates through shared traits, so the contracts anchor on the stable key identities.
### Added
- Rust callgraph contracts for the RustCrypto universal hashes, GHASH and Poly1305: construction, the streaming update lifecycle and tag output. Both expose their key size as a parameter role.
### Added
- Rust callgraph contracts for sodiumoxide: XSalsa20-Poly1305 authenticated encryption, Ed25519 signatures, HMAC-SHA-512-256 authentication, scrypt password hashing, and the SHA-256/SHA-512 hashes. Supporting calls for these carry a lifecycle category, and password derivation exposes its two cost limits as parameter roles.
### Fixed
- C++ types declared inside a namespace opened by a macro (`NAMESPACE_BEGIN(X)`) now resolve to their qualified identity instead of a bare one. Mining such a library previously attributed none of its crypto to the library's own types, because a rule or contract anchored on the qualified name could not match its sources. Crypto++ 8.9.0 goes from 0 to 9 library-attributed entry points. (#96)
### Added
- C++ Tink callgraph contracts for `pkg:github/google/tink` v1.7.0 AEAD/MAC/signature key templates, `KeysetHandle::GenerateNew`, and Aead/Mac/sign/verify terminals. Java Tink AWS KMS and GCP KMS adapter contracts cover client construction, credential config, and `getAead`.
- Crypto++ callgraph contracts for the SHA-256 hash lifecycle, the first C++ library knowledge base. Supporting calls for Crypto++ now carry a lifecycle `category` and the truncated-digest length as a parameter role; previously the C++ KB was an empty placeholder and those calls were exported uncategorized. (#96)

## [0.24.0] - 2026-08-20
### Added
- Graph fragments record one minimum-length route per reachable finding, and the stitched export serves a call chain that spans the component boundary instead of the single frame holding the crypto. A finding reached through a dependency now names every call from the consumer's own method down to the crypto. The entry-point index already stated the distance; the route it measures was computed and discarded. `analysis.call_chains` stays `partial`, because the dependency's leg was recorded under that dependency's own chain cap. A component keeps serving what it serves today until it is re-mined, and a closure mixing re-mined and older members reports each accordingly. (#289)
- Callgraph export schema `6.13` and graph-fragment schema `1.13` add `call_chains[].entry_resolution` and `entry_declared_type`, reporting how the call arriving at each frame was established and, for a dispatch, the static type that could not be narrowed. Both absent on a chain's first frame. A route is chosen by minimum length, so a dispatch edge that happens to be spurious is exactly the kind of hop a route prefers; naming it lets a consumer keep the certain part of a route and read the rest as indicative. Graph fragments add `crypto_entry_points[].reachable_findings[].route` as indexes into `functions[]`, absent on fragments exported earlier. On the largest component measured the route costs 1.89 MB on a 506 MB fragment. (#289)

## [0.23.0] - 2026-08-20
### Added
- Rust callgraph contracts for RSA key generation in the `openssl` and `rsa` crates: `Rsa::generate`, `Rsa::generate_with_e`, and `RsaPrivateKey::new` are modelled as factories whose caller-supplied bit-size argument is marked as `keySize` evidence. Follow-up to the merged detection rules that publish those sizes as `keyLengthCapture` without resolving them.
- Callgraph contracts now model the C key-generation call sites that carry a caller-supplied key size: OpenSSL `EVP_RSA_gen`, `EVP_PKEY_CTX_set_rsa_keygen_bits`, `EVP_PKEY_CTX_set_dsa_paramgen_bits`, `RSA_generate_key`, `RSA_generate_key_ex`, `DSA_generate_parameters_ex`, and Mbed TLS `mbedtls_rsa_gen_key`. The size argument is declared as a `keySize` parameter role, so the call graph carries the same evidence point the detection rules capture.
- Callgraph export schema `6.12` and graph-fragment schema `1.12` add the rule-vs-callgraph key-length conflict marker on `supporting_calls[].supporting_call.resolved_key_length`. When a detection rule declares a static `keyLength` and the callgraph resolves a different value, the resolved `bits` remain the primary value, the rule value is retained as `rule_declared_bits`, and `rule_conflict` is `true` — the rule value is never silently overwritten. Agreement, an unresolved key length, and a rule that declares no `keyLength` all leave both fields absent. Because a supporting call is shared by every finding reaching the same crypto object, the marker states that at least one referencing finding disagreed and reports the smallest disagreeing value; it does not identify which finding. The marker is computed during the scan on the live, graph-fragment, `annotate`, and stitched paths, so downstream consumers read it instead of re-deriving it from rule metadata. `pkg/graphfrag.ResolvedKeyLength` gains the two exported fields plus a `Clone` method. CBOM output is unchanged. (#274)
- Rust callgraph contracts now model RustCrypto `argon2` 0.5.x factories plus password hashing and verification operations, retaining supported password, salt, output, and configuration context in callgraph exports. (#72)
- Callgraph export schema `6.11` and graph-fragment schema `1.11` add optional `supporting_calls[].supporting_call.resolved_key_length` evidence for structurally derived Java `javax.crypto.KeyGenerator.init(int)` configuration calls. A resolved literal or simple propagated constant emits raw `bits`, `provenance: "constant"`, and a `source_call` parameter reference; unresolved or ambiguous values emit `provenance: "unknown"` without a fabricated bit length. Terminal findings remain attached to the detected operation, while the field is preserved by live, graph-fragment, and stitched callgraph exports. CBOM output is unchanged. (#272)
- Java key-length evidence now covers the canonical JCA key-generation entry points, not only `javax.crypto.KeyGenerator.init(int)`: `java.security.KeyPairGenerator.initialize(int)` and `initialize(int, SecureRandom)`, plus the `java.security.spec.RSAKeyGenParameterSpec`, `java.security.spec.ECGenParameterSpec`, and `javax.crypto.spec.SecretKeySpec` constructors. A size that reaches a configuration call through a parameter-spec object is resolved from that constructor, and `source_call.function_name` names it. Elliptic-curve specs resolve the curve's field size (`secp256r1` → 256) through a new `argument_curve_bits` contract derivation, and `SecretKeySpec` key material resolves from a literal byte-array allocation. Unresolved or ambiguous values keep `provenance: "unknown"` without a fabricated bit length. The evaluator is now contract-driven rather than keyed on one hardcoded method, so any knowledge-base contract that marks a parameter with `contributes: {property: keySize}` produces this evidence; today only the Java knowledge base declares the `parameter_types` such a contract needs for a direct match. Callgraph export stays at schema `6.11` and graph fragments at `1.11`; no field was added, removed, or renamed. (#273)
- `javax.crypto.spec.SecretKeySpec` constructors now carry a `factory` lifecycle role and `parameter_roles`, so their supporting-call declarations expose the key-material and algorithm parameter contributions. The four-argument overload keys its size on a byte count no derivation models, so it declares no `keySize` contribution rather than reporting the whole array. (#273)

### Fixed
- Filtering a stitched export by a composed entry point now returns the finding's `reachability` and `analysis` instead of nothing. A composed entry point reaches its findings through a dependency's mine-time index, which records a depth and no route, so the restricted chain enumeration matched nothing and dropped the finding graph the verdict attaches to — a filtered request answered with less than the same unfiltered request. A signature naming nothing still yields nothing. (#286)
- Rust calls written through a module import (`use ring::digest;` then `digest::Context::new(..)`) now resolve the receiver type. The parser dropped the imported module segment and folded the type into the package path, producing a callee such as `ring::Context` with no type, so the `ring::digest::Context.new`, `ring::hmac::Key.new`, `ring::hmac::Key.generate`, `ring::hmac::Context.with_key`, and `ring::hkdf::Salt.new` contracts never matched and those call sites carried no `parameter_roles` (`algorithm`, `keySize`) evidence. The expanded path now keeps the imported module segment and splits an upper-cased trailing segment as the receiver type, so `digest::Context::new(..)` resolves to `ring::digest` / `Context` / `new`. The type-import and fully qualified spellings, method calls, and free-function calls are unchanged. (#280)
- Rust knowledge base contracts now resolve at call sites that carry a receiver type. Rust contract keys keep Rust's `::` module separator while call-site symbols join every segment with `.`, and Rust callees carry no encoded arity, so every Rust contract missed and no Rust call received `call_target_inferred_return` decoration or `parameter_roles` (`keySize`, `nonceSize`, `algorithm` evidence). Rust lookups now normalize the module/type separator and resolve by name when the arity is unknown. Go, Java, Python, C, C++, and Node lookups are unchanged. (#277)

## [0.22.0] - 2026-08-17
### Added
- `StitchOptions.ChainEntrySignatures` restricts call-chain enumeration to routes reaching the named entry points, so a filtered request spends the per-operation chain budget where the caller asked instead of in traversal order. The entry-point index is unaffected, and the zero value leaves the default path unchanged. Schema stays `6.9`; no re-mining.

### Added
- Interim report `1.5`, callgraph export `6.10`, and graph fragments `1.10` add optional `occurrence_key` to canonical findings. The self-versioned key is stable across formatting and rule/evidence changes when AST call evidence is available, with a deterministic file/module-level fallback for valid top-level calls; consumers join by `(finding_id, occurrence_key)` when the key is present and retain `finding_id`-only joins for legacy records. (#232)
- Dependency findings now include an optional canonical `purl` inside `dependency_info` for Java, Python, Go, and Rust dependencies, including versionless package URLs when dependency versions are unavailable. (#233)
- Direct findings now promote valid rule `metadata.purl` values to a top-level `purl`, with exact direct-dependency version enrichment when the resolver provides one unambiguous match. (#264)

### Changed
- Interim reports and findings envelopes use schema `1.6`; callgraph exports use schema `6.10` to carry direct finding package URLs and dependency package URLs without changing graph-fragment wire format. (#233, #264)


## [0.21.0] - 2026-08-17
### Added
- CycloneDX 1.6 CBOM exports now include protocol assets with protocol type/version metadata and certificate assets with certificate format, serial number, and certificate type metadata. (#239)

### Fixed
- `crypto_entry_points` now lists every function that reaches a crypto finding, on the live `--export-callgraph`, the graph-fragment, and the stitched/served paths. The index was previously folded from the call chains that happened to be exported, so a function was omitted whenever its only route collapsed at a shared caller or fell outside the per-finding chain budget — even though the stored graph proved it reaches the crypto. On `redis.clients:jedis@5.1.0`, 71 of the 1,142 reaching functions were published, with `Jedis.set`, `Jedis.get` and `Jedis.auth` among those missing. Consumers filtering with an entry-point signature list were losing the findings reachable only through an omitted entry point. (#249)
- Served call chains are enumerated over the same cycle-condensed graph the live exporter uses, so both report the same routes through a re-convergent graph instead of the stitched export reporting a subset. (#249)

### Changed
- Callgraph export schema is now `6.9`. `crypto_entry_points[]` answers reverse reachability rather than projecting the exported `call_chains`, so it contains more entries than before, and `chain_depth` is the true minimum frame distance — some depths are therefore smaller than the same export previously reported. No field was added or removed; `crypto_entry_points[].root` continues to mark the chain roots. Consumers that treated the index as an inventory of the exported chains should read it as a reachability answer. (#249)

## [0.20.0] - 2026-08-14

### Added
- `scan --progress` now emits opt-in JSONL lifecycle events to stderr while keeping findings on stdout or `--output`; dependency aggregates, optional-phase skips, and terminal structured failures are machine-readable. (#237)
- Stitched exports now compose a dependency's mine-time entry points onto the root component's public surface. When the stitched adjacency shows a root-component function transitively calling one of them, it is served as a composed entry point carrying its `canonical_signature`, a per-finding composed depth (stitched hops plus mine-time chain depth), and the root flag; its findings are upgraded to reachable with `analysis.call_chains: partial`. This closes the consumer join for wrapper APIs — `KafkaTemplate.send` reaches crypto only through an interface with several implementations, so it could never serve as an entry point before.
- Callgraph exports now carry explicit reachability state: `finding_graphs[].reachability` (`reachable` / `unreachable` / `unknown` / `not_applicable`), `finding_graphs[].analysis` completeness for call chains and parameters, and `crypto_entry_points[].root` for explicit chain-root classification. A fail-closed suppression or a trace cap downgrades a would-be `unreachable` to `unknown`, never to `reachable`. Live `--export-callgraph` and the stitched export both honor the contract. (#242)
- Every graph-fragment function, entry point, and supporting call now carries `erased_signature` — generic arguments stripped and type variables replaced by their erased first bound — so a bytecode-level consumer can join on the normal form its own analysis produces instead of reconstructing declared generics.

### Changed
- Callgraph export schema is now `6.8` and the graph-fragment schema is `graph-fragment-1.9`; both bumps are additive and no existing field changed shape. The legacy `finding_graphs[].reachable` boolean keeps its semantics through 6.x but is deprecated in favor of `reachability`.
- `graphfrag.GraphAlgoVersion` is now `graph-algo-2` (was `graph-algo-1`). The Java receiver-type fix below alters the structural call graph, so fragments produced by earlier versions are not interchangeable with new ones. Consumers that cache structural graphs keyed on `scan_metadata.graph_algo_version` must re-mine; the wire schema bump is additive (see above) and no consumer needs a parsing change. (#228)

### Fixed
- Java type hierarchies are now derived from source-declared `extends`/`implements`, not only from indexed jars. Bare-source scans (mining workspaces) index no bytecode, so the type hierarchy stayed empty and every exported fragment function carried an empty `compatible_canonical_signatures` — cross-fragment interface dispatch could never be stitched. On a standalone `kafka-clients 3.7.1` scan this goes from 0 to 3,987 functions with compatible signatures.
- Java `this(...)` / `super(...)` constructor delegation and `super.method(...)` receivers now resolve to the declaring class instead of being dropped or emitted as a never-joinable caller-package `(super)` identity. These are the statically certain subclass-to-base links, and severing them cut every cross-library chain flowing through inheritance.
- Stitch-time overload selection scores candidates by best parameter-type match instead of requiring every known parameter to match, so an imprecise caller-side argument type no longer collapses a resolvable call back to ambiguity. Ties still fail closed exactly as before.
- The scan-progress schema now rejects skip reasons outside `skipped` events and dependency aggregate counts outside completed dependency phases; progress mode documents structured JSON errors for preflight and terminal failures.
- Findings whose rule declares a `parameterCondition` no longer lose every entry in `call_chains` when the condition cannot be evaluated — e.g. the crypto call's argument comes from a field, a config lookup, or any value the analysis cannot resolve statically. The chain filter treated an unanswerable predicate as an unsatisfied one and dropped the chain, silently zeroing the finding's reachability in the callgraph export and making live crypto look like dead code. Filtering is now decided per finding: when no chain can answer the predicate the chains are kept, and only once at least one chain can answer it are the non-matching (and unanswerable) chains dropped — which preserves per-call-site selector materialization. Affects the ruleset entries that declare `parameterCondition`. (#229)
- Java call resolution now erases a receiver's generic type arguments before resolving its declared type, so the callee identity matches the declaration it names (class declarations are indexed under the bare identifier). Previously a call on a variable declared `KafkaTemplate<String, String>` missed the `KafkaTemplate` import key and fell back to the *scanned file's* package, emitting `com.example.(KafkaTemplate<String, String>).send#3` — unjoinable against the declaring component's `org.springframework.kafka.core.(KafkaTemplate).send#3`, and different for every consumer. Three shapes were affected: imported generics (`java.util.Map<String, Object>` surfaced as `com.example.(Map<String, Object>)`), same-package generic classes (`com.example.(MyCache<String>)` never matched the `com.example.(MyCache)` declaration, losing the edge inside the scanned project), and fully-qualified generics whose own argument is qualified (`Map<String, java.util.List<byte[]>>` split its package on the dot *inside* the angle brackets). (#228)

### Fixed
- Java graph-fragment reachability now preserves concrete receiver provenance for interface-typed fields assigned once from a concrete constructor parameter or `new T(...)`, allowing stitch to select the matching implementation without may-reach fan-out. (#262)

## [0.19.0] - 2026-08-14

### Changed
- Replaced the generated DOCX/PDF Crypto Finder guide with a standalone interactive SCANOSS-branded HTML guide at `docs/user-guide/user-guide.html`.
- Dependency-scanning container images now use digest-pinned base/tool images, exact package versions, and checksum-verified installer inputs; CI rejects unpinned tooling.
- Report, callgraph, graph-fragment, and annotation file exports now create missing parent directories and replace existing files only after a complete, synced write.

### Added
- Published JSON Schemas for the interim report and `--export-callgraph` artifacts, with CI validation of generated exports to catch top-level contract drift.
- Public Go contracts are available at `pkg/schema` for interim reports and `pkg/failure` for structured terminal errors, preserving the documented JSON fields and compatibility behavior for downstream integrations.
- Callgraph export findings now carry `reachable`, answering whether user code reaches the crypto — a different question from `unresolved_reason`, which says which function contains it. A finding can be perfectly attributed and still unreachable. Three states: `true`, `false`, and absent when the question does not apply because a library was scanned on its own (`--export-graph-fragment` without dependencies), where there is no user code to be reached from. Callgraph export schema is now `6.7`.
- Java callgraph contracts now model the cloud KMS and secrets-manager facades: AWS KMS across both SDK generations (`software.amazon.awssdk:kms` and `com.amazonaws:aws-java-sdk-kms`, including the v1 bean setters), Google Cloud KMS, Azure Key Vault Keys synchronous and asynchronous cryptography and key clients, and the HashiCorp `vault-java-driver` client, TLS configuration, and `Logical` secrets-engine operations.
- Java callgraph contracts now model the OkHttp 5.x TLS surface — certificate pinning, `ConnectionSpec` cipher-suite and TLS-version selection, handshake inspection, the TLS-related `OkHttpClient.Builder` configuration, and the `okhttp-tls` `HeldCertificate`/`HandshakeCertificates` certificate and key generation.
- Java callgraph contracts now model the JSch (`com.jcraft` and the `com.github.mwiede` fork) session, algorithm-configuration, host-key, and key-pair generation/loading lifecycles, and the sshj 0.40 client connect/auth, algorithm-selection, key-provider, and host-key-verification lifecycles.
- Java callgraph contracts now model the lazysodium-java 5.2 libsodium AEAD, box, secretbox, generic-hash, password-hash, and signing lifecycles (both the high-level `Lazy` and buffer-based `Native` surfaces) and the kalium box, secretbox, sealed-box, AEAD, hash, password, and signing-key lifecycles.
- Java callgraph contracts now model the jbcrypt, at.favre.lib bcrypt, Lambdaworks scrypt, argon2-jvm, and Jasypt password/KDF facades, including the bcrypt cost, scrypt N/r/p, and Argon2/PBE iteration work factors.
- Java callgraph contracts now model the Hutool-crypto 5.8 SecureUtil/DigestUtil/SmUtil/KeyUtil factories and the symmetric, digest, MAC, asymmetric, signing, and SM2 lifecycles.
- Java callgraph contracts now model the I2P ed25519-java (net.i2p.crypto:eddsa) 0.3 EdDSA signing engine, key-pair generation, and key/spec construction lifecycles.
- Java callgraph contracts now model the PGPainless 1.7 OpenPGP encrypt/sign, decrypt/verify, key-generation, and key-parsing fluent lifecycles.
- Java callgraph contracts now model the Auth0 java-jwt 4.x token creation, signing, decoding, and verification lifecycles, and the jwks-rsa JWKS provider construction and signing-key resolution lifecycles.
- Python callgraph contracts now model the python-rsa 4.x key-pair generation, PKCS#1 encryption, signing, and key-serialization lifecycles.
- Python callgraph contracts now model the python-ecdsa 0.19 SigningKey/VerifyingKey generation, signing, verification, serialization, and ECDH key-agreement lifecycles.
- Python callgraph contracts now model the python-jose 3.5 JWT/JWS/JWE operations and JWK key-construction lifecycles.
- Python callgraph contracts now model the Authlib 1.6 JOSE serialization, JWT encode/decode, and JsonWebKey generation and import lifecycles.
- Python callgraph contracts now model the hvac 2.4 Vault client construction and Transit/Transform secrets-engine key-management and crypto-operation lifecycles.
- Python callgraph contracts now model the google-cloud-kms 3.x synchronous and asynchronous client construction, remote encryption, signing, MAC, KEM, random-bytes, and key-lifecycle operations. 

### Fixed
- Dependency-enabled scans now propagate structured scanner cancellation instead of producing partial reports with a successful exit. (#235)
- Active scans now stop cleanly on SIGINT or SIGTERM, terminate their scan subprocesses, and return the structured `scanner_canceled` error without changing timeout results. (#235)
- Java declarations carrying annotations report their real visibility and their declaration line. Modifiers are grouped under one AST node, and the visibility scan compared that node's whole text, which only ever matched when a declaration carried nothing else: `@Override public` equals no keyword, so annotated methods were reported `package-private`, and their start line pointed at the annotation rather than the signature.
- `ParseFunctionID` accepts the unanchored form `.name#0` that `FunctionID.String()` produces for a callee whose receiver never resolved to a type. The two were asymmetric, so every edge built through `recordEdgeResolution` from such a call lost its `method_name` — 2468 of jedis's external calls.
- A receiver that is itself an expression no longer becomes a type name. `key(key).add(...)` and `e.getClass().getSimpleName()` had their source text adopted as the callee's class, producing identities such as `java.util.(key(key)).add#1` that name no class in any graph — 2693 of them when scanning a Redis client. Such calls are now recorded with no type anchor, which is what the resolution actually established. Graph edge count is unchanged.
- Object-lifecycle supporting calls are now scoped to calls made after the receiver was bound to the object. A variable reassigned mid-method holds a different object before and after, and ignoring that attributed the earlier object's calls to the later one: a TLS finding collected the plain socket's `setSoTimeout`, made before the connection was wrapped, and reported it as evidence of TLS.

- Crypto findings that no user-code path reaches no longer contribute entry points. The tracer already discarded such chains, but the exporter then synthesized a single-node chain from the containing function, and every function appearing in a chain became a `crypto_entry_points` member — so a dependency's dead crypto was published beside the code that actually runs, with nothing distinguishing them. Scanning a Redis client that never uses sharding no longer advertises jedis's sharding MD5 as an entry point. Library scans are unaffected: there a chainless finding means the function is a graph root, which for a library is its public API and its most valuable entry point.

- Java casts no longer strip the supporting calls off a crypto finding. A cast between a call and its variable declarator, or between a receiver and its identifier, hid the object the call acts on, so lifecycle derivation collected nothing: scanning a TLS client reported `SSLSocketFactory.getDefault()` with zero supporting calls, omitting the `createSocket(...)` wrap, the `setSSLParameters(...)` protocol and cipher-suite selection, and the `getSession()` handshake trigger. A cast receiver is now read two ways — the asserted type resolves the method, since the declared type may not carry it, while object identity resolves to the variable underneath — which also removes the fabricated `com.example.((SSLSocket) socket)` style callee the raw receiver text used to produce. (#245)

- Java methods declared in anonymous class bodies (`new Hashing() { ... }`) are now registered as functions, under javac's binary name for the type (`Owner$1`, `Owner$2`) and carrying the instantiated supertype in `OwnerBases` so dispatch expansion can link interface call sites to the override. The parser previously descended only into declared class and interface bodies, so a crypto call inside an anonymous class belonged to no function and its finding was exported with `unresolved_reason: "no_containing_function"` and no call chains — the shape jedis uses to publish its MD5 digest from an interface field.

- Java call chains no longer break at variables declared in `try`-with-resources, enhanced-`for`, or `catch` clauses. These forms bind a name without the `variable_declarator` wrapper the type collector required, so their receivers stayed untyped and every call on them resolved into the scanned file's own package (`com.example.jedis.set` instead of `redis.clients.jedis.Jedis.set`) — a callee present in no call graph. The edge was never created, no chain reached user code, and the tracer then dropped every chain for the finding, collapsing dependency call chains to the single function containing the crypto call. Multi-catch variables (`catch (IOException | SQLException e)`) stay deliberately unbound, since their static type is the least upper bound of the alternatives rather than any listed type.

- Java fluent-chain contract resolution no longer loses chain links when a varargs method is called with more literal arguments than its collapsed contract arity (e.g. `SslContextBuilder.protocols("TLSv1.3", "TLSv1.2")`): the chain pass retries the lookup at the contract's collapsed arity, keeps walking past unmodeled links instead of orphaning the remainder of the chain (including the terminal `build()`), and exported symbols and canonical signatures no longer leak raw multi-line receiver text from unresolved links. The fallback is gated on a new `varargs: true` contract-schema marker (populated for the Netty and OkHttp variadic entries), so an ordinary positional lower-arity overload can never absorb a call with more arguments and inherit a role that does not belong to it. The Java receiver-text fallback also excludes inline `// ...` and block `/* ... */` comments, so non-contracted fluent chains cannot leak comment text into exported symbols or canonical signatures either. (#195)

## [0.18.0] - 2026-08-10

### Added
- Opt-in mine-path wall-clock proof for `bcprov-jdk18on@1.84` (`make proof-bcprov-mine` / `CRYPTO_FINDER_BCPROV_MINE_PROOF=1`); documents the post-#214 recovery under a 10m budget (mining `JOB_TIMEOUT` is 30m). See [docs/BCPROV_MINE_PATH_PROOF.md](docs/BCPROV_MINE_PATH_PROOF.md). (#216)
- Mine-path fragment no-regression equivalence harness (`TestMinePathFragment_*`) locking annotations, supporting calls, and entry-point reachable IDs + chain depths. (#215)
- Python callgraph contracts now model the jwcrypto 1.5.8 JOSE key, signing, encryption, and token lifecycles. (#181)
- Java callgraph contracts now model the Netty 4.2 `SslContextBuilder` TLS builder lifecycle. (#183)
- Java callgraph contracts now model the Spring Security Crypto 7.1 password-encoder and byte/text encryptor lifecycles. (#182)
- Java callgraph contracts now model the Nimbus JOSE+JWT 10.0.2 JSON-serialization signing and encryption lifecycles. (#184)
- Java callgraph contracts now model Apache Commons Codec's hand-rolled BLAKE3 hash, keyed-hash, and KDF lifecycles. (#187)
- Java callgraph contracts now model jose4j's JWE key-management, content-encryption, and key-derivation lifecycles. (#188)
- Java callgraph contracts now model the Bouncy Castle bcpkix 1.84 certificate, CMS, PKCS#10, and OCSP builder lifecycles. (#185)
- Go callgraph contracts now model the standard library's rule-covered symmetric, public-key, KDF, MAC, digest, random, TLS, and X.509 cryptographic lifecycles. (#76)
- Go callgraph contracts now model the rule-covered `golang.org/x/crypto` hashing, cipher, KDF, key, certificate, and protocol lifecycles. (#77)
- Node callgraph builds now load embedded schema-v2 contract knowledge bases and select the Node contract type resolver. (#82)
- C callgraph contracts now model wolfSSL wolfCrypt rule APIs and their stateful setup, update, and key import/export lifecycles. (#91)
- JavaScript and TypeScript callgraph parsing now records mapped function return sources for direct values, calls, and constructors. (#81)
- C callgraph contracts now model the rule-covered Mbed TLS 3.6 LTS PKCS#7, LMS, public-key, TLS, and X.509 lifecycles. (#92)
- C++ callgraph builds now load embedded schema-v2 contract knowledge bases. (#95)
- C callgraph contracts now model libsodium 1.x high-level AEAD, authentication, hashing, password-hashing, KDF, key-exchange, box, stream, and signing lifecycles. (#145)
- C callgraph inference now models OpenSSL EVP cipher, digest, KDF, MAC, public-key, KEM, and signature APIs selected by the shipped C detection rules. (#90)
- C++ callgraph builds now populate namespace-qualified return sources and select the C++ contract type resolver. (#94)
- C callgraph builds now load embedded schema-v2 contract knowledge bases. (#89)
- C callgraph builds now select the C contract type resolver; pointer-returning functions can use contract inference when C knowledge bases are embedded. (#88)
- C++ callgraph parsing now recognizes C++ source and header files, include paths, namespace-qualified and receiver calls, assignment targets, and 1-based half-open call columns. (#68)
- Go callgraph contracts now model the legacy `github.com/golang-fips/openssl/v2` API's symmetric, KDF, public-key, and post-quantum cryptographic lifecycles. (#127)
- Graph-fragment exports now carry complete canonical target signatures and hierarchy-proven compatible callable signatures, allowing interface-typed dependency calls to join concrete crypto entry points without fabricating call edges. (#136)
- Java callgraph contracts now model the version-pinned Nimbus JOSE JWE and Spring Security Crypto lifecycles, including factory, operation, output, hierarchy, and key-size parameter-role semantics. (#137)
- Java callgraph lifecycle contracts and public exports now cover Bouncy Castle OpenPGP builders, Tink AEAD operations, and Apache Santuario XMLCipher factories and finalization with applicable operation links and canonical signatures. (#138)
- Rust callgraph inference now recognizes RustCrypto `chacha20poly1305` 0.11 factories and AEAD operations, including ChaCha20-Poly1305 and XChaCha20-Poly1305 detached and in-place calls. (#125)
- Rust callgraph inference now models `ring` 0.17 AEAD, digest, HMAC, HKDF, key-agreement, and signature lifecycles. (#70)
- Rust callgraph builds now load schema-v2 contract knowledge bases and select the Rust contract type resolver. (#69)
- Go callgraph builds now load schema-v2 contract knowledge bases and select the Go contract type resolver. (#75)
- Python callgraph inference now covers synchronous and asynchronous Azure Key Vault Secrets client construction and secret set, get, deleted-secret, backup, and restore results.
- Callgraph schema `6.6` adds deterministic `forward_calls.ambiguous_calls` groups for fail-closed interface dispatch, including completeness state, stable group/candidate IDs, complete callable identities, and preserved call-site argument provenance without promoting candidates to resolved edges. (#122)
- C callgraph parsing now extracts include paths, function declarations, call sites, assignment targets, and 1-based half-open call columns for reachability analysis. (#67)
- JavaScript and TypeScript callgraph parsing and CLI ecosystem routing now cover ES module and CommonJS imports, imported/direct calls, lifecycle receiver and assignment fields, fluent-chain IDs, and source columns. (#66)
- **Method-role and parameter-role classification** (`method_role`, `role_provenance`, `parameter_roles` — callgraph schema `6.3` → `6.4`): contracts now support `role: operation` (alongside the existing `factory`/`config`/`output`, now enum-validated at load time) and a per-parameter `parameters:` sub-schema (`operation-determining`/`metadata-contributing`/`none`, with `contributes: {property, derivation}` for `argument_value`/`argument_bit_length`/`argument_type`). Structural (call-edge-derived) supporting calls now carry a KB-derived `category` too, not just definition-based ones. See `internal/callgraph/contracts/`, `internal/scan/export.go`, `internal/scan/fragment_export.go`, `pkg/graphfrag/stitch.go`, `pkg/graphfrag/callgraph_export.go`. (#108)
- `pkg/graphfrag`: **forward call-chain closure** (`StitchOptions{ForwardClosure, MaxForwardDepth, MaxForwardNodesPerAnchor, MaxForwardEdgesPerAnchor}`): per-finding-anchor forward reachability graph (memoized per distinct anchor) projected as the `forward_calls` block on each `finding_graph` — what the matched method transitively calls, with per-call-site `entry_call` argument data-flow (resolved values). Callgraph schema `6.2` → `6.3`; the field is additive/optional and absent (byte-identical reachability payload) when the option is off. (#107)
- **`pkg/paramcondition`**: parses rule `parameterCondition` predicates (`param[<index|name>] <op> <value>`, ops `==`/`~=`/`:type==`/`:type~=`) into a structured, validated `parameter_conditions` field on finding assets — consumers can mechanically select the right value-variant asset (e.g. `AESEngine.init(true)` → `operation: encrypt`) instead of re-deriving rule logic. Findings/interim schema `1.3` → `1.4`; the flat `parameterCondition` string is retained verbatim in `metadata` for existing consumers. Malformed predicates fail fast at rule load, naming the rule id and raw string. (#106)

### Changed
- Callgraph exports now resolve a caller's static selector through simple wrapper parameters and helper return values while preserving conflicting candidates as unresolved. (#135)
- **Operation contract methods are now supporting-call-only** (callgraph schema `6.4` → `6.5`, graph-fragment schema `1.7` → `1.8`): `role: operation` contract methods are exported as categorized `supporting_calls` referenced by `supporting_call_ids`, including interface-authored contracts resolved to concrete implementations, and are no longer synthesized as operation-only `crypto_entry_points` in live, fragment, or stitched exports. (#116)
- perf: large JSON report/export paths stream to disk instead of buffering the full encoded payload; callgraph finding-graph building streams too, with a compact graph-fragment internal-edge encoding. Benchmark (bcprov 1.70, both exports): 129 s elapsed, ~3.7 GB peak RSS. (#110)
- perf: callgraph source parsing parallelized across directories (`ParserCloner`, implemented by all four language parsers with a serial fallback); dispatch expansion memoized per callee target; `EdgeResolutionsByPair` mirror map dropped. Combined benchmark (bc-java core+prov, 3,104 files): build+dump 144 s → 13.3 s, peak RSS ~13 GB → ~1.07 GB. (#111)
- `--scan-dependencies` now prunes dependency callgraph inputs to packages provably on a user-to-crypto dependency path (resolver-graph proof), falling back conservatively when the graph is missing or incomplete; Maven dependency graph metadata populated best-effort via a bounded `dependency:tree` call. (#110)
- Scanner failure messages now explain documented semgrep/opengrep exit codes (`opengrep execution failed with exit code 7 (rule configuration contains no valid rules)`) and attach a sanitized stderr tail (ANSI-stripped, single line, capped on UTF-8 rune boundaries) to logs and error details; the failure debug log records rule configs + target instead of dumping the full command line. (#112)

### Fixed
- Mine-path `--export-graph-fragment` no longer precomputes full per-asset call-site-expanded finding graphs to build `crypto_entry_points`. Entry-point reachability uses memoized structural reverse traceback (function identity + depth); supporting-call derivation runs once per asset and is reused for annotations and entry-point linkage. Export quantity/quality is preserved — call-site expansion remains on `--export-callgraph` / finding-graph export only. Dense libraries such as `bcprov-jdk18on@1.84` complete the mine path in single-digit minutes instead of timing out at 30m. (#214)
- Parameter provenance resolution no longer scans every function's call list per hop; it uses a once-built reverse-call index (from `Calls` + `Callers`). This removes a multi-minute O(V·calls) hotspot on dense libraries (e.g. BouncyCastle) during conditioned finding materialization and chain `entry_call` export. (#214)
- Java selector findings now preserve per-call-site wrapper values, resolve simple switch-return helpers, and materialize the applicable rule-owned algorithm metadata without guessing dynamic branches. (#135)
- C++ callgraph contracts now match namespace-qualified library calls independently of the scanned project path and resolve simple typed receiver calls without overriding project-local declarations. (#163)
- C callgraph contracts now match global library symbols independently of the scanned project's package path while preserving exact project-qualified matches. (#156)
- C callgraph pointer-return inference now propagates through in-project wrapper functions while preserving arity-qualified contract lookup. (#153)
- Rust callgraph contracts now resolve associated functions using the canonical Rust callable identity, enabling inferred return types from embedded contracts. (#74)
- Nested-call findings now attribute matched operations to the tightest source invocation and preserve external constructor arity and parameter types from source provenance. (#134)
- Supporting-call catalogs now preserve every callable overload deterministically instead of selecting one by traversal order. (#131)
- Stitched graph-fragment callgraph exports now retain parameter roles on supporting calls. (#130)
- Concurrent scans sharing the default rules cache no longer expose partial metadata or lose in-flight filtered rule files when another process refreshes the cache. (#128)
- Rule files with zero rules (`rules: []`) are excluded from language filtering — previously treated as "unknown language", they always survived the filter and could become the sole config passed to opengrep, which exits with code 7 on an empty ruleset and hard-failed the whole scan. (#112)
- `role: operation` contract methods declared on an interface/abstract type now resolve through concrete implementors via the contract hierarchy (e.g. `AESEngine.processBlock` synthesizes an operation entry via the `BlockCipher.processBlock` contract) — closes the concrete-body-only gap flagged in #108. (#109)
- Constructors are excluded from abstract-class dispatch expansion — `new Foo()` with a missing exact declaration was fanned out to every same-arity constructor in the namespace, fabricating edges that polluted `Callers`, exported call chains, and `crypto_entry_points` (92% of all edge resolutions on the bcprov corpus). Also the main perf win behind the #111 numbers. (#111)
- Exported JSON no longer HTML-escapes special characters. (#110)

## [0.13.4] - 2026-07-03


### Changed
- perf: fixed mining-path hotspots exposed by dispatch fan-out on large libraries — indexed the O(N²)-shaped lookups in `resolveParameterPassthroughDispatch` (bcprov-jdk15on 1.70 callgraph build: 900 s+ timeout → 25 s) and `findCallForCalleeAtLine` now uses a per-caller `(name, arity, line)` index instead of re-scanning per exported edge (full `--export-graph-fragment` mining run: 30 min+ timeout → 153 s, 4.1 GB peak RSS). (#59)

## [0.13.3] - 2026-07-02

### Added
- `pkg/graphfrag`: receiver-provenance disambiguation for multi-implementor dispatch — per-caller "bypass" edges synthesized for shared ambiguous call sites (e.g. `HashBuilder.with(HashingFunction)` with 7 concrete implementors), resolving the concrete receiver via constructor/declared-return/KB-contract inference so those chains survive serving-path stitching instead of being fail-closed suppressed. (#58)

### Changed
- Graph-fragment schema `1.5` → `1.6`: optional `resolved_receiver_type` on internal edges and external calls (additive, backward compatible). (#58)

## [0.13.2] - 2026-07-02

### Fixed
- Unqualified `this`-calls inside an abstract class whose target overload only exists in a subclass now fan out to concrete implementations (`expandAbstractClassDispatch`) — fixes previously-broken chains such as password4j's `HashBuilder.withPBKDF2 → ... → PBKDF2Function.internalHash`. (#57)
- Finding-to-function attribution now deterministically picks the tightest enclosing span (tie-broken by function key) instead of an unordered map's first match — eliminates flaky misattribution to a wide synthetic `<clinit>` span (~40% of runs). (#57)

## [0.13.1] - 2026-07-02

### Added
- When ≥2 distinct `cryptoFunction` values are aggregated for one component, CBOM output emits the full `cryptoFunctions` enum array (deduped) plus the joined raw set in `scanoss:cryptoFunction`. (#54)

### Fixed
- Mining now synthesizes every rule-declared operation sharing one entry-point `api` (e.g. `AESEngine.init` encrypt/decrypt selected by a boolean argument) instead of first-declaration-wins, which silently dropped the other variants. (#54)

## [0.13.0] - 2026-06-19

### Fixed
- When a rule-templated `algorithmName` metavariable (e.g. `ECDSA-$curve`, `Argon2$variant`) is unbound at a library-definition mining site, the synthesized entry point falls back to `algorithmFamily` instead of dropping the name entirely; other unresolved non-name metadata fields are still stripped. (#48)

## [0.12.1] - 2026-06-17

### Fixed
- Ruleset filter cache no longer re-ingests previously materialized rules, which caused unbounded cache/directory growth across scans. (#47)

### Added
- Automatic cleanup of stale materialized-rule temp dirs with a 2-hour retention policy (reclaims disk from SIGKILLed mining jobs). (#47)

## [0.12.0] - 2026-06-17

### Added
- Python callgraph contracts for argon2-cffi, bcrypt, passlib, and PyNaCl; contract-based supporting-call derivation classifies methods by lifecycle role. (#46)

### Fixed
- DRBG handling no longer over-suppresses synthesized findings; unresolved metadata variables removed from synthesized crypto findings. (#46)

## [0.11.0] - 2026-06-16

### Added
- Python `.pyi` stub file parsing in call graphs (stub takes precedence where both stub and implementation exist). (#45)
- Same-named functions across different Python modules preserved via module aliasing (fixes sibling-module name collisions). (#45)

### Changed
- Improved Python package/root-module detection. (#45)

## [0.10.0] - 2026-06-11

### Added
- **Python callgraph parity with Java**: per-ecosystem KB loading (was hardcoded to Java), `ReceiverVar`/`AssignedVar`/`ChainID` populated for object-lifecycle supporting calls, contract-driven return-type propagation, arity-tolerant KB lookup (Java stays exact-arity), from-import FQN resolution, Python-specific entry-point synthesis gate, subclass/MRO dispatch, `Cryptodome.*` namespace alias. (#44)
- Tier-0 Python contracts and rules: pyca/cryptography, pycryptodome, pycryptodomex, paramiko, PyNaCl, bcrypt, PyJWT, argon2-cffi. (#44)

### Changed
- pip dependency resolver prefers `VIRTUAL_ENV`/project-local venv over the ambient interpreter. (#44)

## [0.9.4] - 2026-06-09

### Changed
- Contract-based method-role matching walks the contract hierarchy: a role-tagged method attaches when its receiver is the terminal type **or** any transitive supertype (previously exact receiver only), so inherited methods (e.g. `GeneralDigest.update` inherited by `SHA256Digest`) surface as supporting calls. (#43)

### Added
- `GeneralDigest.update` role contract plus digest inheritance edges (`SHA256Digest→GeneralDigest`, `SHA3Digest→KeccakDigest`) so SHA-1/SHA-2/SHA-3 families surface inherited lifecycle calls. (#43)

## [0.9.3] - 2026-06-09

### Added
- Google Tink Java callgraph contract: `KeyTemplates.get(...)` → `KeysetHandle.generateNew` → `getPrimitive` (argument-conditional on `Aead`/`Mac`/`PublicKeySign`/`PublicKeyVerify`, arity-1 and arity-2 forms) → terminal crypto op. BouncyCastle and password4j Java contracts added alongside. (#42)
- Library-level crypto entry points synthesized from rules and surfaced in scan reports; contract-derived supporting crypto calls included in findings. (#42)

### Changed
- Scanner disables external semgrepignore handling so crypto-finder's own skip rules remain the single source of truth. (#42)

## [0.9.2] - 2026-06-08

### Fixed
- Graph-fragment served/stitched output relativizes function `file_path` the same way the live callgraph export does — previously leaked absolute scan-workspace paths into served responses; `equiv.Compare` now enforces the parity.
- Instance-field initializer crypto (not just `static` fields) attributed to the synthetic `<clinit>` entry point — previously such findings had no containing function and surfaced as a blank, reachable-but-empty call-chain frame.

## [0.9.1] - 2026-06-08

### Added
- Synthetic `<clinit>` (class-init) function emitted per class with a `static {}` block or initialized field declarations — crypto findings in static initializers/OID tables get a real, in-degree-0 (class-load entry point) containing function instead of a blank frame. Real methods/constructors still win via tightest-span attribution. (#41)

## [0.9.0] - 2026-06-08

### Changed
- **Reachability revamp**: supporting calls (setup/lifecycle calls around a crypto object, e.g. `digest.update`/`doFinal`) are now derived structurally from the call graph via object identity (`ReceiverVar`/`AssignedVar`/`ChainID`) instead of per-call semgrep rules; the non-CycloneDX `supporting-call` assetType and `supportingCall: "true"` sentinel are gone. (#40)
- Reachability no longer depends on `metadata.api` (now informational CBOM metadata only): `matched_operation.kind` is classified from the matched source text, and the crypto call is located by position (match columns ∩ call-node columns, fluent-chain-root tie-break, line-only fallback). (#40)

### Added
- Callgraph schema `6.2` / graph-fragment schema `1.5`: `supporting_calls`, `crypto_entry_points`, `graph_algo_version` exposed end-to-end. (#40)

## [0.8.0] - 2026-06-04

### Added
- **`crypto-finder annotate --import-fragment <fragment.json> --source <dir>`**: re-annotate a component against its **cached structural graph fragment without rebuilding the callgraph**. Runs only crypto detection over the source and maps each finding onto the imported graph (`Fragment.ContainingFunction`), emitting fresh `crypto_annotations`. For a large library this turns a rules-driven re-annotation from a full scan (~20 min on bcprov) into detection-only (~60 s); the annotations are byte-identical to a full `--export-graph-fragment` for unchanged rules. (#39)
- **`graph_algo_version`** (`GraphAlgoVersion`, stamped into `scan_metadata`): the callgraph-construction algorithm version, independent of the binary version (`tool_version`) and wire schema (`schema_version`). Consumers cache the structural graph keyed on it, so a routine binary release no longer invalidates the cache — only a graph-affecting change does. `Function` now carries `EndLine`. (#39)
- `pkg/graphfrag`: entry-point-rooted stitch option (`StitchWithOptions` / `StitchOptions{EntryRootedOnly}`) — roots traces only at in-degree-0 functions in the dependency closure, preserving the reachable-finding set while drastically reducing roots for large libraries (serving latency). Default `Stitch` behaviour is unchanged. (#39)

### Removed
- `pkg/stitch` (the concat-merge stitcher) — superseded by `pkg/graphfrag`'s true cross-component synthesis. It assumed call chains never span component boundaries, which is false for real dependency trees; it had no remaining in-repo or downstream consumers. (#39)

## [0.7.0] - 2026-06-02

### Added
- Graph-fragment export bumped to **`graph-fragment-1.2`**: edges now carry the per-call data-flow (`entry_call` with `parameters`/`source_nodes`) and crypto annotations carry the full asset metadata (`crypto_call`, `oid`, `metadata`, `source`) — making a fragment self-contained enough to reconstruct the schema-5.x callgraph.
- `pkg/graphfrag`: `Result.ToCallgraphExport()` renders a stitched result into a schema-5.x callgraph **equivalent to a live `--scan-dependencies --export-callgraph` run** (rich spanning chains, `entry_point_index`, dep-prefixed `finding_id`s), resolution-corrected (over-broad dispatch suppressed). `CallFrame` enriched with function identity + edge `entry_call`.
- `pkg/graphfrag/equiv`: semantic diff tool for asserting a stitched callgraph equals the live one minus resolution-suppressed chains (the e2e equivalence gate).
- `pkg/graphfrag`: `ToFindingsEnvelope(root, deps, fragments, meta)` reconstructs the findings.json **v1.3 envelope** (every crypto asset in the dependency closure, with `match`/`oid`/`source`/`metadata`/lines) from stored fragments — the asset-metadata companion to `ToCallgraphExport`. finding_ids are computed identically (dep-prefixed `module@version/path` for transitive findings), so a serving layer can join assets to call chains by finding_id without a live `--scan-dependencies` run. `CryptoOperation` now carries `EndLine` and `Match` (previously dropped on ingest).

### Fixed
- Java call resolution: methods invoked on an **inline constructor or constructor-rooted fluent chain** — `new X().setProvider("BC").method(...)` — now resolve to the constructor type `X` (canonical callee key `pkg.(X).method#arity`) instead of leaking the raw source expression into the callee key. Previously these edges were unresolvable, so in the graph-fragment stitch they dangled and any crypto sink reachable only through them (e.g. `JcaX509CertificateConverter.getCertificate`, `JceOpenSSLPKCS8DecryptorProviderBuilder.build` → `CipherFactory.createCipher` → `AESEngine.newInstance`) was lost. Only chains rooted at `new X()` are resolved (the builder/fluent assumption that intermediate calls return the builder); variable- and static-rooted chains are unchanged, so no false edges are introduced. Surfaced by the graph-fragment ≡ live e2e equivalence gate on a real BouncyCastle project.

## [0.6.0] - 2026-06-01

### Added
- `pkg/graphfrag`: new public package owning the reusable graph-fragment model, the wire schema (`GraphFragmentExport`), `DecodeFragment`, and a tiered fail-closed stitcher that composes per-component fragments into transitive crypto-reachability chains. Downstream services consume this one contract instead of reimplementing schema/merge logic (mirrors `pkg/stitch`).
- Call-graph edge **resolution classification**: each caller→callee edge is now tagged `exact`, `interface_dispatch`, or `name_only` at build time (`CallGraph.EdgeResolutions`), distinguishing exact typed calls from over-broad name+arity dispatch guesses (interface-dispatch expansion, fluent fallback).
- `--exclude` flag for user-supplied skip patterns on top of the built-in defaults. (#36)

### Changed
- Graph-fragment export schema bumped to `graph-fragment-1.1`: `internal_edges[]` and `external_calls[]` now carry `resolution`, `declared_type`, `method_name`, and `arity`. The fields are additive (1.0 fragments decode as unresolved/untrusted). See [docs/OUTPUT_FORMATS.md](docs/OUTPUT_FORMATS.md#graph-fragment-export).

## [0.5.0] - 2026-05-27

### Added
- `cryptoFunction` and `materialSize` CBOM metadata mappers. (#35)

### Changed
- Rulesets are loaded from a single directory containing multiple rule files instead of one file per invocation. (#35)

## [0.4.3] - 2026-05-22

### Fixed
- CLI pre-detects languages before configuring the scan and surfaces the underlying error cause on scan failures instead of a generic message. (#32)

## [0.4.2] - 2026-05-12

### Fixed
- `Dockerfile.deps` image user permissions in release builds.

## [0.4.1] - 2026-05-11

### Changed
- Release builds now run through `ghcr.io/goreleaser/goreleaser-cross:1.25.0` with per-target CGO toolchains so GoReleaser can build the tree-sitter-backed binaries for Linux, macOS, and Windows reliably

## [0.4.0] - 2026-05-11
### Added
- Postgres backend for the findings cache, selectable via `SCANOSS_FINDINGS_CACHE_BACKEND=postgres`, with `SCANOSS_FINDINGS_CACHE_DSN` and `SCANOSS_FINDINGS_CACHE_TABLE` (see `docs/CONFIGURATION.md`)
- Gradle support for Java dependency scanning, including structured error output
- Ruleset manifest stamping (version + checksum) on every scan, exposed in the `rules` field of the interim report for downstream auditing
- Multi-ecosystem repository handling (e.g., Java + Python sources scanned together)
- `name` field on CycloneDX evidence output entries (#26, #27)
- Java callgraph improvements:
  - Extensible multi-library knowledge base infrastructure (`internal/callgraph/contracts/`)
  - Built-in JCA/JCE inferred-types knowledge base
  - In-method field and variable assignment tracing for inferred return propagation
  - Generic type resolution
  - Initial reflection and interface dispatch support
  - Entrypoint index in callgraph export
  - `canonical_signature`, `return_type`, `parameter_types`, `visibility`, and `owner_visibility` fields on call nodes

### Changed
- Reshaped call chain schema for cross-library compatibility
- Refactored Maven source fallback worker into composable helpers
- Pinned `golangci-lint` via Makefile (`make lint-install` / `make lint`) in CI, replacing `golangci-lint-action`
- Cache file-lock acquisition and release now log file-descriptor and unlock failures explicitly

### Fixed
- `Dockerfile.deps` environment paths
- Gradle dependency resolution: pass `--no-parallel` to avoid intermittent build failures
- Java mining stability: resolver edge cases and missing-source fallback

## [0.3.0] - 2026-02-23
### Added
- Dependency scanning: detect cryptographic usage in third-party dependencies with call chain tracing
  - Go support via `go list` and `go mod graph`
  - Java support via Maven dependency resolution
  - Python support via pip with isolated virtualenv
  - Rust support via `cargo metadata`
- `--scan-dependencies` CLI flag to enable dependency scanning
- `--export-callgraph` flag for debugging call graph output
- Java source code parser using tree-sitter
- Python source code parser using tree-sitter
- Rust source code parser using tree-sitter
- `Dockerfile.deps` / `latest-deps` Docker image with all language toolchains for dependency scanning
- Parallel dependency scanning across multiple dependencies
- Support for multiple call chains per cryptographic finding
- Dependency scanning documentation (`docs/DEPENDENCY_SCANNING.md`)

### Fixed
- Docker build compatibility with Go 1.25 and go-tree-sitter (CGO linking)

## [0.2.4] - 2026-02-11
### Added
- Add OID mapping for LMS/HSS hash-based signature algorithm (RFC 8554 / RFC 8708)

## [0.2.3] - 2026-02-09
### Removed
- Remove `timestamp_utc` from JSON output

## [0.2.2] - 2026-02-06
### Added
- Add OID mappings for post-quantum algorithms: ML-DSA (FIPS 204), ML-KEM (FIPS 203), and SLH-DSA (FIPS 205) with all parameter set variants
- Add OID mappings for classic algorithms: MD5, MD4, PBKDF2, scrypt, X25519, X448, Ed25519, Ed448, DH, ECDH, SM2, SM3, RC4, RSA-OAEP, and HMAC family
- Add `--interfile` flag for cross-file analysis support when using Semgrep Pro (`--scanner semgrep --interfile`)

## [0.2.1] - 2026-02-03
### Changed
- Improved deterministic output by sorting findings by file path and cryptographic assets by line number in interim format
- Enhanced CycloneDX CBOM output consistency by sorting components alphabetically by name and occurrences by file path and line number
- Ensured identical code scans always produce byte-for-byte identical JSON output regardless of internal processing order

## [0.2.0] - 2026-01-29
### Added
- Add OID enrichment with proper mappings

## [0.1.5] - 2026-01-28
### Fixed
- Fix metavar resolution for numbered capture groups ($1, $2, etc.) from Semgrep regex patterns

## [0.1.4] - 2026-01-27
### Fixed
- Fix non-deterministic output in deduplicator by preserving asset insertion order
- Fix deduplicator incorrectly merging assets of different types (e.g., IV and algorithm) detected on the same line by including assetType in deduplication key

### Removed
- Remove unused `buildProperties` method from RelatedCryptoMapper (rule information is now properly handled via CycloneDX Evidence structure)

### Added
- Per-line deduplication of cryptographic findings to eliminate duplicate detections when multiple rules identify the same asset
- Support for multiple detection rules per cryptographic asset with new `rules` array field
- Interim report format v1.1 with enhanced data model for multi-rule assets
- Configuration flag for deduplication control

### Changed
- Interim report format version bumped from v1.0 to v1.1 (breaking change: `rule` field replaced with `rules` array)
- Data model updated to support multiple rules per asset in `internal/entities/interim.go`
- Aggregator logic enhanced to handle multi-rule assets in `internal/converter/aggregator.go`
- CycloneDX evidence format alignment improvements
- Updated `schemas/interim-report-schema.json` to reflect v1.1 format

## [0.1.3] - 2026-01-20
### Fixed
- Fix macOS signing secret mapping in release workflow to use correct GitHub organization secrets (MACOS_DEVELOPER_CERT and MACOS_DEVELOPER_CERT_PASSWORD)
- Fix macOS notarization configuration to reference correct build ID (crypto-finder instead of crypto-finder-archive)
- Fix Windows signing to only process .exe files, avoiding errors with metadata.json and other non-executable files
- Enable malware scanning for Windows code signing (required by SSL.com eSigner service)

## [0.1.2] - 2026-01-19
### Fixed
- Disable Sign Windows Binaries step when secrets are not available

## [0.1.1] - 2026-01-19
### Fixed
- Fix ./github/workflows/version-bump.yml workflow to use Github App Token instead of Personal Access Token

## [0.1.0] - 2026-01-13
### Added
- LICENSE file with GPL-2.0-only license text
- CONTRIBUTING.md with comprehensive contribution guidelines
- CODE_OF_CONDUCT.md with Contributor Covenant v2.1
- GPL-2.0-only license headers to all Go source files
- SPDX license identifiers in all source files

### Changed
- Updated README.md with explicit GPL-2.0-only license information
- Updated README.md Contributing section to reference CONTRIBUTING.md and CODE_OF_CONDUCT.md

[0.1.0]: https://github.com/scanoss/crypto-finder/releases/tag/v0.1.0
[0.1.1]: https://github.com/scanoss/crypto-finder/compare/v0.1.0...v0.1.1
[0.1.2]: https://github.com/scanoss/crypto-finder/compare/v0.1.1...v0.1.2
[0.1.3]: https://github.com/scanoss/crypto-finder/compare/v0.1.2...v0.1.3
[0.1.4]: https://github.com/scanoss/crypto-finder/compare/v0.1.3...v0.1.4
[0.1.5]: https://github.com/scanoss/crypto-finder/compare/v0.1.4...v0.1.5
[0.2.0]: https://github.com/scanoss/crypto-finder/compare/v0.1.5...v0.2.0
[0.2.1]: https://github.com/scanoss/crypto-finder/compare/v0.2.0...v0.2.1
[0.2.2]: https://github.com/scanoss/crypto-finder/compare/v0.2.1...v0.2.2
[0.2.3]: https://github.com/scanoss/crypto-finder/compare/v0.2.2...v0.2.3
[0.2.4]: https://github.com/scanoss/crypto-finder/compare/v0.2.3...v0.2.4
[0.3.0]: https://github.com/scanoss/crypto-finder/compare/v0.2.4...v0.3.0
[0.4.0]: https://github.com/scanoss/crypto-finder/compare/v0.3.0...v0.4.0
[0.4.1]: https://github.com/scanoss/crypto-finder/compare/v0.4.0...v0.4.1
[0.4.2]: https://github.com/scanoss/crypto-finder/compare/v0.4.1...v0.4.2
[0.4.3]: https://github.com/scanoss/crypto-finder/compare/v0.4.2...v0.4.3
[0.5.0]: https://github.com/scanoss/crypto-finder/compare/v0.4.3...v0.5.0
[0.6.0]: https://github.com/scanoss/crypto-finder/compare/v0.5.0...v0.6.0
[0.7.0]: https://github.com/scanoss/crypto-finder/compare/v0.6.0...v0.7.0
[0.8.0]: https://github.com/scanoss/crypto-finder/compare/v0.7.0...v0.8.0
[0.9.0]: https://github.com/scanoss/crypto-finder/compare/v0.8.0...v0.9.0
[0.9.1]: https://github.com/scanoss/crypto-finder/compare/v0.9.0...v0.9.1
[0.9.2]: https://github.com/scanoss/crypto-finder/compare/v0.9.1...v0.9.2
[0.9.3]: https://github.com/scanoss/crypto-finder/compare/v0.9.2...v0.9.3
[0.9.4]: https://github.com/scanoss/crypto-finder/compare/v0.9.3...v0.9.4
[0.10.0]: https://github.com/scanoss/crypto-finder/compare/v0.9.4...v0.10.0
[0.11.0]: https://github.com/scanoss/crypto-finder/compare/v0.10.0...v0.11.0
[0.12.0]: https://github.com/scanoss/crypto-finder/compare/v0.11.0...v0.12.0
[0.12.1]: https://github.com/scanoss/crypto-finder/compare/v0.12.0...v0.12.1
[0.13.0]: https://github.com/scanoss/crypto-finder/compare/v0.12.1...v0.13.0
[0.13.1]: https://github.com/scanoss/crypto-finder/compare/v0.13.0...v0.13.1
[0.13.2]: https://github.com/scanoss/crypto-finder/compare/v0.13.1...v0.13.2
[0.13.3]: https://github.com/scanoss/crypto-finder/compare/v0.13.2...v0.13.3
[0.13.4]: https://github.com/scanoss/crypto-finder/compare/v0.13.3...v0.13.4
[0.18.0]: https://github.com/scanoss/crypto-finder/compare/v0.17.0...v0.18.0
[0.19.0]: https://github.com/scanoss/crypto-finder/compare/v0.18.0...v0.19.0
[0.20.0]: https://github.com/scanoss/crypto-finder/compare/v0.19.0...v0.20.0
[0.21.0]: https://github.com/scanoss/crypto-finder/compare/v0.20.0...v0.21.0
[0.22.0]: https://github.com/scanoss/crypto-finder/compare/v0.21.0...v0.22.0
[0.23.0]: https://github.com/scanoss/crypto-finder/compare/v0.22.0...v0.23.0
[0.24.0]: https://github.com/scanoss/crypto-finder/compare/v0.23.0...v0.24.0
