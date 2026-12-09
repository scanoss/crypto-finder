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
