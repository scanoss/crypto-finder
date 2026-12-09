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
