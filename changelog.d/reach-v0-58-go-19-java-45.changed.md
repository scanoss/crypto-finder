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
