- A finding whose rule states no key size now carries the size the call graph
  resolves for it: an algorithm in its `keyLength` metadata, a key the
  generator creates in `materialSize`. For example the 2048 of
  `kpg.initialize(2048)` on the generator `KeyPairGenerator.getInstance("RSA")`
  returns now reaches both the RSA algorithm and the key pair, so their
  classical status is assessed instead of `unassessed` with `key_bits` missing,
  and the CBOM key component is named and sized after it. The size is written
  only when every call that sets a size on that object resolves to the same
  constant, and only when the scan builds a call graph (`--export-callgraph`,
  `--export-graph-fragment` or `--scan-dependencies`).
