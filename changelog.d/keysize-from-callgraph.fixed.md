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
