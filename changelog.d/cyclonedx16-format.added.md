- `scan`, `convert` and `cbom` take `--format cyclonedx16` to write a CycloneDX 1.6
  CBOM, for tools that do not read 1.7 yet. Data 1.6 has no place for (algorithm family,
  the `key-wrap` primitive, protocol types such as `dtls`) goes to `scanoss:` properties,
  with a warning. (#992, #999)
