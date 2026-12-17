- `scan --format cyclonedx16` and `convert --format cyclonedx16` write a CycloneDX 1.6
  CBOM, for tools that do not read 1.7 yet. Data 1.6 has no place for (algorithm family,
  the `key-wrap` primitive, the `dtls` protocol type) is left out, with a warning. (#992)
