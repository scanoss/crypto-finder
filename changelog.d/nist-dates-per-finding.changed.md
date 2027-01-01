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
