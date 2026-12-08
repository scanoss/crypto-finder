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
