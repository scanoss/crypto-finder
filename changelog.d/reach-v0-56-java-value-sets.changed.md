- Java graphs are now `graph-algo-44` (reach v0.56.0), and a Java crypto call
  whose algorithm argument is one of a finite set of strings is reported once
  per value: a getter whose field a subclass constructor passes up through
  `super(...)` from literals, an enum accessor on a receiver that may be any
  constant (`alg.getJcaName()`), or a string concatenation of such a set with
  literals (`"PBKDF2With" + prf.getName()`). Each value is checked against the
  rule's argument condition like a literal, so these calls now carry an
  algorithm name instead of only a generic entry. An argument the analysis
  cannot bound completely keeps the generic entry. Stored Java graphs under
  `graph-algo-43` are re-mined.
