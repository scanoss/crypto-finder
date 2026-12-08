- Java graphs are now `graph-algo-45` (reach v0.57.0), and a Java crypto call
  whose algorithm argument is one of a finite set of strings is reported once
  per value: a getter whose field a subclass constructor passes up through
  `super(...)` from literals, including through overloaded constructors of the
  same arity, an enum accessor on a receiver that may be any constant
  (`alg.getJcaName()`), nested enums included, or a string concatenation of
  such a set with literals (`"PBKDF2With" + prf.getName()`). Each value is
  checked against the rule's argument condition like a literal, so these calls
  now carry an algorithm name instead of only a generic entry. The generic
  entry stays whenever a value of the set is not named by a rule, such as an
  enum constant that passes `null` (which never names an algorithm), or the
  analysis cannot bound the argument completely. Stored Java graphs under
  `graph-algo-43` are re-mined.
- The interim report now declares format `1.11` (reach v0.57.0). The optional
  field that version allows is not written yet, so reports are otherwise
  unchanged.
