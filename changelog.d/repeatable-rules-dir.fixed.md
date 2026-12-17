- `scan` and `annotate` accept `--rules-dir` more than once again and detect with every
  directory; a rule found in several is reported once. (#993)
- `scan` prints an invalid-argument error once; it used to repeat its own text.
