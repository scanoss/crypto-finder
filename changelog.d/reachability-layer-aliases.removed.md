- The deprecated Go packages `pkg/appreach`, `pkg/conditioned`, `pkg/pqc` and
  `pkg/schema` are removed. Import `github.com/scanoss/reach/cryptoreach`,
  `github.com/scanoss/reach/cryptoreach/conditioned`,
  `github.com/scanoss/reach/cryptoreach/pqc` and
  `github.com/scanoss/reach/cryptoreach/schema` instead; the exported API is
  the same. The CLI, its outputs and the interim report format do not change.
