- The Go packages `pkg/appreach`, `pkg/conditioned`, `pkg/pqc` and
  `pkg/schema` are deprecated. They moved to reach under MIT with the same
  exported API, and the paths here now only alias reach's packages. Import
  `github.com/scanoss/reach/cryptoreach` (was `pkg/appreach`),
  `github.com/scanoss/reach/cryptoreach/conditioned`,
  `github.com/scanoss/reach/cryptoreach/pqc` and
  `github.com/scanoss/reach/cryptoreach/schema` (reach v0.45.0 or later).
  The old paths will be removed in a later release. The CLI, its outputs and
  the interim report format do not change.
