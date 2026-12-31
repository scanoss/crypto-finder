- Each frame of a Go call chain shows, in `conditions`, what the source checks
  before the call that leads on: `if`, `else`, `case`, `default` and an earlier
  exit, as written and with the line. The last frame shows those of the crypto
  call. An empty list means there is no condition; no list means the graph did
  not record them (another language, or a dependency whose stored graph is
  older). Conditions never drop a route or change a verdict.
- The default `--export-callgraph` schema is `6.19`
  (`schemas/callgraph-schema-6.19.json`), which adds `conditions`. The inlined
  schema stays `6.14`.
- Go graph fragments carry `go_guards` and the graph algorithm id is
  `graph-algo-go-24`: mine stored Go graphs again to get conditions on
  dependency frames. Older graphs keep working, without them.
