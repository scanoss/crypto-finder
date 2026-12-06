- A Go module whose go.mod quotes its path, such as gopkg.in/yaml.v3
  (`module "gopkg.in/yaml.v3"`), or puts a comment after it, now gets keys
  with the unquoted path when scanned at its root. Before, keys carried the
  quotes (`"gopkg.in/yaml.v3".(*Decoder).Decode`), so vulnerability card
  targets and callers' imports, which spell `gopkg.in/yaml.v3.(*Decoder).Decode`,
  matched nothing in its graph. The same fix for modules nested below the
  scan root comes with the next reach link, which also moves the Go graph
  algorithm id to `graph-algo-go-18` so stored graphs of those modules are
  mined again.
