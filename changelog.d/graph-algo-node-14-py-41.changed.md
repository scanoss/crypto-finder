- Node graphs move to `graph-algo-node-14` and Python graphs to
  `graph-algo-py-41`: stored Node and Python graphs must be mined again. A
  Node relative import naming no file at the tree's root (`./crypto` with no
  `crypto.ts`) is no longer read as the `crypto` package. A Python call on a
  module-level object, through attributes of a call's result on the same line
  (`Client().chat.send()`), or on a field bound to a call chain's result is
  now typed.
