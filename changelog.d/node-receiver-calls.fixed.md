- The JavaScript call graph now follows method calls on instances created
  through a shared namespace or stored in a field of a local factory result.
  Rebuild stored Node.js graphs with `graph-algo-node-23` to include these calls.
