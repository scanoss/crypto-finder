- `scan --scan-dependencies` on a target with several dependency ecosystems
  no longer drops every ecosystem's dependency findings when one ecosystem's
  application reachability request fails (an API answer of 429 or 502, for
  example): the ecosystems that succeeded keep their findings and the scan
  completes. The completed `dependencies` progress event lists the failed
  ecosystem in `ecosystems_skipped` with reason `resolution_failed` and its
  failure code in the new optional `error_code`, and the scan logs a warning.
  `ecosystems_skipped` is now always written, empty when no ecosystem failed.
  A scan in which every ecosystem that sent a request fails still fails
  with `dependency_resolution_failed`, even beside an ecosystem with no
  pinned dependencies, and a canceled or timed-out scan still stops
  at once.
