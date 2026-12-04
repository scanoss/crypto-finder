- Breaking for custom cards: a DSL hand card (`match:`, `constant:`,
  `declaration:`, `store:`) on a Rust, C, C++ or JavaScript/TypeScript rule is
  now a `load cards` error that stops the scan, instead of a card that
  silently matched nothing. Published crypto-cards rulesets (v2.0.0, v2.0.1
  and `main`) hold no such card.
