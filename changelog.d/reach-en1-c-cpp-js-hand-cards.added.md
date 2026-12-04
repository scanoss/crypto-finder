- A cards directory (`--cards-dir`, or a ruleset's `cards/`) may hand-card a C,
  C++ or JavaScript/TypeScript rule with a `c:`, `cpp:` or `javascript:`
  formula card. Version 1.0.5 refused such a card (`bad card <rule> ['c']`).
  A DSL hand card (`match:`, `constant:`, `declaration:`, `store:`) on a Rust,
  C, C++ or JavaScript/TypeScript rule is now a load error instead of a card
  that silently matched nothing.
