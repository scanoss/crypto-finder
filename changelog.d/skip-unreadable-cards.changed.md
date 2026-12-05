- A ruleset card crypto-finder cannot read (a card kind added after this
  release, a malformed card) no longer fails the whole language's scan: the
  card is skipped with one warning naming the rule, the card file and the
  reason, the rest of the language still scans, and the interim report counts
  the skipped cards in `rules.skipped_cards`. The interim report schema is now
  `1.10`. `cards verify` and `cards explain` stay strict.
- When the API reports, with a ruleset download, a `min_crypto_finder` above
  the running version, crypto-finder warns once per run that some cards are
  skipped and suggests upgrading.
