- C++ scans report the findings of the C rules again when the ruleset also has
  C++ rules. Rule ids in C++-only projects now carry the language prefix
  (`cpp.`, `c.`), as they already did in mixed C/C++ projects. (#994)
