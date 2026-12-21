- C++ scans report the findings of the C rules again when the ruleset also has
  C++ rules. In C++-only projects, rule ids now carry the language prefix that
  mixed C/C++ scans already use, so their `finding_id` changes too; match
  findings across versions by `occurrence_key`. (#994)
