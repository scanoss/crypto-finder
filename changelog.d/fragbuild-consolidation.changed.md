- Graph-fragment export now delegates structural graph construction and compact
  JSON streaming to `github.com/scanoss/reach/fragbuild`, bringing exported
  fragments in line with `reach` (`dead_if_uncalled` flags on uncalled
  application functions, `address_taken` external calls, C++ base supertypes,
  and compact JSON output).
