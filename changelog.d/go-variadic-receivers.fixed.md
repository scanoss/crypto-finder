- A Go route no longer stops at a call on an element of a variadic parameter
  (`for _, c := range codecs`, with `codecs ...Codec`), as in
  `gorilla/securecookie`. A finding behind such a call read `unreachable`.
