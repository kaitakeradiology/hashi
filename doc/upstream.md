# Nimony issues found while building hashi

Each is worked around in the tree; the note says where. To report
upstream, with a reduced case, as time allows.

- **`std/ioring.listenTcp` is an IPv4 wildcard listener only.** `hashi/net`
  has an IPv4 and IPv6 listen on a chosen address, with structured errors.
- **A `.passive` proc value called straight off an object's field**
  (`xs[i].handler(ws)`, `x.handler(ws)`) miscompiles to a call with the
  wrong arity. It is copied to a local first in `hashi/http/server`.
- **A `Request` returned in a tuple from a `.passive` proc, or passed to one
  as a `var` parameter, was corrupt after the next suspension.** Not
  isolated to one of the two shapes, and not reproduced in a reduced case.
  The driver keeps the request on the connection record instead.
