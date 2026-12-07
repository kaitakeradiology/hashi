# Nimony issues found while building hashi

Each is worked around in the tree; the note says where. To report
upstream, with a reduced case, as time allows.

- **`std/ioring.listenTcp` is an IPv4 wildcard listener only.** `hashi/net`
  has an IPv4 and IPv6 listen on a chosen address, with structured errors.
