## `beforeMiddlewareCount` and `asyncBeforeMiddlewareCount`: each counts only
## its own pre-dispatch chain.

import std/[syncio, opt]
import hashi
import testkit

proc syncPass(req: Request): Opt[Response] {.nimcall.} =
  result = none[Response]()

proc asyncPass(req: var Request): Opt[Response] {.passive.} =
  result = none[Response]()

section "pre-dispatch middleware counts"

check beforeMiddlewareCount() == 0, "no synchronous middleware at start"
check asyncBeforeMiddlewareCount() == 0, "no passive middleware at start"

addBeforeMiddleware(syncPass)
addBeforeMiddleware(syncPass)
check beforeMiddlewareCount() == 2, "two synchronous middleware are counted"
check asyncBeforeMiddlewareCount() == 0, "the passive count is unchanged"

addAsyncBeforeMiddleware(asyncPass)
check asyncBeforeMiddlewareCount() == 1, "one passive middleware is counted"
check beforeMiddlewareCount() == 2, "the synchronous count is unchanged"

setBeforeMiddleware(@[])
check beforeMiddlewareCount() == 0, "replacing the chain with none counts 0"
check asyncBeforeMiddlewareCount() == 1, "the passive chain is kept"

finish()
