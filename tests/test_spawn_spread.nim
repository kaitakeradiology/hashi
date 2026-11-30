## `spawnTaskSpread` from a pool worker, with one task that blocks.
##
## A task a worker spawns with `spawnTask` lands on that worker's own queue,
## and the worker claims a burst of them at once and runs them in turn: one
## that blocks holds up the rest of the burst. `acceptLoop` spawns each
## connection with `spawnTaskSpread`, so a handler blocked on a database call
## holds up only the connections on its own worker. Here a burst of 30 is
## spawned from one worker, the first blocks for half a second, and most of
## the rest must finish before it does.
import std/[syncio, atomics]
import hashi/loop
import testkit

proc cAlarm(seconds: cuint): cuint {.importc: "alarm", header: "<unistd.h>".}
  ## The watchdog: a `runLoop` that never returns fails the run.
proc cUsleep(usec: cuint): cint {.importc: "usleep", header: "<unistd.h>".}

const
  Tasks = 30
  BlockUs = 500_000

var gDone: int          # accessed atomically: tasks finished
var gDoneAtRelease: int # accessed atomically: gDone when the blocker woke

proc blocker() {.passive.} =
  discard cUsleep(cuint(BlockUs))   # a sync handler waiting on I/O
  atomicStore(gDoneAtRelease, atomicLoad(gDone, moAcquire), moRelease)
  discard atomicFetchAdd(gDone, 1, moAcquireRelease)

proc quick() {.passive.} =
  discard atomicFetchAdd(gDone, 1, moAcquireRelease)

proc spawner() {.passive.} =
  ## Runs on a pool worker, as `acceptLoop` does.
  spawnTaskSpread blocker()
  var i = 1
  while i < Tasks:
    spawnTaskSpread quick()
    i = i + 1

proc stopper() {.passive.} =
  while atomicLoad(gDone, moAcquire) < Tasks:
    sleepMs(1)
  stopLoop()

discard cAlarm(60)
initLoop()
var workers = 0
{.cast(assumeSync).}:
  workers = workerCount   # read once, before any task runs

if workers < 2:
  echo "SKIP: one pool worker; nothing to spread across"
else:
  spawnTask spawner()
  spawnTask stopper()
  runLoop()

  section "a blocked task holds up only its own worker's queue"
  check atomicLoad(gDone, moAcquire) == Tasks, "all " & $Tasks & " tasks finished"
  let early = atomicLoad(gDoneAtRelease, moAcquire)
  check early >= Tasks div 2,
    $early & " of " & $(Tasks - 1) & " other tasks finished while one blocked (" &
    $workers & " workers)"
finish()
