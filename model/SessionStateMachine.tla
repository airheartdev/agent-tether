---------------------------- MODULE SessionStateMachine ----------------------------
(***************************************************************************)
(* AgentTether opt-in session-mode transport state machine (S1, S3, S5,    *)
(* D7).                                                                    *)
(*                                                                         *)
(* Parties: the host (including per-request terminal state and host-only   *)
(* pause/resume with one outbox); the runner's event loop                  *)
(* (pause-unaware: active CLI turns, CleanTurnBoundary buffering, deferred *)
(* idle checks, and Codex steer RPC resolution); the CLI; a faulty-runner  *)
(* injector; the environment (authority loss, discrete clock advancing to  *)
(* granted lease expiry and ceiling deadlines, refusal grace, max-pause    *)
(* timeout). Two asynchronous FIFO channels connect host and runner.       *)
(*                                                                         *)
(* Key session-mode properties checked alongside transport safety:         *)
(* - S1: Long-lived session accepts host `message` frames in Open and ends *)
(*       cleanly only via `shutdown` -> `exited`; `stopped` is rejected.   *)
(*       `turn_idle` acknowledges a monotonic delivered message high-water *)
(*       mark bounded by messages sent, never firing prematurely while a   *)
(*       turn, steer RPC, or pending request is active, and never leaving  *)
(*       a buffered clean-boundary message permanently stranded.           *)
(* - S5 (Pause/Resume + Terminate): Host-only                              *)
(*       pause stops dispatching while already-dispatched callbacks        *)
(*       complete with their replies held; replies, new infer/tool         *)
(*       requests, messages and OnIdle notifications all wait in one       *)
(*       arrival-ordered outbox behind one pause gate. With the gate open, *)
(*       Resume authorizes and commits items one at a time by kind         *)
(*       priority (replies, then requests, then messages, then OnIdle,     *)
(*       skipping OnIdle while an OnIdle callback is active), in FIFO      *)
(*       arrival order within each kind. Each request id has one terminal  *)
(*       state (active -> replied | errored); first terminal event wins.   *)
(*       Heartbeats/renewals and runner frames keep being serviced while   *)
(*       paused. Max-pause timeout and Terminate end cleanly with          *)
(*       `shutdown`. No `cancel`/`cancelled` frames and no runner          *)
(*       `Cancelling` state exist.                                         *)
(* - Authorization slot (outbox authority checks run one at a time):       *)
(*       HostAuthorize picks the next outbox item by kind priority and     *)
(*       occupies the single slot `authz`; the item stays in the outbox,   *)
(*       in place, until HostDrainOutbox commits it.                       *)
(*       Pause withdraws a running check (stale): the slot stays occupied  *)
(*       until HostAuthDropped discards the result (a refusal ends the     *)
(*       session instead), so Pause/Resume cycles                          *)
(*       never stack checks, and a withdrawn authorization never commits.  *)
(*       Leaving Open empties the slot.                                    *)
(* - Opening renewal: when heartbeats were sent before the session opens,  *)
(*       the lease is renewed first (`openRenew`, chosen when `start` is   *)
(*       written, bounded by MaxRenewals and explored only when the        *)
(*       OpeningRenewal constant is TRUE); requests queue, nothing is      *)
(*       authorized or dispatched, and the next HostRenewLease is that     *)
(*       renewal, so no heartbeat renewal overlaps it.                     *)
(* - Always queue: with nothing queued and the gate open, the model     *)
(*       authorizes and acts in one step. The host instead queues every    *)
(*       emission and authorizes it through the slot. The AlwaysQueue      *)
(*       constant, when TRUE, shuts the direct path so that every request, *)
(*       reply, message and OnIdle goes through the slot and a Pause can   *)
(*       withdraw the first authorization of an otherwise idle outbox.     *)
(* - Phases: `hs` is sessionPhase in session.go one-to-one, except that    *)
(*       "Closing" is sessionClosing while ~shutdownSent (the shutdown     *)
(*       authority check is running) and sessionShutdownSent afterwards.   *)
(* - D7: Lease renewals update the granted `leaseExpiry` bounded by        *)
(*       `MaxLeaseWindow` and `MaxCeiling`. Elapsed granted deadlines fail *)
(*       the session independently of heartbeat cadence, and non-future    *)
(*       renewals are rejected immediately.                                *)
(* - S3/G3: Up to `MaxConcurrency` requests may be in flight concurrently; *)
(*       a single model reply may authorize multiple host tool calls;      *)
(*       authorizations commit atomically only on successful reply         *)
(*       delivery (never on failed write / Draining); each tool call runs  *)
(*       only if it consumes an outstanding delivered authorization.       *)
(*       A declared-tool argument mismatch while pending authorization(s)  *)
(*       exist retires at least one pending authorization without running  *)
(*       the tool and returns `request_error` up to `MaxToolMismatches`    *)
(*       times per session, escalating to fatal `refuse` thereafter; a     *)
(*       forged call with `authTools = 0` is always immediately fatal.     *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS MaxConcurrency, MaxModelCalls, MaxLeaseWindow, MaxCeiling, MaxRenewals, MaxMessages, MaxPauses, EnvFaults,
          OpeningRenewal, \* TRUE explores sessions that open with a lease renewal pending
          AlwaysQueue, \* TRUE sends every emission through the outbox and its authorization slot, as the host does
          MaxToolMismatches \* bounded recoverable declared-tool claim mismatches before fatal refuse

Slots == 1..MaxConcurrency
Min(a, b) == IF a <= b THEN a ELSE b
Max(a, b) == IF a >= b THEN a ELSE b
MinSet(S) == CHOOSE x \in S : \A y \in S : x <= y
MaxSet(S) == CHOOSE x \in S : \A y \in S : x >= y

VARIABLES
    hs, inFlight, reqState, shutdownSent, hLastIdleID, idleCbActive, graceCause, \* host transport state, per-request state, OnIdle & single teardown grace cause
    paused, pauses, outbox, msgDelivered, \* S5: host-only pause/resume single outbox & delivery count
    rs, rPending, rModelCalls, rTools, rIdles, \* runner transport state (pause-unaware)
    turnActive, pendingIdleCheck, pendingCompleted, cleanBuffered, \* runner turn-boundary state
    inFlightSteers, failedSteers, deferredTurnComplete, \* runner bounded multi-steer & fallback state
    rLastMsgID,                                \* runner delivered message high-water mark
    toHost, toRunner,                          \* asynchronous FIFO channels
    outcome, causes, cbErr, cbHist, lateFaults, \* result, retained callback errors & diagnostic late faults
    lease, grant, clock, leaseExpiry, renewals, \* authority, discrete clock & D7 granted expiry/renewals
    authTools, consumedTools, retiredTools,    \* G3: outstanding, consumed & retired delivered calls
    toolMismatchRefusals,                      \* G3: bounded recoverable declared-tool mismatch counter
    undeliveredAuth, sawMultiAuth,             \* G3: authorizations left in the ledger after a failed reply write (read from the ledger itself) & multi-call witness
    sawToolMismatch, sawToolMismatchFatal,     \* G3: reachability witnesses for bounded mismatch recovery & bound-exceeded fatal refusal
    actionPastExpiry, expiredDeadlineHit,      \* D7: past-expiry fault & elapsed-deadline witness
    msgSent,                                   \* S1: host messages accepted
    admitAuth, runnerFail,                     \* history: authority at admission; first runner failure
    cliOOMPost, recordedEnd,                   \* post-shutdown OOM; recorded CLI end reason
    faulty, bogusRead, bogusStates,            \* faulty-runner injection & detection
    forgedToolDispatched,                      \* G3 violation flag (must stay FALSE)
    refuseUnauth,                              \* refuse sent without authority (must stay FALSE)
    prematureIdle, prematureBoundaryRelease,   \* turn-boundary safety violation flags (must stay FALSE)
    idRegressed,                               \* message ID high-water regression flag (must stay FALSE)
    fallbackOrderBad,                          \* multi-steer fallback order violation flag (must stay FALSE)
    drainRead, obsFail,                        \* draining witness; last observed runner failure
    reqErrSeen, toolRan, forgedRefused,        \* reachability witnesses
    sawConcurrent, crossedShutdown,            \* reachability witnesses
    sawBoundaryReleased, sawSteerResolved,     \* turn-boundary & steer reachability witnesses
    sawMultiSteer, sawMixedSteerFallback,      \* multi-steer concurrency & mixed-outcome witnesses
    sawFailedFallbackFIFO,                     \* multi-failed steer FIFO fallback witness
    sawDeferredIdle,                           \* deferred idle-check reachability witness
    leaseCeilingHit,                           \* D7 ceiling reachability witness
    doubleTerminal, dispatchedWhilePaused, resumeOrderBad, idleUnauth, \* S5: pause/resume, idle auth & per-request safety flags
    sawHeldReply, sawHeldReplyReleased, sawQueuedReq, sawQueuedReqDispatched, \* S5: reachability witnesses
    sawQueuedMsg, sawQueuedMsgDelivered, sawRenewWhilePaused, sawPauseTimeout, sawTerminateWhilePaused, sawIdleAuth, \* S5: reachability witnesses
    undefined,                                 \* unhandled frame guard
    authz, openRenew,                          \* the single outbox authorization slot; opening lease renewal in flight
    badCommit, sawStaleDropped, sawOpenRenew   \* slot safety flag (must stay FALSE) & reachability witnesses

host      == <<hs, inFlight, reqState, shutdownSent, hLastIdleID, idleCbActive, graceCause>>
pauseVars == <<paused, pauses, outbox, msgDelivered>>
runner    == <<rs, rPending, rModelCalls, rTools, rIdles>>
turns     == <<turnActive, pendingIdleCheck, pendingCompleted, cleanBuffered, inFlightSteers, failedSteers, deferredTurnComplete, rLastMsgID>>
result    == <<outcome, causes, cbErr, cbHist, lateFaults>>
auth      == <<lease, grant, clock, leaseExpiry, renewals>>
calls     == <<authTools, consumedTools, retiredTools, toolMismatchRefusals, undeliveredAuth, sawMultiAuth, sawToolMismatch, sawToolMismatchFatal>>
steerObs  == <<fallbackOrderBad, sawSteerResolved, sawMultiSteer, sawMixedSteerFallback, sawFailedFallbackFIFO>>
pauseFlags == <<doubleTerminal, dispatchedWhilePaused, resumeOrderBad, idleUnauth>>
pauseObs  == <<pauseFlags, sawHeldReply, sawHeldReplyReleased, sawQueuedReq, sawQueuedReqDispatched, sawQueuedMsg, sawQueuedMsgDelivered, sawRenewWhilePaused, sawPauseTimeout, sawTerminateWhilePaused, sawIdleAuth>>
hist      == <<actionPastExpiry, expiredDeadlineHit, msgSent, admitAuth, runnerFail, cliOOMPost,
               recordedEnd, faulty, bogusRead, bogusStates, forgedToolDispatched, refuseUnauth,
               prematureIdle, prematureBoundaryRelease, idRegressed,
               drainRead, obsFail, reqErrSeen, toolRan, forgedRefused,
               sawConcurrent, crossedShutdown, sawBoundaryReleased, steerObs,
               sawDeferredIdle, leaseCeilingHit, pauseObs, undefined>>
slotVars  == <<authz, openRenew, badCommit, sawStaleDropped, sawOpenRenew>>
base      == <<host, pauseVars, runner, turns, toHost, toRunner, result, auth, calls, hist>>
vars      == <<base, slotVars>>

EmptySlots == [s \in Slots |-> "none"]
ActiveSlots(m) == {s \in Slots : m[s] \in {"infer", "tool"}}
AllInFlightSlots(m) == ActiveSlots(m)
FreeSlots(m) == {s \in Slots : m[s] = "none"}
InferSlots(m) == {s \in Slots : m[s] = "infer"}

OutItem(k, s, sub) == [kind |-> k, slot |-> s, sub |-> sub]
OutKindRank(k) ==
    IF k = "reply" THEN 1
    ELSE IF k = "req" THEN 2
    ELSE IF k = "msg" THEN 3
    ELSE 4
EligibleOutboxIdxs == {i \in 1..Len(outbox) : ~(outbox[i].kind = "idle" /\ idleCbActive)}
OutboxPrecedes(i, j) ==
    \/ OutKindRank(outbox[i].kind) < OutKindRank(outbox[j].kind)
    \/ (OutKindRank(outbox[i].kind) = OutKindRank(outbox[j].kind) /\ i < j)
NextOutboxIdx ==
    CHOOSE i \in EligibleOutboxIdxs :
        \A j \in EligibleOutboxIdxs : i = j \/ OutboxPrecedes(i, j)
OutboxSlots == {outbox[i].slot : i \in {j \in 1..Len(outbox) : outbox[j].kind \in {"reply", "req"}}}
OutboxMsgs == {i \in 1..Len(outbox) : outbox[i].kind = "msg"}
BusySlots == ActiveSlots(inFlight) \cup OutboxSlots

\* The authorization slot. `epoch` is the pause count when the check started
\* and `ordered` records that the pick respected kind priority.
NoAuthz == [busy |-> FALSE, stale |-> FALSE, item |-> OutItem("none", 0, "none"), epoch |-> 0, ordered |-> TRUE]
ItemQueued(q, it) == \E i \in 1..Len(q) : q[i] = it
AuthzIdx == MinSet({i \in 1..Len(outbox) : outbox[i] = authz.item})
\* Nothing is written or dispatched directly while anything waits behind the gate.
GateShut == paused \/ outbox # <<>> \/ openRenew \/ AlwaysQueue
\* An authorization commits only if it was not withdrawn and the gate is open.
CommitAllowed == ~paused /\ authz.busy /\ ~authz.stale

Frame(t, s, r) == [type |-> t, slot |-> s, reason |-> r, ev |-> TRUE, bogus |-> FALSE]
Bogus(t, s, r, e) == [type |-> t, slot |-> s, reason |-> r, ev |-> e, bogus |-> TRUE]

StartReasons == {"start", "sandbox"}
EndReasons == {"cli_exit", "oom"}
AnytimeReasons == {"listener", "concurrency", "protocol"} \cup EndReasons

\* "DrainStarting" drains before the runner's first frame, so a failed start may
\* still arrive. Nothing the runner sends is accepted before the start frame.
Drains == {"Draining", "DrainStarting"}
Teardown == {"Closing", "RefusalPending"} \cup Drains
Readable == {"Start", "Starting", "Open"} \cup Teardown
\* A refusal ends the session, also after its refuse frame failed to be written.
Refusing == hs = "RefusalPending" \/ (hs \in Drains /\ graceCause = "refusal")

AuthValid == lease /\ grant /\ clock < leaseExpiry /\ clock < MaxCeiling

Init ==
    /\ hs = "Start" /\ inFlight = EmptySlots /\ reqState = EmptySlots /\ shutdownSent = FALSE /\ hLastIdleID = 0 /\ idleCbActive = FALSE /\ graceCause = "none"
    /\ paused = FALSE /\ pauses = 0 /\ outbox = <<>> /\ msgDelivered = 0
    /\ rs = "Starting" /\ rPending = EmptySlots /\ rModelCalls = 0 /\ rTools = 0 /\ rIdles = 0
    /\ turnActive = FALSE /\ pendingIdleCheck = FALSE /\ pendingCompleted = FALSE /\ cleanBuffered = FALSE
    /\ inFlightSteers = {} /\ failedSteers = {} /\ deferredTurnComplete = FALSE /\ rLastMsgID = 0
    /\ toHost = <<>> /\ toRunner = <<>>
    /\ outcome = "none" /\ causes = {} /\ cbErr = "none" /\ cbHist = {} /\ lateFaults = {}
    /\ lease = TRUE /\ grant = TRUE /\ clock = 0 /\ leaseExpiry = 1 /\ renewals = 0
    /\ authTools = 0 /\ consumedTools = 0 /\ retiredTools = 0 /\ toolMismatchRefusals = 0
    /\ undeliveredAuth = FALSE /\ sawMultiAuth = FALSE /\ sawToolMismatch = FALSE /\ sawToolMismatchFatal = FALSE
    /\ actionPastExpiry = FALSE /\ expiredDeadlineHit = FALSE
    /\ msgSent = 0 /\ admitAuth = TRUE /\ runnerFail = "none"
    /\ cliOOMPost = FALSE /\ recordedEnd = "none"
    /\ faulty = FALSE /\ bogusRead = FALSE /\ bogusStates = {}
    /\ forgedToolDispatched = FALSE /\ refuseUnauth = FALSE
    /\ prematureIdle = FALSE /\ prematureBoundaryRelease = FALSE /\ idRegressed = FALSE /\ fallbackOrderBad = FALSE
    /\ drainRead = FALSE /\ obsFail = "none"
    /\ reqErrSeen = FALSE /\ toolRan = FALSE /\ forgedRefused = FALSE
    /\ sawConcurrent = FALSE /\ crossedShutdown = FALSE
    /\ sawBoundaryReleased = FALSE /\ sawSteerResolved = FALSE /\ sawDeferredIdle = FALSE
    /\ sawMultiSteer = FALSE /\ sawMixedSteerFallback = FALSE /\ sawFailedFallbackFIFO = FALSE
    /\ leaseCeilingHit = FALSE
    /\ doubleTerminal = FALSE /\ dispatchedWhilePaused = FALSE /\ resumeOrderBad = FALSE /\ idleUnauth = FALSE
    /\ sawHeldReply = FALSE /\ sawHeldReplyReleased = FALSE /\ sawQueuedReq = FALSE /\ sawQueuedReqDispatched = FALSE
    /\ sawQueuedMsg = FALSE /\ sawQueuedMsgDelivered = FALSE /\ sawRenewWhilePaused = FALSE
    /\ sawPauseTimeout = FALSE /\ sawTerminateWhilePaused = FALSE /\ sawIdleAuth = FALSE
    /\ undefined = FALSE
    /\ authz = NoAuthz /\ openRenew = FALSE
    /\ badCommit = FALSE /\ sawStaleDropped = FALSE /\ sawOpenRenew = FALSE

Retained(e) == IF e \in {"ambiguous", "fault", "invalid"} THEN {e} ELSE {}

Outstanding ==
    IF ActiveSlots(inFlight) = {} THEN {"none"}
    ELSE IF InferSlots(inFlight) # {} THEN {"none", "ambiguous", "fault"}
    ELSE {"none", "fault"}

FailLate(c, lateSet) ==
    \E late \in lateSet :
      LET e == IF late = "none" THEN cbErr ELSE late IN
      /\ hs' = "Done" /\ outcome' = "failed" /\ cbErr' = e
      /\ causes' = causes \cup c \cup Retained(e) \cup cbHist
      /\ cbHist' = cbHist \cup Retained(late)
      /\ inFlight' = EmptySlots /\ reqState' = EmptySlots
      /\ paused' = FALSE /\ outbox' = <<>>
      /\ UNCHANGED <<shutdownSent, hLastIdleID, idleCbActive, graceCause, pauses, msgDelivered, lateFaults>>

Fail(c) == FailLate(c, Outstanding)
FailDone(c) == FailLate(c, {"none"})

\* Single teardown entry: one function is the only way into Closing, RefusalPending, or Draining;
\* its first call arms graceCause and nothing stops or re-arms it until Done.
TeardownCause(st) ==
    IF st = "Closing" THEN "shutdown_grace"
    ELSE IF st = "RefusalPending" THEN "refusal"
    ELSE "drain_grace"

EnterTeardown(target, c) ==
    /\ hs' = target
    /\ graceCause' = IF graceCause = "none" THEN c ELSE graceCause

Write(f, next) ==
    \/ /\ toRunner' = Append(toRunner, f)
       /\ IF next \in {"Closing", "RefusalPending", "Draining"}
            THEN EnterTeardown(next, TeardownCause(next))
            ELSE /\ hs' = next /\ UNCHANGED graceCause
    \/ /\ rs = "Done"
       /\ EnterTeardown(IF next = "Starting" THEN "DrainStarting" ELSE "Draining",
                        IF next \in {"Closing", "RefusalPending"} THEN TeardownCause(next) ELSE "drain_grace")
       /\ UNCHANGED toRunner

\* After a Write: a frame that could not be written counts as unsent, so nothing
\* is committed for it, and the host's queue and ledger are cleared.
Unsent == hs' \in Drains
OutboxAfterWrite(rest) == outbox' = IF Unsent THEN <<>> ELSE rest
CallsAfterWrite ==
    /\ authTools' = IF Unsent THEN 0 ELSE authTools
    /\ UNCHANGED <<consumedTools, retiredTools, toolMismatchRefusals, undeliveredAuth, sawMultiAuth, sawToolMismatch, sawToolMismatchFatal>>

-----------------------------------------------------------------------------
(* Host *)

HostStart ==
    /\ hs = "Start"
    /\ IF AuthValid
         THEN /\ Write(Frame("start", 0, "none"), "Starting")
              /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
              /\ UNCHANGED <<inFlight, reqState, shutdownSent, hLastIdleID, idleCbActive, pauseVars, result>>
         ELSE /\ Fail({"authority"}) /\ UNCHANGED <<toRunner, actionPastExpiry>>
    /\ UNCHANGED <<runner, turns, toHost, auth, calls, expiredDeadlineHit, msgSent, admitAuth, runnerFail,
                   cliOOMPost, recordedEnd, faulty, bogusRead, bogusStates, forgedToolDispatched,
                   refuseUnauth, prematureIdle, prematureBoundaryRelease, idRegressed,
                   drainRead, obsFail, reqErrSeen, toolRan, forgedRefused,
                   sawConcurrent, crossedShutdown, sawBoundaryReleased, steerObs,
                   sawDeferredIdle, leaseCeilingHit, pauseObs, undefined>>

FrameError ==
    /\ Fail({"frame"})
    /\ UNCHANGED <<runner, turns, toRunner, auth, calls, actionPastExpiry, expiredDeadlineHit, msgSent,
                   admitAuth, runnerFail, cliOOMPost, recordedEnd, forgedToolDispatched, refuseUnauth,
                   prematureIdle, prematureBoundaryRelease, idRegressed,
                   reqErrSeen, toolRan, forgedRefused, sawConcurrent, crossedShutdown,
                   sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit, pauseObs, undefined>>

HostFailureOK(f) ==
    /\ f.ev
    /\ hs # "Start"
    /\ IF f.reason = "refused" THEN Refusing
       ELSE IF f.reason \in StartReasons THEN hs \in {"Starting", "DrainStarting"}
       ELSE f.reason \in AnytimeReasons

\* Declared-tool argument mismatch while pending authorization(s) exist:
\* never run the tool, retire 1..authTools pending authorization(s), and
\* return request_error while under MaxToolMismatches or refuse once exceeded.
\* Shared by direct admission (Admit) and queued outbox drain (HostDrainOutbox).
ToolClaimMismatch(slot, nextOutbox, queued) ==
    \E retire \in 1..authTools :
      /\ retiredTools' = retiredTools + retire
      /\ reqState' = [reqState EXCEPT ![slot] = "errored"]
      /\ doubleTerminal' = (doubleTerminal \/ (queued /\ reqState[slot] # "active"))
      /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
      /\ IF toolMismatchRefusals < MaxToolMismatches
           THEN /\ toolMismatchRefusals' = toolMismatchRefusals + 1
                /\ sawToolMismatch' = TRUE
                /\ reqErrSeen' = TRUE
                /\ \/ /\ outbox' = nextOutbox
                      /\ toRunner' = Append(toRunner, Frame("request_error", slot, "none"))
                      /\ hs' = "Open"
                      /\ UNCHANGED <<graceCause, paused, undeliveredAuth>>
                      /\ authTools' = authTools - retire
                   \/ /\ rs = "Done"
                      /\ EnterTeardown("Draining", "drain_grace")
                      /\ paused' = FALSE /\ outbox' = <<>>
                      /\ authTools' = 0
                      /\ undeliveredAuth' = (undeliveredAuth \/ authTools' > 0)
                      /\ UNCHANGED toRunner
                /\ UNCHANGED <<inFlight, shutdownSent, hLastIdleID, idleCbActive, pauses, msgDelivered, result, consumedTools, sawMultiAuth, sawToolMismatchFatal, admitAuth, forgedToolDispatched, refuseUnauth, toolRan, forgedRefused, sawConcurrent, dispatchedWhilePaused>>
           ELSE /\ sawToolMismatchFatal' = TRUE
                /\ cbErr' = "invalid" /\ cbHist' = cbHist \cup {"invalid"}
                /\ inFlight' = EmptySlots
                /\ paused' = FALSE /\ outbox' = <<>>
                /\ \/ /\ toRunner' = Append(toRunner, Frame("refuse", slot, "none"))
                      /\ EnterTeardown("RefusalPending", "refusal")
                      /\ authTools' = authTools - retire
                      /\ UNCHANGED undeliveredAuth
                   \/ /\ rs = "Done"
                      /\ EnterTeardown("Draining", "refusal")
                      /\ authTools' = 0
                      /\ undeliveredAuth' = (undeliveredAuth \/ authTools' > 0)
                      /\ UNCHANGED toRunner
                /\ forgedRefused' = TRUE
                /\ UNCHANGED <<shutdownSent, hLastIdleID, idleCbActive, pauses, msgDelivered, outcome, causes, lateFaults, consumedTools, toolMismatchRefusals, sawMultiAuth, sawToolMismatch, admitAuth, forgedToolDispatched, reqErrSeen, refuseUnauth, toolRan, sawConcurrent, dispatchedWhilePaused>>

\* Admit and dispatch an infer or tool frame (only when not paused).
\* For tool frames, G3 requires an unconsumed delivered authorization in authTools.
Admit(kind, slot) ==
    IF ~AuthValid
      THEN /\ Fail({"authority"})
           /\ UNCHANGED <<toRunner, calls, actionPastExpiry, admitAuth, forgedToolDispatched, reqErrSeen, refuseUnauth, toolRan, forgedRefused, sawConcurrent, doubleTerminal, dispatchedWhilePaused, undefined>>
    ELSE IF kind = "tool" /\ authTools = 0
      THEN \* G3: forged/unmatched tool call never runs; settle new request errored and send session-fatal refuse.
           /\ cbErr' = "invalid" /\ cbHist' = cbHist \cup {"invalid"}
           /\ inFlight' = EmptySlots
           /\ reqState' = [reqState EXCEPT ![slot] = "errored"]
           /\ paused' = FALSE /\ outbox' = <<>>
           /\ Write(Frame("refuse", slot, "none"), "RefusalPending")
           /\ forgedRefused' = TRUE
           /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
           /\ UNCHANGED <<shutdownSent, hLastIdleID, idleCbActive, pauses, msgDelivered, outcome, causes, lateFaults, calls, admitAuth, forgedToolDispatched, reqErrSeen, refuseUnauth, toolRan, sawConcurrent, doubleTerminal, dispatchedWhilePaused, undefined>>
    ELSE \/ /\ hs' = "Open"
            /\ inFlight' = [inFlight EXCEPT ![slot] = kind]
            /\ reqState' = [reqState EXCEPT ![slot] = "active"]
            /\ admitAuth' = AuthValid
            /\ dispatchedWhilePaused' = (dispatchedWhilePaused \/ paused)
            /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
            /\ sawConcurrent' = (sawConcurrent \/ Cardinality(ActiveSlots([inFlight EXCEPT ![slot] = kind])) >= 2)
            /\ IF kind = "tool"
                 THEN /\ authTools' = authTools - 1
                      /\ consumedTools' = consumedTools + 1
                      /\ toolRan' = TRUE
                      /\ forgedToolDispatched' = (forgedToolDispatched \/ authTools = 0)
                 ELSE UNCHANGED <<authTools, consumedTools, toolRan, forgedToolDispatched>>
            /\ UNCHANGED <<shutdownSent, hLastIdleID, idleCbActive, graceCause, pauseVars, toRunner, result,
                           retiredTools, toolMismatchRefusals, undeliveredAuth, sawMultiAuth, sawToolMismatch, sawToolMismatchFatal,
                           reqErrSeen, refuseUnauth, forgedRefused, doubleTerminal, undefined>>
         \/ /\ kind = "tool"
            /\ ToolClaimMismatch(slot, outbox, FALSE)
            /\ UNCHANGED undefined

Handle(f) ==
    /\ IF f.type \in {"infer", "tool"} /\ f.slot \in Slots
         THEN IF hs \in {"Starting", "Open"} /\ f.slot \notin BusySlots
                THEN IF GateShut
                       THEN \* Stamp new infer/tool requests into the single arrival-ordered outbox while the gate is shut.
                            /\ hs' = "Open"
                            /\ reqState' = [reqState EXCEPT ![f.slot] = "active"]
                            /\ outbox' = Append(outbox, OutItem("req", f.slot, f.type))
                            /\ sawQueuedReq' = TRUE
                            /\ UNCHANGED <<inFlight, shutdownSent, hLastIdleID, idleCbActive, graceCause, paused, pauses, msgDelivered,
                                           runner, turns, toRunner, result, auth, calls, actionPastExpiry, expiredDeadlineHit, msgSent, admitAuth, runnerFail,
                                           cliOOMPost, recordedEnd, forgedToolDispatched, refuseUnauth,
                                           prematureIdle, prematureBoundaryRelease, idRegressed,
                                           reqErrSeen, toolRan, forgedRefused, sawConcurrent, crossedShutdown,
                                           sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit,
                                           pauseFlags, sawHeldReply, sawHeldReplyReleased, sawQueuedReqDispatched,
                                           sawQueuedMsg, sawQueuedMsgDelivered, sawRenewWhilePaused, sawPauseTimeout, sawTerminateWhilePaused, sawIdleAuth, undefined>>
                       ELSE /\ Admit(f.type, f.slot)
                            /\ UNCHANGED <<runner, turns, auth, expiredDeadlineHit, msgSent, runnerFail, cliOOMPost, recordedEnd,
                                           prematureIdle, prematureBoundaryRelease, idRegressed,
                                           crossedShutdown, sawBoundaryReleased, steerObs,
                                           sawDeferredIdle, leaseCeilingHit, resumeOrderBad, idleUnauth,
                                           sawHeldReply, sawHeldReplyReleased, sawQueuedReq, sawQueuedReqDispatched,
                                           sawQueuedMsg, sawQueuedMsgDelivered, sawRenewWhilePaused, sawPauseTimeout, sawTerminateWhilePaused, sawIdleAuth>>
              ELSE IF hs \in Teardown /\ ~f.bogus
                THEN \* Benign request that crossed shutdown/refusal in flight.
                     /\ crossedShutdown' = (crossedShutdown \/ hs = "Closing")
                     /\ hs' = IF hs = "DrainStarting" THEN "Draining" ELSE hs
                     /\ UNCHANGED <<inFlight, reqState, shutdownSent, hLastIdleID, idleCbActive, graceCause, pauseVars, runner, turns, toRunner, result, auth, calls, actionPastExpiry, expiredDeadlineHit, msgSent, admitAuth, runnerFail,
                                    cliOOMPost, recordedEnd, forgedToolDispatched, refuseUnauth,
                                    prematureIdle, prematureBoundaryRelease, idRegressed,
                                    reqErrSeen, toolRan, forgedRefused, sawConcurrent,
                                    sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit, pauseObs, undefined>>
              ELSE FrameError
       ELSE IF f.type = "turn_idle"
         THEN IF f.slot > msgDelivered \/ f.slot < hLastIdleID
                THEN FrameError
              ELSE IF hs \in {"Starting", "Open"}
                THEN \* turn_idle frames are always serviced, including while paused;
                     \* OnIdle waits in the same arrival-ordered outbox behind the pause gate
                     \* and requires fresh authority before dispatch.
                     /\ idRegressed' = (idRegressed \/ f.slot < hLastIdleID \/ f.slot > msgDelivered)
                     /\ IF MaxPauses > 0
                          THEN IF GateShut \/ idleCbActive
                                 THEN /\ hs' = "Open"
                                      /\ hLastIdleID' = f.slot
                                      /\ outbox' = Append(outbox, OutItem("idle", 0, "none"))
                                      /\ UNCHANGED <<inFlight, reqState, shutdownSent, idleCbActive, graceCause, paused, pauses, msgDelivered, result, actionPastExpiry, dispatchedWhilePaused, idleUnauth, sawIdleAuth>>
                                 ELSE IF ~AuthValid
                                        THEN /\ Fail({"authority"})
                                             /\ UNCHANGED <<actionPastExpiry, dispatchedWhilePaused, idleUnauth, sawIdleAuth>>
                                        ELSE /\ hs' = "Open"
                                             /\ hLastIdleID' = f.slot
                                             /\ idleCbActive' = TRUE
                                             /\ dispatchedWhilePaused' = (dispatchedWhilePaused \/ paused)
                                             /\ idleUnauth' = (idleUnauth \/ ~AuthValid)
                                             /\ sawIdleAuth' = TRUE
                                             /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
                                             /\ UNCHANGED <<inFlight, reqState, shutdownSent, graceCause, paused, pauses, outbox, msgDelivered, result>>
                          ELSE /\ hs' = "Open"
                               /\ hLastIdleID' = f.slot
                               /\ UNCHANGED <<inFlight, reqState, shutdownSent, idleCbActive, graceCause, paused, pauses, outbox, msgDelivered, result, actionPastExpiry, dispatchedWhilePaused, idleUnauth, sawIdleAuth>>
                     /\ UNCHANGED <<runner, turns, toRunner, auth, calls, expiredDeadlineHit, msgSent, admitAuth, runnerFail,
                                    cliOOMPost, recordedEnd, forgedToolDispatched, refuseUnauth,
                                    prematureIdle, prematureBoundaryRelease,
                                    reqErrSeen, toolRan, forgedRefused, sawConcurrent, crossedShutdown,
                                    sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit,
                                    doubleTerminal, resumeOrderBad,
                                    sawHeldReply, sawHeldReplyReleased, sawQueuedReq, sawQueuedReqDispatched,
                                    sawQueuedMsg, sawQueuedMsgDelivered, sawRenewWhilePaused, sawPauseTimeout, sawTerminateWhilePaused, undefined>>
              ELSE IF hs \in Teardown /\ ~f.bogus
                THEN /\ hLastIdleID' = f.slot
                     /\ hs' = IF hs = "DrainStarting" THEN "Draining" ELSE hs
                     /\ crossedShutdown' = (crossedShutdown \/ hs = "Closing")
                     /\ UNCHANGED <<inFlight, reqState, shutdownSent, idleCbActive, graceCause, pauseVars, runner, turns, toRunner, result, auth, calls, actionPastExpiry, expiredDeadlineHit, msgSent, admitAuth, runnerFail,
                                    cliOOMPost, recordedEnd, forgedToolDispatched, refuseUnauth,
                                    prematureIdle, prematureBoundaryRelease, idRegressed,
                                    reqErrSeen, toolRan, forgedRefused, sawConcurrent,
                                    sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit, pauseObs, undefined>>
              ELSE FrameError
       ELSE IF f.type = "failure"
         THEN IF HostFailureOK(f)
                THEN /\ Fail({f.reason})
                     /\ UNCHANGED <<runner, turns, toRunner, auth, calls, actionPastExpiry, expiredDeadlineHit, msgSent, admitAuth, runnerFail,
                                    cliOOMPost, recordedEnd, forgedToolDispatched, refuseUnauth,
                                    prematureIdle, prematureBoundaryRelease, idRegressed,
                                    reqErrSeen, toolRan, forgedRefused, sawConcurrent, crossedShutdown,
                                    sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit, pauseObs, undefined>>
              ELSE FrameError
       ELSE IF f.type = "exited" /\ hs = "Closing" /\ shutdownSent /\ f.ev /\ f.reason \in EndReasons
         THEN /\ hs' = "Committing"
              /\ recordedEnd' = f.reason
              /\ UNCHANGED <<inFlight, reqState, shutdownSent, hLastIdleID, idleCbActive, graceCause, pauseVars, runner, turns, toRunner, result, auth, calls, actionPastExpiry, expiredDeadlineHit, msgSent, admitAuth, runnerFail,
                             cliOOMPost, forgedToolDispatched, refuseUnauth,
                             prematureIdle, prematureBoundaryRelease, idRegressed,
                             reqErrSeen, toolRan, forgedRefused, sawConcurrent, crossedShutdown,
                             sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit, pauseObs, undefined>>
       ELSE IF f.type \in {"stopped", "exited", "cancelled", "junk"}
         THEN FrameError
       ELSE /\ undefined' = TRUE
            /\ UNCHANGED <<host, pauseVars, runner, turns, toRunner, result, auth, calls, actionPastExpiry, expiredDeadlineHit, msgSent, admitAuth, runnerFail,
                           cliOOMPost, recordedEnd, forgedToolDispatched, refuseUnauth,
                           prematureIdle, prematureBoundaryRelease, idRegressed,
                           reqErrSeen, toolRan, forgedRefused, sawConcurrent, crossedShutdown,
                           sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit, pauseObs>>
    /\ bogusRead' = (bogusRead \/ f.bogus)
    /\ obsFail' = IF f.type = "failure" /\ ~f.bogus THEN f.reason ELSE obsFail
    /\ drainRead' = (drainRead \/ (hs \in Drains /\ f.type = "failure" /\ ~f.bogus))

HostRead ==
    /\ hs \in Readable /\ toHost # <<>>
    /\ toHost' = Tail(toHost)
    /\ Handle(Head(toHost))
    /\ UNCHANGED <<faulty, bogusStates>>

\* Independent protocol acceptance predicate for bogus-frame injection.
\* Note: `cancelled` is NEVER valid in any state (no cancel frame exists).
ValidIn(f, st) ==
    \/ f.type \in {"infer", "tool"} /\ f.slot \in Slots /\ st \in {"Starting", "Open"} /\ f.slot \notin BusySlots
    \/ f.type = "turn_idle" /\ st \in {"Starting", "Open"} /\ f.slot <= msgDelivered /\ f.slot >= hLastIdleID
    \/ /\ f.type = "failure" /\ f.ev /\ st # "Start"
       /\ f.reason = "refused" => (st = "RefusalPending" \/ (st \in Drains /\ graceCause = "refusal"))
       /\ f.reason \in StartReasons => st \in {"Starting", "DrainStarting"}
       /\ f.reason \in {"refused"} \cup StartReasons \cup AnytimeReasons
    \/ f.type = "exited" /\ st = "Closing" /\ shutdownSent /\ f.ev /\ f.reason \in EndReasons

BogusFrames ==
    {Bogus("stopped", 0, "none", TRUE), Bogus("exited", 0, "cli_exit", TRUE), Bogus("junk", 0, "none", TRUE), Bogus("cancelled", 1, "none", TRUE)}
    \cup {Bogus("turn_idle", MaxMessages + 1, "none", TRUE)}
    \cup {Bogus("failure", 0, "refused", TRUE), Bogus("failure", 0, "start", TRUE), Bogus("failure", 0, "sandbox", TRUE), Bogus("failure", 0, "unknown", TRUE), Bogus("failure", 0, "oom", TRUE)}
    \cup {Bogus("failure", 0, e, FALSE) : e \in EndReasons}
    \cup {Bogus("exited", 0, e, FALSE) : e \in EndReasons}

HostReadBogus ==
    /\ hs \in Readable /\ ~faulty
    /\ \E f \in BogusFrames : ~ValidIn(f, hs) /\ Handle(f)
    /\ faulty' = TRUE /\ bogusStates' = bogusStates \cup {hs}
    /\ UNCHANGED toHost

\* S1: Host accepts a message; if paused or resuming, queues in arrival order
\* without writing; otherwise writes directly to the runner.
HostSendMessage ==
    /\ hs = "Open" /\ msgSent < MaxMessages
    /\ ~\E i \in 1..Len(toRunner) : toRunner[i].type = "message"
    /\ LET mode == IF msgSent = 0 \/ MaxPauses > 0 THEN "clean" ELSE "steer"
           nextID == msgSent + 1 IN
       IF GateShut
         THEN /\ msgSent' = nextID
              /\ outbox' = Append(outbox, OutItem("msg", nextID, mode))
              /\ sawQueuedMsg' = TRUE
              /\ UNCHANGED <<host, paused, pauses, msgDelivered, toRunner, result, calls, actionPastExpiry>>
         ELSE IF AuthValid
                THEN /\ Write(Frame("message", nextID, mode), "Open")
                     /\ msgSent' = nextID
                     /\ msgDelivered' = IF Unsent THEN msgDelivered ELSE msgDelivered + 1
                     /\ CallsAfterWrite
                     /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
                     /\ UNCHANGED <<inFlight, reqState, shutdownSent, hLastIdleID, idleCbActive, paused, pauses, outbox, result, sawQueuedMsg>>
                ELSE /\ Fail({"authority"})
                     /\ UNCHANGED <<toRunner, msgSent, calls, actionPastExpiry, sawQueuedMsg>>
    /\ UNCHANGED <<runner, turns, toHost, auth, expiredDeadlineHit, admitAuth, runnerFail, cliOOMPost, recordedEnd,
                   faulty, bogusRead, bogusStates, forgedToolDispatched, refuseUnauth,
                   prematureIdle, prematureBoundaryRelease, idRegressed, drainRead, obsFail,
                   reqErrSeen, toolRan, forgedRefused, sawConcurrent, crossedShutdown,
                   sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit,
                   pauseFlags, sawHeldReply, sawHeldReplyReleased, sawQueuedReq, sawQueuedReqDispatched,
                   sawQueuedMsgDelivered, sawRenewWhilePaused, sawPauseTimeout, sawTerminateWhilePaused, sawIdleAuth, undefined>>

\* Host-only Pause: stops dispatching while already-dispatched callbacks
\* keep running to completion with replies held; no wire frame is sent.
HostPause ==
    /\ hs = "Open" /\ ~paused /\ pauses < MaxPauses
    /\ paused' = TRUE
    /\ pauses' = pauses + 1
    /\ UNCHANGED <<host, outbox, msgDelivered, runner, turns, toHost, toRunner,
                   result, auth, calls, hist>>

\* Host-only Resume: opens the pause gate so the single outbox drains
\* by kind priority (reply -> req -> msg -> idle, FIFO within each kind) via
\* HostDrainOutbox.
HostResume ==
    /\ hs = "Open" /\ paused
    /\ paused' = FALSE
    /\ UNCHANGED <<host, pauses, outbox, msgDelivered, runner, turns, toHost, toRunner,
                   result, auth, calls, hist>>

\* With the gate open and the slot free, start the authority check for
\* the next outbox item by kind priority (replies, then requests, then
\* messages, then OnIdle, skipping OnIdle while an OnIdle callback is active),
\* in FIFO arrival order within each kind. The item stays in the outbox.
HostAuthorize ==
    /\ hs = "Open" /\ ~paused /\ ~openRenew /\ ~authz.busy /\ EligibleOutboxIdxs # {}
    /\ LET idx == NextOutboxIdx
           item == outbox[idx] IN
       authz' = [busy |-> TRUE, stale |-> FALSE, item |-> item, epoch |-> pauses,
                 ordered |-> ~\E j \in EligibleOutboxIdxs : OutboxPrecedes(j, idx)]
    /\ UNCHANGED <<base, openRenew, badCommit, sawStaleDropped, sawOpenRenew>>

\* A check withdrawn by Pause returns. A refusal is not withdrawn with it and
\* ends the session at once, as does a lease that has run out; any other result is discarded and the slot is free
\* again, so the next HostAuthorize starts a fresh check.
HostAuthDropped ==
    /\ authz.busy /\ authz.stale
    /\ authz' = NoAuthz
    /\ IF AuthValid
         THEN /\ sawStaleDropped' = TRUE
              /\ UNCHANGED <<base, openRenew>>
         ELSE /\ Fail(IF clock >= MaxCeiling THEN {"lease_ceiling"} ELSE {"authority"}) /\ openRenew' = FALSE
              /\ UNCHANGED <<runner, turns, toHost, toRunner, auth, calls, hist, sawStaleDropped>>
    /\ UNCHANGED <<badCommit, sawOpenRenew>>

\* The authority check for the slot's item returned and was not
\* withdrawn: commit that item. Authority is sampled here, at the commit.
HostDrainOutbox ==
    /\ hs = "Open" /\ CommitAllowed
    /\ LET idx == AuthzIdx
           item == outbox[idx]
           rest == SubSeq(outbox, 1, idx - 1) \o SubSeq(outbox, idx + 1, Len(outbox)) IN
       /\ (item.kind = "msg") => ~\E i \in 1..Len(toRunner) : toRunner[i].type = "message"
       /\ resumeOrderBad' = (resumeOrderBad \/ ~authz.ordered)
       /\ CASE item.kind = "reply" ->
                 LET s == item.slot
                     r == item.sub IN
                 IF r \in {"fault", "ambiguous"}
                   THEN IF AuthValid
                          THEN /\ cbErr' = r /\ cbHist' = cbHist \cup {r}
                               /\ inFlight' = EmptySlots
                               /\ reqState' = [reqState EXCEPT ![s] = "errored"]
                               /\ doubleTerminal' = (doubleTerminal \/ reqState[s] # "active")
                               /\ paused' = FALSE /\ outbox' = <<>>
                               /\ Write(Frame("refuse", s, "none"), "RefusalPending")
                               /\ refuseUnauth' = (refuseUnauth \/ ~AuthValid)
                               /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
                               /\ sawHeldReplyReleased' = TRUE
                               /\ CallsAfterWrite
                               /\ UNCHANGED <<shutdownSent, hLastIdleID, idleCbActive, pauses, msgDelivered, outcome, causes, lateFaults, admitAuth, forgedToolDispatched, reqErrSeen, toolRan, forgedRefused, sawConcurrent, dispatchedWhilePaused, idleUnauth, sawQueuedReqDispatched, sawQueuedMsgDelivered, sawIdleAuth>>
                          ELSE /\ hs' = "Done" /\ outcome' = "failed" /\ cbErr' = r /\ cbHist' = cbHist \cup {r}
                               /\ causes' = causes \cup {"authority"} \cup Retained(r) \cup cbHist
                               /\ inFlight' = EmptySlots /\ reqState' = EmptySlots
                               /\ paused' = FALSE /\ outbox' = <<>>
                               /\ UNCHANGED <<shutdownSent, hLastIdleID, idleCbActive, graceCause, pauses, msgDelivered, lateFaults, toRunner, calls, actionPastExpiry, admitAuth, forgedToolDispatched, reqErrSeen, refuseUnauth, toolRan, forgedRefused, sawConcurrent, doubleTerminal, dispatchedWhilePaused, idleUnauth, sawHeldReplyReleased, sawQueuedReqDispatched, sawQueuedMsgDelivered, sawIdleAuth>>
                 ELSE IF ~AuthValid
                   THEN /\ Fail({"authority"})
                        /\ UNCHANGED <<toRunner, calls, actionPastExpiry, admitAuth, forgedToolDispatched, reqErrSeen, refuseUnauth, toolRan, forgedRefused, sawConcurrent, doubleTerminal, dispatchedWhilePaused, idleUnauth, sawHeldReplyReleased, sawQueuedReqDispatched, sawQueuedMsgDelivered, sawIdleAuth>>
                 ELSE IF r = "req_err"
                   THEN /\ Write(Frame("request_error", s, "none"), "Open")
                        /\ OutboxAfterWrite(rest)
                        /\ CallsAfterWrite
                        /\ reqState' = IF Unsent THEN reqState ELSE [reqState EXCEPT ![s] = "errored"]
                        /\ doubleTerminal' = (doubleTerminal \/ (~Unsent /\ reqState[s] # "active"))
                        /\ reqErrSeen' = (reqErrSeen \/ ~Unsent)
                        /\ sawHeldReplyReleased' = (sawHeldReplyReleased \/ ~Unsent)
                        /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
                        /\ UNCHANGED <<inFlight, shutdownSent, hLastIdleID, idleCbActive, paused, pauses, msgDelivered, result, admitAuth, forgedToolDispatched, refuseUnauth, toolRan, forgedRefused, sawConcurrent, dispatchedWhilePaused, idleUnauth, sawQueuedReqDispatched, sawQueuedMsgDelivered, sawIdleAuth>>
                 ELSE LET add == IF r = "reply_tools" THEN 2 ELSE 0 IN
                      /\ reqState' = [reqState EXCEPT ![s] = "replied"]
                      /\ doubleTerminal' = (doubleTerminal \/ reqState[s] # "active")
                      /\ sawHeldReplyReleased' = TRUE
                      /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
                      /\ \/ /\ outbox' = rest
                            /\ toRunner' = Append(toRunner, Frame("reply", s, "none"))
                            /\ hs' = "Open"
                            /\ UNCHANGED <<graceCause, paused>>
                            /\ authTools' = authTools + add
                            /\ sawMultiAuth' = (sawMultiAuth \/ (authTools + add >= 2))
                            /\ UNCHANGED <<consumedTools, retiredTools, toolMismatchRefusals, undeliveredAuth, sawToolMismatch, sawToolMismatchFatal>>
                         \/ /\ rs = "Done"
                            /\ EnterTeardown("Draining", "drain_grace")
                            /\ paused' = FALSE /\ outbox' = <<>>
                            /\ authTools' = 0
                            /\ undeliveredAuth' = (undeliveredAuth \/ authTools' > 0)
                            /\ UNCHANGED <<toRunner, consumedTools, retiredTools, toolMismatchRefusals, sawMultiAuth, sawToolMismatch, sawToolMismatchFatal>>
                      /\ UNCHANGED <<inFlight, shutdownSent, hLastIdleID, idleCbActive, pauses, msgDelivered, result, admitAuth, forgedToolDispatched, reqErrSeen, refuseUnauth, toolRan, forgedRefused, sawConcurrent, dispatchedWhilePaused, idleUnauth, sawQueuedReqDispatched, sawQueuedMsgDelivered, sawIdleAuth>>
            [] item.kind = "req" ->
                 IF ~AuthValid
                   THEN /\ Fail({"authority"})
                        /\ UNCHANGED <<toRunner, calls, actionPastExpiry, admitAuth, forgedToolDispatched, reqErrSeen, refuseUnauth, toolRan, forgedRefused, sawConcurrent, doubleTerminal, dispatchedWhilePaused, idleUnauth, sawHeldReplyReleased, sawQueuedReqDispatched, sawQueuedMsgDelivered, sawIdleAuth>>
                 ELSE IF item.sub = "tool" /\ authTools = 0
                   THEN /\ cbErr' = "invalid" /\ cbHist' = cbHist \cup {"invalid"}
                        /\ inFlight' = EmptySlots
                        /\ reqState' = [reqState EXCEPT ![item.slot] = "errored"]
                        /\ doubleTerminal' = (doubleTerminal \/ reqState[item.slot] # "active")
                        /\ paused' = FALSE /\ outbox' = <<>>
                        /\ Write(Frame("refuse", item.slot, "none"), "RefusalPending")
                        /\ forgedRefused' = TRUE
                        /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
                        /\ UNCHANGED <<shutdownSent, hLastIdleID, idleCbActive, pauses, msgDelivered, outcome, causes, lateFaults, calls, admitAuth, forgedToolDispatched, reqErrSeen, refuseUnauth, toolRan, sawConcurrent, dispatchedWhilePaused, idleUnauth, sawHeldReplyReleased, sawQueuedReqDispatched, sawQueuedMsgDelivered, sawIdleAuth>>
                 ELSE \/ /\ hs' = "Open"
                         /\ outbox' = rest
                         /\ inFlight' = [inFlight EXCEPT ![item.slot] = item.sub]
                         /\ reqState' = [reqState EXCEPT ![item.slot] = "active"]
                         /\ admitAuth' = AuthValid
                         /\ dispatchedWhilePaused' = (dispatchedWhilePaused \/ paused)
                         /\ sawQueuedReqDispatched' = TRUE
                         /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
                         /\ sawConcurrent' = (sawConcurrent \/ Cardinality(ActiveSlots([inFlight EXCEPT ![item.slot] = item.sub])) >= 2)
                         /\ IF item.sub = "tool"
                              THEN /\ authTools' = authTools - 1
                                   /\ consumedTools' = consumedTools + 1
                                   /\ toolRan' = TRUE
                                   /\ forgedToolDispatched' = (forgedToolDispatched \/ authTools = 0)
                              ELSE UNCHANGED <<authTools, consumedTools, toolRan, forgedToolDispatched>>
                         /\ UNCHANGED <<shutdownSent, hLastIdleID, idleCbActive, graceCause, paused, pauses, msgDelivered, toRunner, result,
                                        retiredTools, toolMismatchRefusals, undeliveredAuth, sawMultiAuth, sawToolMismatch, sawToolMismatchFatal,
                                        reqErrSeen, refuseUnauth, forgedRefused, doubleTerminal, idleUnauth, sawHeldReplyReleased, sawQueuedMsgDelivered, sawIdleAuth>>
                      \/ /\ item.sub = "tool"
                         /\ ToolClaimMismatch(item.slot, rest, TRUE)
                         /\ UNCHANGED <<idleUnauth, sawHeldReplyReleased, sawQueuedReqDispatched, sawQueuedMsgDelivered, sawIdleAuth>>
            [] item.kind = "msg" ->
                 IF AuthValid
                   THEN /\ Write(Frame("message", item.slot, item.sub), "Open")
                        /\ OutboxAfterWrite(rest)
                        /\ CallsAfterWrite
                        /\ msgDelivered' = IF Unsent THEN msgDelivered ELSE msgDelivered + 1
                        /\ sawQueuedMsgDelivered' = (sawQueuedMsgDelivered \/ ~Unsent)
                        /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
                        /\ UNCHANGED <<inFlight, reqState, shutdownSent, hLastIdleID, idleCbActive, paused, pauses, result, admitAuth, forgedToolDispatched, reqErrSeen, refuseUnauth, toolRan, forgedRefused, sawConcurrent, doubleTerminal, dispatchedWhilePaused, idleUnauth, sawHeldReplyReleased, sawQueuedReqDispatched, sawIdleAuth>>
                   ELSE /\ Fail({"authority"})
                        /\ UNCHANGED <<toRunner, calls, actionPastExpiry, admitAuth, forgedToolDispatched, reqErrSeen, refuseUnauth, toolRan, forgedRefused, sawConcurrent, doubleTerminal, dispatchedWhilePaused, idleUnauth, sawHeldReplyReleased, sawQueuedReqDispatched, sawQueuedMsgDelivered, sawIdleAuth>>
            [] item.kind = "idle" ->
                 IF ~AuthValid
                   THEN /\ Fail({"authority"})
                        /\ UNCHANGED <<toRunner, calls, actionPastExpiry, admitAuth, forgedToolDispatched, reqErrSeen, refuseUnauth, toolRan, forgedRefused, sawConcurrent, doubleTerminal, dispatchedWhilePaused, idleUnauth, sawHeldReplyReleased, sawQueuedReqDispatched, sawQueuedMsgDelivered, sawIdleAuth>>
                   ELSE /\ outbox' = rest
                        /\ idleCbActive' = TRUE
                        /\ dispatchedWhilePaused' = (dispatchedWhilePaused \/ paused)
                        /\ idleUnauth' = (idleUnauth \/ ~AuthValid)
                        /\ sawIdleAuth' = TRUE
                        /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
                        /\ UNCHANGED <<hs, inFlight, reqState, shutdownSent, hLastIdleID, graceCause, paused, pauses, msgDelivered, toRunner, result, calls, admitAuth, forgedToolDispatched, reqErrSeen, refuseUnauth, toolRan, forgedRefused, sawConcurrent, doubleTerminal, sawHeldReplyReleased, sawQueuedReqDispatched, sawQueuedMsgDelivered>>
    /\ UNCHANGED <<runner, turns, toHost, auth, expiredDeadlineHit, msgSent, runnerFail, cliOOMPost, recordedEnd,
                   faulty, bogusRead, bogusStates, prematureIdle, prematureBoundaryRelease, idRegressed,
                   drainRead, obsFail, crossedShutdown, sawBoundaryReleased, steerObs,
                   sawDeferredIdle, leaseCeilingHit, sawHeldReply, sawQueuedReq, sawQueuedMsg,
                   sawRenewWhilePaused, sawPauseTimeout, sawTerminateWhilePaused, undefined>>

\* OnIdle callback completes asynchronously; clearing idleCbActive unblocks
\* queued OnIdle notifications in HostDrainOutbox when the gate is open.
HostIdleCallbackFinishes ==
    /\ hs # "Done" /\ idleCbActive
    /\ idleCbActive' = FALSE
    /\ UNCHANGED <<hs, inFlight, reqState, shutdownSent, hLastIdleID, graceCause,
                   pauseVars, runner, turns, toHost, toRunner, result, auth, calls, hist>>

\* Leaving Open for Closing abandons in-flight and paused work; faults from
\* cancelled callbacks are recorded on lateFaults for diagnosis and never turn
\* the clean end into an error. Nothing is written until the shutdown
\* authority check returns (HostShutdownAuthorized).
BeginClosing ==
    \E late \in Outstanding :
      /\ inFlight' = EmptySlots /\ reqState' = EmptySlots
      /\ paused' = FALSE /\ outbox' = <<>>
      /\ lateFaults' = lateFaults \cup Retained(late)
      /\ EnterTeardown("Closing", "shutdown_grace")
      /\ UNCHANGED <<shutdownSent, hLastIdleID, idleCbActive, pauses, msgDelivered, outcome, causes, cbErr, cbHist,
                     toRunner, actionPastExpiry>>

\* Pause timeout: a pause exceeding the configurable maximum ends the session
\* cleanly with `shutdown`.
PauseTimeoutExpires ==
    /\ EnvFaults /\ hs = "Open" /\ paused /\ ~shutdownSent
    /\ BeginClosing
    /\ sawPauseTimeout' = TRUE
    /\ UNCHANGED <<runner, turns, toHost, auth, calls, expiredDeadlineHit, msgSent, admitAuth, runnerFail,
                   cliOOMPost, recordedEnd, faulty, bogusRead, bogusStates, forgedToolDispatched,
                   refuseUnauth, prematureIdle, prematureBoundaryRelease, idRegressed, drainRead, obsFail,
                   reqErrSeen, toolRan, forgedRefused, sawConcurrent, crossedShutdown,
                   sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit,
                   pauseFlags, sawHeldReply, sawHeldReplyReleased, sawQueuedReq, sawQueuedReqDispatched,
                   sawQueuedMsg, sawQueuedMsgDelivered, sawRenewWhilePaused, sawTerminateWhilePaused, sawIdleAuth, undefined>>

\* S1: Host initiates clean shutdown (Terminate) -> Closing.
HostShutdown ==
    /\ hs = "Open" /\ ~shutdownSent
    /\ BeginClosing
    /\ sawTerminateWhilePaused' = (sawTerminateWhilePaused \/ paused)
    /\ UNCHANGED <<runner, turns, toHost, auth, calls, expiredDeadlineHit, msgSent, admitAuth, runnerFail,
                   cliOOMPost, recordedEnd, faulty, bogusRead, bogusStates, forgedToolDispatched,
                   refuseUnauth, prematureIdle, prematureBoundaryRelease, idRegressed, drainRead, obsFail,
                   reqErrSeen, toolRan, forgedRefused, sawConcurrent, crossedShutdown,
                   sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit,
                   pauseFlags, sawHeldReply, sawHeldReplyReleased, sawQueuedReq, sawQueuedReqDispatched,
                   sawQueuedMsg, sawQueuedMsgDelivered, sawRenewWhilePaused, sawPauseTimeout, sawIdleAuth, undefined>>

\* The shutdown authority check returns: the `shutdown` frame is written only
\* with valid authority (sessionClosing -> sessionShutdownSent).
HostShutdownAuthorized ==
    /\ hs = "Closing" /\ ~shutdownSent
    /\ IF AuthValid
         THEN /\ Write(Frame("shutdown", 0, "none"), "Closing")
              /\ shutdownSent' = ~Unsent
              /\ CallsAfterWrite
              /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
              /\ UNCHANGED <<inFlight, reqState, hLastIdleID, idleCbActive, pauseVars, result>>
         ELSE /\ Fail({"authority"}) /\ UNCHANGED <<toRunner, calls, actionPastExpiry>>
    /\ UNCHANGED <<runner, turns, toHost, auth, expiredDeadlineHit, msgSent, admitAuth, runnerFail,
                   cliOOMPost, recordedEnd, faulty, bogusRead, bogusStates, forgedToolDispatched,
                   refuseUnauth, prematureIdle, prematureBoundaryRelease, idRegressed, drainRead, obsFail,
                   reqErrSeen, toolRan, forgedRefused, sawConcurrent, crossedShutdown,
                   sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit,
                   pauseFlags, sawHeldReply, sawHeldReplyReleased, sawQueuedReq, sawQueuedReqDispatched,
                   sawQueuedMsg, sawQueuedMsgDelivered, sawRenewWhilePaused, sawPauseTimeout, sawTerminateWhilePaused, sawIdleAuth, undefined>>

\* Clean commitment on exited after shutdown: faults from cancelled callbacks
\* stay recorded on lateFaults for diagnosis and never turn the clean end into an error.
HostCommit ==
    /\ hs = "Committing"
    /\ LET ok == AuthValid IN
       IF ~ok
         THEN /\ FailDone({"authority"}) /\ UNCHANGED actionPastExpiry
         ELSE /\ hs' = "Done" /\ outcome' = "exited"
              /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
              /\ UNCHANGED <<inFlight, reqState, shutdownSent, hLastIdleID, idleCbActive, graceCause, pauseVars, causes, cbErr, cbHist, lateFaults>>
    /\ UNCHANGED <<runner, turns, toHost, toRunner, auth, calls, expiredDeadlineHit, msgSent, admitAuth,
                   runnerFail, cliOOMPost, recordedEnd, faulty, bogusRead, bogusStates,
                   forgedToolDispatched, refuseUnauth, prematureIdle, prematureBoundaryRelease, idRegressed,
                   drainRead, obsFail, reqErrSeen, toolRan, forgedRefused, sawConcurrent, crossedShutdown,
                   sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit, pauseObs, undefined>>

\* An in-flight callback returns: if paused or outbox is non-empty, stamp the
\* reply into the single arrival-ordered outbox without writing; otherwise
\* settle reqState[s] once (active -> replied | errored) and write reply /
\* request_error / refuse.
HostCallbackReturns ==
    /\ hs = "Open"
    /\ \E s \in ActiveSlots(inFlight) :
       LET kind == inFlight[s] IN
       \E r \in (IF kind = "infer"
                   THEN (IF MaxPauses > 0 THEN {"reply", "req_err", "fault"} ELSE {"reply", "reply_tools", "req_err", "fault", "ambiguous"})
                   ELSE {"reply", "req_err", "fault"}) :
         IF GateShut
           THEN /\ inFlight' = [inFlight EXCEPT ![s] = "none"]
                /\ outbox' = Append(outbox, OutItem("reply", s, r))
                /\ sawHeldReply' = TRUE
                /\ UNCHANGED <<hs, reqState, shutdownSent, hLastIdleID, idleCbActive, graceCause, paused, pauses, msgDelivered, toRunner, result, calls, actionPastExpiry, reqErrSeen, refuseUnauth, doubleTerminal>>
         ELSE IF r \in {"fault", "ambiguous"}
           THEN IF AuthValid
                  THEN /\ cbErr' = r /\ cbHist' = cbHist \cup {r}
                       /\ inFlight' = EmptySlots
                       /\ reqState' = [reqState EXCEPT ![s] = "errored"]
                       /\ doubleTerminal' = (doubleTerminal \/ reqState[s] # "active")
                       /\ paused' = FALSE /\ outbox' = <<>>
                       /\ Write(Frame("refuse", s, "none"), "RefusalPending")
                       /\ refuseUnauth' = (refuseUnauth \/ ~AuthValid)
                       /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
                       /\ CallsAfterWrite
                       /\ UNCHANGED <<shutdownSent, hLastIdleID, idleCbActive, pauses, msgDelivered, outcome, causes, lateFaults, reqErrSeen, sawHeldReply>>
                  ELSE /\ hs' = "Done" /\ outcome' = "failed" /\ cbErr' = r /\ cbHist' = cbHist \cup {r}
                       /\ causes' = causes \cup {"authority"} \cup Retained(r) \cup cbHist
                       /\ inFlight' = EmptySlots /\ reqState' = EmptySlots
                       /\ paused' = FALSE /\ outbox' = <<>>
                       /\ UNCHANGED <<shutdownSent, hLastIdleID, idleCbActive, graceCause, pauses, msgDelivered, lateFaults, toRunner, calls, actionPastExpiry, reqErrSeen, refuseUnauth, doubleTerminal, sawHeldReply>>
         ELSE IF ~AuthValid
           THEN /\ Fail({"authority"})
                /\ UNCHANGED <<toRunner, calls, actionPastExpiry, reqErrSeen, refuseUnauth, doubleTerminal, sawHeldReply>>
         ELSE IF r = "req_err"
           THEN /\ inFlight' = [inFlight EXCEPT ![s] = "none"]
                /\ Write(Frame("request_error", s, "none"), "Open")
                /\ CallsAfterWrite
                /\ reqState' = IF Unsent THEN reqState ELSE [reqState EXCEPT ![s] = "errored"]
                /\ doubleTerminal' = (doubleTerminal \/ (~Unsent /\ reqState[s] # "active"))
                /\ reqErrSeen' = (reqErrSeen \/ ~Unsent)
                /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
                /\ UNCHANGED <<shutdownSent, hLastIdleID, idleCbActive, pauseVars, result, refuseUnauth, sawHeldReply>>
         ELSE LET add == IF r = "reply_tools" THEN 2 ELSE 0 IN
              /\ inFlight' = [inFlight EXCEPT ![s] = "none"]
              /\ reqState' = [reqState EXCEPT ![s] = "replied"]
              /\ doubleTerminal' = (doubleTerminal \/ reqState[s] # "active")
              /\ actionPastExpiry' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
              /\ \/ \* Successful reply queueing commits authorizations at choice.
                    /\ toRunner' = Append(toRunner, Frame("reply", s, "none"))
                    /\ hs' = "Open"
                    /\ UNCHANGED graceCause
                    /\ authTools' = authTools + add
                    /\ sawMultiAuth' = (sawMultiAuth \/ (authTools + add >= 2))
                    /\ UNCHANGED <<consumedTools, retiredTools, toolMismatchRefusals, undeliveredAuth, sawToolMismatch, sawToolMismatchFatal>>
                 \/ \* Failed write (Draining) never commits authorizations and clears ledger.
                    /\ rs = "Done"
                    /\ EnterTeardown("Draining", "drain_grace")
                    /\ authTools' = 0
                    /\ undeliveredAuth' = (undeliveredAuth \/ authTools' > 0)
                    /\ UNCHANGED <<toRunner, consumedTools, retiredTools, toolMismatchRefusals, sawMultiAuth, sawToolMismatch, sawToolMismatchFatal>>
              /\ UNCHANGED <<shutdownSent, hLastIdleID, idleCbActive, pauseVars, result, reqErrSeen, refuseUnauth, sawHeldReply>>
    /\ UNCHANGED <<runner, turns, toHost, auth, expiredDeadlineHit, msgSent, admitAuth, runnerFail, cliOOMPost, recordedEnd,
                   faulty, bogusRead, bogusStates, forgedToolDispatched,
                   prematureIdle, prematureBoundaryRelease, idRegressed, drainRead, obsFail,
                   toolRan, forgedRefused, sawConcurrent, crossedShutdown,
                   sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit,
                   dispatchedWhilePaused, resumeOrderBad, idleUnauth, sawHeldReplyReleased, sawQueuedReq, sawQueuedReqDispatched,
                   sawQueuedMsg, sawQueuedMsgDelivered, sawRenewWhilePaused, sawPauseTimeout, sawTerminateWhilePaused, sawIdleAuth, undefined>>

\* D7: Host renews lease through Authority (works while paused too).
\* While the opening renewal is pending it is the only renewal that can run:
\* a heartbeat never starts a second one beside it. SlotFollows clears
\* openRenew' when this step grants the opening renewal.
HostRenewLease ==
    /\ hs = "Open"
    /\ IF clock >= MaxCeiling
         THEN /\ EnvFaults
              /\ leaseCeilingHit' = TRUE
              /\ Fail({"lease_ceiling"})
              /\ UNCHANGED <<auth, expiredDeadlineHit, actionPastExpiry, sawRenewWhilePaused>>
       ELSE IF ~lease \/ clock >= leaseExpiry
         THEN /\ EnvFaults
              /\ Fail({"authority"})
              /\ UNCHANGED <<auth, leaseCeilingHit, expiredDeadlineHit, actionPastExpiry, sawRenewWhilePaused>>
       ELSE \/ /\ EnvFaults \* Authority returns already-elapsed/non-future expiry -> rejected
               /\ Fail({"authority"})
               /\ UNCHANGED <<auth, leaseCeilingHit, expiredDeadlineHit, actionPastExpiry, sawRenewWhilePaused>>
            \/ /\ renewals < MaxRenewals
               \* A renewal replaces the grant, shorter or longer (leaseController.renewCancellable).
               /\ \E u \in (clock + 1)..Min(clock + MaxLeaseWindow, MaxCeiling) :
                  /\ leaseExpiry' = u
                  /\ renewals' = renewals + 1
                  /\ sawRenewWhilePaused' = (sawRenewWhilePaused \/ paused)
                  /\ actionPastExpiry' = (actionPastExpiry \/ u <= clock)
                  /\ UNCHANGED <<host, pauseVars, result, lease, grant, clock, leaseCeilingHit, expiredDeadlineHit>>
    /\ UNCHANGED <<runner, turns, toHost, toRunner, calls, msgSent, admitAuth, runnerFail, cliOOMPost, recordedEnd,
                   faulty, bogusRead, bogusStates, forgedToolDispatched, refuseUnauth,
                   prematureIdle, prematureBoundaryRelease, idRegressed, drainRead, obsFail,
                   reqErrSeen, toolRan, forgedRefused, sawConcurrent, crossedShutdown,
                   sawBoundaryReleased, steerObs, sawDeferredIdle,
                   pauseFlags, sawHeldReply, sawHeldReplyReleased, sawQueuedReq, sawQueuedReqDispatched,
                   sawQueuedMsg, sawQueuedMsgDelivered, sawPauseTimeout, sawTerminateWhilePaused, sawIdleAuth, undefined>>

\* Discrete clock advances under EnvFaults toward granted expiry and ceiling.
Tick ==
    /\ EnvFaults /\ hs # "Done" /\ lease /\ grant /\ clock < MaxCeiling
    /\ clock' = clock + 1
    /\ UNCHANGED <<host, pauseVars, runner, turns, toHost, toRunner, result, lease, grant, leaseExpiry, renewals, calls, hist>>

\* D7: Independent timer enforces the granted leaseExpiry regardless of heartbeat cadence.
LeaseDeadlineExpires ==
    /\ EnvFaults /\ hs \in Readable /\ clock >= leaseExpiry
    /\ expiredDeadlineHit' = TRUE
    /\ Fail({"authority"})
    /\ UNCHANGED <<runner, turns, toHost, toRunner, auth, calls, actionPastExpiry, msgSent, admitAuth, runnerFail,
                   cliOOMPost, recordedEnd, faulty, bogusRead, bogusStates, forgedToolDispatched, refuseUnauth,
                   prematureIdle, prematureBoundaryRelease, idRegressed, drainRead, obsFail,
                   reqErrSeen, toolRan, forgedRefused, sawConcurrent, crossedShutdown,
                   sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit, pauseObs, undefined>>

\* D7: Operator ceiling deadline expires independently.
CeilingDeadlineExpires ==
    /\ EnvFaults /\ hs \in Readable /\ clock >= MaxCeiling
    /\ leaseCeilingHit' = TRUE
    /\ Fail({"lease_ceiling"})
    /\ UNCHANGED <<runner, turns, toHost, toRunner, auth, calls, actionPastExpiry, expiredDeadlineHit, msgSent, admitAuth,
                   runnerFail, cliOOMPost, recordedEnd, faulty, bogusRead, bogusStates, forgedToolDispatched,
                   refuseUnauth, prematureIdle, prematureBoundaryRelease, idRegressed, drainRead, obsFail,
                   reqErrSeen, toolRan, forgedRefused, sawConcurrent, crossedShutdown,
                   sawBoundaryReleased, steerObs, sawDeferredIdle, pauseObs, undefined>>

HostEOF ==
    /\ hs \in Readable /\ rs = "Done" /\ toHost = <<>>
    /\ Fail(IF Refusing THEN {} ELSE {"transport"})
    /\ UNCHANGED <<runner, turns, toHost, toRunner, auth, calls, hist>>

LoseAuthority ==
    /\ EnvFaults /\ hs # "Done" /\ (lease \/ grant)
    /\ \/ lease' = FALSE /\ UNCHANGED <<grant, clock, leaseExpiry, renewals>>
       \/ grant' = FALSE /\ UNCHANGED <<lease, clock, leaseExpiry, renewals>>
    /\ UNCHANGED <<host, pauseVars, runner, turns, toHost, toRunner, result, calls, hist>>

HostNoticesAuthorityLoss ==
    /\ hs \in Readable
    /\ ~AuthValid
    /\ Fail(IF clock >= MaxCeiling THEN {"lease_ceiling"} ELSE {"authority"})
    /\ UNCHANGED <<runner, turns, toHost, toRunner, auth, calls, hist>>

Deadline ==
    /\ EnvFaults /\ hs # "Done"
    /\ Fail({"deadline"})
    /\ UNCHANGED <<runner, turns, toHost, toRunner, auth, calls, hist>>

\* Single async writer reports transport failure for a queued
\* frame; transitions to Draining, clears G3 ledger, and preserves any
\* already-armed graceCause.
HostWriteFailed ==
    /\ EnvFaults
    /\ hs \in {"Starting", "Open", "Closing", "RefusalPending"}
    /\ rs = "Done" /\ toRunner # <<>>
    /\ EnterTeardown(IF hs = "Starting" THEN "DrainStarting" ELSE "Draining", "drain_grace")
    /\ toRunner' = <<>>
    /\ authTools' = 0
    /\ paused' = FALSE /\ outbox' = <<>>
    /\ UNCHANGED <<inFlight, reqState, shutdownSent, hLastIdleID, idleCbActive, pauses, msgDelivered,
                   runner, turns, toHost, result, auth,
                   consumedTools, retiredTools, toolMismatchRefusals, undeliveredAuth, sawMultiAuth, sawToolMismatch, sawToolMismatchFatal, hist>>

\* Single teardown grace action covering Closing, Committing,
\* RefusalPending, and Draining, firing with the first armed graceCause.
TeardownGraceExpires ==
    /\ EnvFaults
    /\ hs \in {"Committing"} \cup Teardown
    /\ graceCause # "none"
    /\ IF graceCause = "refusal"
         THEN /\ FailDone({})
              /\ UNCHANGED <<runner, toRunner>>
         ELSE /\ toHost = <<>> /\ runnerFail = "none"
              /\ FailDone({graceCause})
              /\ rs' = "Done" /\ rPending' = EmptySlots /\ toRunner' = <<>>
              /\ UNCHANGED <<rModelCalls, rTools, rIdles>>
    /\ UNCHANGED <<turns, toHost, auth, calls, hist>>

-----------------------------------------------------------------------------
(* Runner: pause-unaware transport, turn boundaries, CleanTurnBoundary buffering, and steer resolution *)

Send(t, s, r) ==
    /\ toHost' = Append(toHost, Frame(t, s, r))
    /\ runnerFail' = IF t = "failure" /\ runnerFail = "none" THEN r ELSE runnerFail

ReleaseAtBoundary(pendingAfter, steersAfter, failedAfter) ==
    IF cleanBuffered
      THEN LET nextID == 1
               newLast == Max(rLastMsgID, nextID) IN
           /\ cleanBuffered' = FALSE
           /\ turnActive' = TRUE
           /\ pendingIdleCheck' = FALSE
           /\ pendingCompleted' = FALSE
           /\ rLastMsgID' = newLast
           /\ idRegressed' = (idRegressed \/ newLast < rLastMsgID)
           /\ prematureBoundaryRelease' = (prematureBoundaryRelease \/ ActiveSlots(pendingAfter) # {} \/ steersAfter # {} \/ failedAfter # {})
           /\ sawBoundaryReleased' = TRUE
           /\ UNCHANGED <<toHost, runnerFail, prematureIdle>>
      ELSE /\ cleanBuffered' = FALSE
           /\ turnActive' = FALSE
           /\ pendingIdleCheck' = FALSE
           /\ pendingCompleted' = FALSE
           /\ rLastMsgID' = rLastMsgID
           /\ Send("turn_idle", rLastMsgID, "completed")
           /\ prematureIdle' = (prematureIdle \/ ActiveSlots(pendingAfter) # {} \/ steersAfter # {} \/ failedAfter # {} \/ cleanBuffered)
           /\ UNCHANGED <<idRegressed, prematureBoundaryRelease, sawBoundaryReleased>>

RunnerRead ==
    /\ toRunner # <<>>
    /\ LET f == Head(toRunner) IN
       /\ toRunner' = Tail(toRunner)
       /\ CASE rs = "Done" ->
                 /\ UNCHANGED <<rs, rPending, reqState, turns, toHost, runnerFail,
                                prematureIdle, prematureBoundaryRelease, idRegressed,
                                sawBoundaryReleased, sawDeferredIdle>>
            [] f.type = "start" /\ rs = "Starting" ->
                 \/ /\ rs' = "Open"
                    /\ UNCHANGED <<rPending, reqState, turns, toHost, runnerFail,
                                   prematureIdle, prematureBoundaryRelease, idRegressed,
                                   sawBoundaryReleased, sawDeferredIdle>>
                 \/ \E sr \in StartReasons :
                      /\ rs' = "Done" /\ Send("failure", 0, sr)
                      /\ UNCHANGED <<rPending, reqState, turns,
                                     prematureIdle, prematureBoundaryRelease, idRegressed,
                                     sawBoundaryReleased, sawDeferredIdle>>
            [] f.type = "message" /\ rs = "Open" ->
                 IF f.reason = "clean"
                   THEN IF turnActive \/ ActiveSlots(rPending) # {} \/ cleanBuffered \/ inFlightSteers # {} \/ failedSteers # {} \/ deferredTurnComplete
                          THEN /\ cleanBuffered' = TRUE
                               /\ pendingIdleCheck' = IF ~turnActive /\ inFlightSteers = {} /\ failedSteers = {} /\ ~deferredTurnComplete THEN TRUE ELSE pendingIdleCheck
                               /\ UNCHANGED <<rs, rPending, reqState, turnActive, pendingCompleted, inFlightSteers, failedSteers, deferredTurnComplete, rLastMsgID,
                                              toHost, runnerFail, prematureIdle, prematureBoundaryRelease, idRegressed,
                                              sawBoundaryReleased, sawDeferredIdle>>
                          ELSE LET newLast == Max(rLastMsgID, f.slot) IN
                               /\ turnActive' = TRUE
                               /\ pendingIdleCheck' = FALSE
                               /\ pendingCompleted' = FALSE
                               /\ rLastMsgID' = newLast
                               /\ idRegressed' = (idRegressed \/ newLast < rLastMsgID)
                               /\ UNCHANGED <<rs, rPending, reqState, cleanBuffered, inFlightSteers, failedSteers, deferredTurnComplete,
                                              toHost, runnerFail, prematureIdle, prematureBoundaryRelease,
                                              sawBoundaryReleased, sawDeferredIdle>>
                   ELSE \* Immediate steer message: overtakes buffered clean-boundary messages.
                        LET newLast == Max(rLastMsgID, f.slot) IN
                        /\ rLastMsgID' = newLast
                        /\ idRegressed' = (idRegressed \/ newLast < rLastMsgID)
                        /\ pendingIdleCheck' = FALSE
                        /\ pendingCompleted' = FALSE
                        /\ IF turnActive
                             THEN /\ inFlightSteers' = inFlightSteers \cup {f.slot}
                                  /\ UNCHANGED <<turnActive, failedSteers, deferredTurnComplete>>
                           ELSE IF inFlightSteers # {} \/ failedSteers # {} \/ deferredTurnComplete
                             THEN /\ failedSteers' = failedSteers \cup {f.slot}
                                  /\ UNCHANGED <<turnActive, inFlightSteers, deferredTurnComplete>>
                           ELSE /\ turnActive' = TRUE
                                /\ UNCHANGED <<inFlightSteers, failedSteers, deferredTurnComplete>>
                        /\ UNCHANGED <<rs, rPending, reqState, cleanBuffered, toHost, runnerFail,
                                       prematureIdle, prematureBoundaryRelease,
                                       sawBoundaryReleased, sawDeferredIdle>>
            [] f.type \in {"reply", "request_error"} /\ rs = "Open" /\ f.slot \in Slots /\ rPending[f.slot] # "none" ->
                 LET nextPending == [rPending EXCEPT ![f.slot] = "none"] IN
                 /\ rPending' = nextPending
                 /\ reqState' = [reqState EXCEPT ![f.slot] = "none"]
                 /\ IF ~turnActive /\ inFlightSteers = {} /\ failedSteers = {} /\ ~deferredTurnComplete /\ pendingIdleCheck /\ ActiveSlots(nextPending) = {}
                      THEN /\ ReleaseAtBoundary(nextPending, inFlightSteers, failedSteers)
                           /\ sawDeferredIdle' = TRUE
                           /\ UNCHANGED <<rs, inFlightSteers, failedSteers, deferredTurnComplete>>
                      ELSE /\ UNCHANGED <<rs, turns, toHost, runnerFail,
                                          prematureIdle, prematureBoundaryRelease, idRegressed,
                                          sawBoundaryReleased, sawDeferredIdle>>
            [] f.type = "refuse" /\ rs = "Open" /\ f.slot \in Slots /\ rPending[f.slot] # "none" ->
                 /\ rs' = "Done" /\ rPending' = EmptySlots /\ Send("failure", 0, "refused")
                 /\ UNCHANGED <<reqState, turns, prematureIdle, prematureBoundaryRelease, idRegressed,
                                sawBoundaryReleased, sawDeferredIdle>>
            [] f.type = "shutdown" /\ rs = "Open" ->
                 /\ rs' = "Closing" /\ rPending' = EmptySlots
                 /\ UNCHANGED <<reqState, turns, toHost, runnerFail, prematureIdle, prematureBoundaryRelease, idRegressed,
                                sawBoundaryReleased, sawDeferredIdle>>
            [] OTHER ->
                 /\ rs' = "Done" /\ rPending' = EmptySlots /\ Send("failure", 0, "protocol")
                 /\ UNCHANGED <<reqState, turns, prematureIdle, prematureBoundaryRelease, idRegressed,
                                sawBoundaryReleased, sawDeferredIdle>>
    /\ UNCHANGED <<hs, inFlight, shutdownSent, hLastIdleID, idleCbActive, graceCause, pauseVars, rModelCalls, rTools, rIdles, result, auth, calls, actionPastExpiry, expiredDeadlineHit,
                   msgSent, admitAuth, cliOOMPost, recordedEnd, faulty, bogusRead, bogusStates,
                   forgedToolDispatched, refuseUnauth, drainRead, obsFail, reqErrSeen, toolRan, forgedRefused,
                   sawConcurrent, crossedShutdown, steerObs, leaseCeilingHit, pauseObs, undefined>>

\* CLI completes its active turn: defers boundary release / turn_idle while any
\* Codex steer RPC, queued failed fallback steer, or pending host request is
\* still active.
CliTurnCompletes ==
    /\ hs # "Done" /\ rs = "Open" /\ turnActive
    /\ IF inFlightSteers # {}
         THEN /\ turnActive' = FALSE
              /\ deferredTurnComplete' = TRUE
              /\ UNCHANGED <<pendingIdleCheck, pendingCompleted, cleanBuffered, inFlightSteers, failedSteers, rLastMsgID,
                             toHost, runnerFail, prematureIdle, prematureBoundaryRelease,
                             idRegressed, sawBoundaryReleased, steerObs>>
       ELSE IF failedSteers # {}
         THEN LET next == MinSet(failedSteers) IN
              /\ turnActive' = TRUE
              /\ failedSteers' = failedSteers \ {next}
              /\ deferredTurnComplete' = FALSE
              /\ pendingIdleCheck' = FALSE
              /\ pendingCompleted' = FALSE
              /\ fallbackOrderBad' = (fallbackOrderBad \/ (\E other \in failedSteers : other < next))
              /\ UNCHANGED <<cleanBuffered, inFlightSteers, rLastMsgID,
                             toHost, runnerFail, prematureIdle, prematureBoundaryRelease,
                             idRegressed, sawBoundaryReleased,
                             sawSteerResolved, sawMultiSteer, sawMixedSteerFallback, sawFailedFallbackFIFO>>
       ELSE IF ActiveSlots(rPending) # {}
         THEN /\ turnActive' = FALSE
              /\ pendingIdleCheck' = TRUE
              /\ pendingCompleted' = TRUE
              /\ UNCHANGED <<cleanBuffered, inFlightSteers, failedSteers, deferredTurnComplete, rLastMsgID,
                             toHost, runnerFail, prematureIdle, prematureBoundaryRelease,
                             idRegressed, sawBoundaryReleased, steerObs>>
       ELSE /\ ReleaseAtBoundary(rPending, inFlightSteers, failedSteers)
            /\ UNCHANGED <<inFlightSteers, failedSteers, deferredTurnComplete, steerObs>>
    /\ UNCHANGED <<host, pauseVars, runner, toRunner, result, auth, calls, actionPastExpiry, expiredDeadlineHit,
                   msgSent, admitAuth, cliOOMPost, recordedEnd, faulty, bogusRead, bogusStates,
                   forgedToolDispatched, refuseUnauth, drainRead, obsFail, reqErrSeen, toolRan, forgedRefused,
                   sawConcurrent, crossedShutdown, sawDeferredIdle, leaseCeilingHit, pauseObs, undefined>>

\* Codex turn/steer RPC resolves out of arbitrary in-flight order.
CliSteerResolves ==
    /\ hs # "Done" /\ rs = "Open" /\ inFlightSteers # {}
    /\ \E sid \in inFlightSteers :
       LET rem == inFlightSteers \ {sid} IN
       /\ inFlightSteers' = rem
       /\ sawSteerResolved' = TRUE
       /\ sawMultiSteer' = (sawMultiSteer \/ Cardinality(inFlightSteers) >= 2)
       /\ \/ \* Steer sid succeeded.
             IF deferredTurnComplete /\ rem = {}
               THEN IF failedSteers # {}
                      THEN LET next == MinSet(failedSteers) IN
                           /\ failedSteers' = failedSteers \ {next}
                           /\ deferredTurnComplete' = FALSE
                           /\ turnActive' = TRUE
                           /\ pendingIdleCheck' = FALSE
                           /\ pendingCompleted' = FALSE
                           /\ sawMixedSteerFallback' = TRUE
                           /\ fallbackOrderBad' = (fallbackOrderBad \/ (\E other \in failedSteers : other < next) \/ rem # {})
                           /\ UNCHANGED <<cleanBuffered, rLastMsgID, toHost, runnerFail,
                                          prematureIdle, prematureBoundaryRelease, idRegressed,
                                          sawBoundaryReleased, sawFailedFallbackFIFO>>
                      ELSE /\ deferredTurnComplete' = FALSE
                           /\ UNCHANGED <<failedSteers, fallbackOrderBad, sawMixedSteerFallback, sawFailedFallbackFIFO>>
                           /\ IF ActiveSlots(rPending) # {}
                                THEN /\ pendingIdleCheck' = TRUE
                                     /\ pendingCompleted' = TRUE
                                     /\ UNCHANGED <<turnActive, cleanBuffered, rLastMsgID,
                                                    toHost, runnerFail, prematureIdle,
                                                    prematureBoundaryRelease, idRegressed, sawBoundaryReleased>>
                                ELSE ReleaseAtBoundary(rPending, rem, failedSteers)
               ELSE UNCHANGED <<turnActive, pendingIdleCheck, pendingCompleted, cleanBuffered, failedSteers, deferredTurnComplete, rLastMsgID,
                                toHost, runnerFail, prematureIdle, prematureBoundaryRelease,
                                idRegressed, sawBoundaryReleased, fallbackOrderBad, sawMixedSteerFallback, sawFailedFallbackFIFO>>
          \/ \* Steer sid failed (raced turn completion): queue fallback and wait for all remaining steers.
             LET nextFailed == failedSteers \cup {sid} IN
             IF deferredTurnComplete /\ rem = {}
               THEN LET next == MinSet(nextFailed) IN
                    /\ failedSteers' = nextFailed \ {next}
                    /\ deferredTurnComplete' = FALSE
                    /\ turnActive' = TRUE
                    /\ pendingIdleCheck' = FALSE
                    /\ pendingCompleted' = FALSE
                    /\ sawFailedFallbackFIFO' = (sawFailedFallbackFIFO \/ (Cardinality(nextFailed) >= 2 /\ next = MinSet(nextFailed)))
                    /\ fallbackOrderBad' = (fallbackOrderBad \/ (\E other \in nextFailed : other < next) \/ rem # {})
                    /\ UNCHANGED <<cleanBuffered, rLastMsgID, toHost, runnerFail,
                                   prematureIdle, prematureBoundaryRelease, idRegressed,
                                   sawBoundaryReleased, sawMixedSteerFallback>>
             ELSE IF ~turnActive /\ ~deferredTurnComplete /\ rem = {}
               THEN LET next == MinSet(nextFailed) IN
                    /\ failedSteers' = nextFailed \ {next}
                    /\ turnActive' = TRUE
                    /\ pendingIdleCheck' = FALSE
                    /\ pendingCompleted' = FALSE
                    /\ fallbackOrderBad' = (fallbackOrderBad \/ (\E other \in nextFailed : other < next) \/ rem # {})
                    /\ UNCHANGED <<cleanBuffered, deferredTurnComplete, rLastMsgID, toHost, runnerFail,
                                   prematureIdle, prematureBoundaryRelease, idRegressed,
                                   sawBoundaryReleased, sawMixedSteerFallback, sawFailedFallbackFIFO>>
             ELSE /\ failedSteers' = nextFailed
                  /\ UNCHANGED <<turnActive, pendingIdleCheck, pendingCompleted, cleanBuffered, deferredTurnComplete, rLastMsgID,
                                 toHost, runnerFail, prematureIdle, prematureBoundaryRelease,
                                 idRegressed, sawBoundaryReleased, fallbackOrderBad, sawMixedSteerFallback, sawFailedFallbackFIFO>>
    /\ UNCHANGED <<host, pauseVars, runner, toRunner, result, auth, calls, actionPastExpiry, expiredDeadlineHit,
                   msgSent, admitAuth, cliOOMPost, recordedEnd, faulty, bogusRead, bogusStates,
                   forgedToolDispatched, refuseUnauth, drainRead, obsFail, reqErrSeen, toolRan, forgedRefused,
                   sawConcurrent, crossedShutdown, sawDeferredIdle, leaseCeilingHit, pauseObs, undefined>>

\* CLI sends concurrent infer or tool requests up to MaxConcurrency, or emits initial ready-idle.
CliActivity ==
    /\ rs = "Open"
    /\ \/ /\ FreeSlots(rPending) # {}
          /\ LET s == CHOOSE x \in FreeSlots(rPending) : \A y \in FreeSlots(rPending) : x <= y IN
               \/ /\ rModelCalls < MaxModelCalls /\ rModelCalls + rTools < (IF MaxPauses > 0 THEN 2 ELSE 3)
                  /\ rPending' = [rPending EXCEPT ![s] = "infer"]
                  /\ rModelCalls' = rModelCalls + 1
                  /\ Send("infer", s, "none")
                  /\ UNCHANGED <<rTools, rIdles>>
               \/ /\ MaxPauses = 0 /\ rModelCalls > 0 /\ rTools < 2 /\ rModelCalls + rTools < 3
                  /\ rPending' = [rPending EXCEPT ![s] = "tool"]
                  /\ rTools' = rTools + 1
                  /\ Send("tool", s, "none")
                  /\ UNCHANGED <<rModelCalls, rIdles>>
       \/ /\ ~turnActive /\ inFlightSteers = {} /\ failedSteers = {} /\ ~deferredTurnComplete
          /\ ActiveSlots(rPending) = {} /\ ~cleanBuffered /\ msgDelivered = 0 /\ rIdles < 1
          /\ rIdles' = rIdles + 1
          /\ Send("turn_idle", rLastMsgID, "ready")
          /\ UNCHANGED <<rPending, rModelCalls, rTools>>
    /\ UNCHANGED <<host, pauseVars, rs, turns, toRunner, result, auth, calls, actionPastExpiry, expiredDeadlineHit, msgSent,
                   admitAuth, cliOOMPost, recordedEnd, faulty, bogusRead, bogusStates, forgedToolDispatched,
                   refuseUnauth, prematureIdle, prematureBoundaryRelease, idRegressed,
                   drainRead, obsFail, reqErrSeen, toolRan, forgedRefused,
                   sawConcurrent, crossedShutdown, sawBoundaryReleased, steerObs,
                   sawDeferredIdle, leaseCeilingHit, pauseObs, undefined>>

CliEnds ==
    /\ \E kind \in EndReasons :
         \/ /\ rs = "Open"
            /\ rs' = "Done" /\ rPending' = EmptySlots /\ Send("failure", 0, kind)
            /\ UNCHANGED cliOOMPost
         \/ /\ rs = "Closing"
            /\ rs' = "Done" /\ rPending' = EmptySlots /\ Send("exited", 0, kind)
            /\ cliOOMPost' = (kind = "oom")
    /\ UNCHANGED <<host, pauseVars, rModelCalls, rTools, rIdles, turns, toRunner, result, auth, calls, actionPastExpiry,
                   expiredDeadlineHit, msgSent, admitAuth, recordedEnd, faulty, bogusRead, bogusStates,
                   forgedToolDispatched, refuseUnauth, prematureIdle, prematureBoundaryRelease, idRegressed,
                   drainRead, obsFail, reqErrSeen, toolRan, forgedRefused,
                   sawConcurrent, crossedShutdown, sawBoundaryReleased, steerObs,
                   sawDeferredIdle, leaseCeilingHit, pauseObs, undefined>>

RunnerCloses ==
    /\ rs = "Closing"
    /\ rs' = "Done" /\ rPending' = EmptySlots /\ Send("exited", 0, "cli_exit")
    /\ UNCHANGED <<host, pauseVars, rModelCalls, rTools, rIdles, turns, toRunner, result, auth, calls, actionPastExpiry,
                   expiredDeadlineHit, msgSent, admitAuth, cliOOMPost, recordedEnd, faulty, bogusRead, bogusStates,
                   forgedToolDispatched, refuseUnauth, prematureIdle, prematureBoundaryRelease, idRegressed,
                   drainRead, obsFail, reqErrSeen, toolRan, forgedRefused,
                   sawConcurrent, crossedShutdown, sawBoundaryReleased, steerObs,
                   sawDeferredIdle, leaseCeilingHit, pauseObs, undefined>>

RunnerCrash ==
    /\ EnvFaults /\ rs # "Done"
    /\ rs' = "Done" /\ rPending' = EmptySlots
    /\ UNCHANGED <<host, pauseVars, rModelCalls, rTools, rIdles, turns, toHost, toRunner, result, auth, calls, hist>>

Finished == hs = "Done" /\ UNCHANGED vars

\* What every action other than the slot's own does to the slot. Pause
\* withdraws a running check (authLane.invalidate); leaving Open, or losing the
\* slot's item, empties the slot (authLane.abandon); opening may start the
\* opening lease renewal pending from the moment `start` is written until a
\* renewal is granted in Open. A direct write or dispatch while it is pending
\* is a fault.
SlotFollows ==
    /\ authz' = IF ~authz.busy \/ hs' # "Open" \/ ~ItemQueued(outbox', authz.item) THEN NoAuthz
                ELSE IF paused' /\ ~paused THEN [authz EXCEPT !.stale = TRUE]
                ELSE authz
    /\ IF hs' \notin {"Starting", "Open"} THEN openRenew' = FALSE
       ELSE IF hs = "Start" THEN openRenew' \in (IF OpeningRenewal /\ MaxRenewals > renewals THEN BOOLEAN ELSE {FALSE})
       ELSE IF openRenew /\ hs = "Open" /\ renewals' > renewals THEN openRenew' = FALSE
       ELSE openRenew' = openRenew
    /\ sawOpenRenew' = (sawOpenRenew \/ (openRenew /\ ~openRenew' /\ hs' = "Open"))
    /\ badCommit' = (badCommit \/ (openRenew /\ hs' = "Open"
                                    /\ (Len(toRunner') > Len(toRunner) \/ ActiveSlots(inFlight') \ ActiveSlots(inFlight) # {})))
    /\ UNCHANGED sawStaleDropped

\* The slot's own commit: the slot empties, and committing a withdrawn
\* authorization, one that predates a pause, or one made during the opening
\* renewal is a fault.
SlotCommit ==
    /\ authz' = NoAuthz
    /\ openRenew' = (openRenew /\ hs' = "Open")
    /\ badCommit' = (badCommit \/ authz.stale \/ authz.epoch # pauses \/ openRenew)
    /\ UNCHANGED <<sawStaleDropped, sawOpenRenew>>

Next ==
    \/ /\ \/ HostStart \/ HostRead \/ HostReadBogus \/ HostSendMessage
          \/ HostPause \/ HostResume
          \/ PauseTimeoutExpires \/ HostIdleCallbackFinishes \/ HostShutdown \/ HostShutdownAuthorized
          \/ HostCommit \/ HostCallbackReturns \/ HostRenewLease \/ HostEOF
          \/ Tick \/ LeaseDeadlineExpires \/ CeilingDeadlineExpires
          \/ LoseAuthority \/ HostNoticesAuthorityLoss \/ Deadline \/ HostWriteFailed \/ TeardownGraceExpires
          \/ RunnerRead \/ CliTurnCompletes \/ CliSteerResolves \/ CliActivity \/ CliEnds \/ RunnerCloses \/ RunnerCrash
       /\ SlotFollows
    \/ HostDrainOutbox /\ SlotCommit
    \/ HostAuthorize \/ HostAuthDropped
    \/ Finished

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Properties *)

Defined == ~undefined
OneOutcome == (outcome # "none") <=> (hs = "Done")
OutcomeStable == [][outcome # "none" => (outcome' = outcome /\ causes' = causes)]_vars
CleanShutdown == outcome = "exited" => (causes = {} /\ cbErr = "none" /\ shutdownSent)
ShutdownAuthorized == outcome = "exited" => AuthValid
DispatchAuthorized == (AllInFlightSlots(inFlight) # {}) => admitAuth
ConcurrencyBounded == Cardinality(BusySlots) <= MaxConcurrency
G3ToolAuthorized == ~forgedToolDispatched
G3OnlyDeliveredAuthorized == ~undeliveredAuth
\* Draining writes nothing more, so it keeps no work and no tool authorization.
DrainKeepsNothing == hs \in Drains => (authTools = 0 /\ outbox = <<>> /\ ~paused)
\* A refusal is not reported as the loss of the box it was told to.
RefusalNotTransport == [][(Refusing /\ hs' = "Done") => "transport" \notin causes']_vars
ToolMismatchBounded == toolMismatchRefusals <= MaxToolMismatches
G6NoStopped == outcome # "stopped"
D7ExpiryWithinCeiling == leaseExpiry <= MaxCeiling
D7NoActionPastExpiry == ~actionPastExpiry
NoStartingRenewal == hs = "Starting" => renewals = 0
NoDispatchAfterShutdown == shutdownSent => ActiveSlots(inFlight) = {}
CallbackErrorsKept == outcome = "failed" => cbHist \subseteq causes
ObservedFailureKept == obsFail # "none" => obsFail \in causes
NoSpuriousFrameError == "frame" \in causes => faulty
BogusDetected == (bogusRead /\ outcome # "none") => (outcome = "failed" /\ "frame" \in causes)
TerminalPrecedence == "transport" \in causes => runnerFail = "none"
PostShutdownOOM ==
    /\ cliOOMPost => causes \cap EndReasons = {}
    /\ (cliOOMPost /\ outcome = "exited" /\ ~faulty) => recordedEnd = "oom"
EndRecorded == outcome = "exited" => recordedEnd \in EndReasons
RefusalAuthorized == ~refuseUnauth
NoPrematureIdle == ~prematureIdle
NoPrematureBoundaryRelease == ~prematureBoundaryRelease
NoStrandedBoundaryMessage ==
    /\ (rs = "Open" /\ cleanBuffered /\ ~turnActive /\ inFlightSteers = {} /\ failedSteers = {} /\ ~deferredTurnComplete) => pendingIdleCheck
    /\ (rs = "Open" /\ ~turnActive /\ inFlightSteers = {} /\ failedSteers = {} /\ ~deferredTurnComplete /\ ActiveSlots(rPending) = {}) => ~cleanBuffered
DeliveredIDMonotonic == hLastIdleID <= msgDelivered /\ rLastMsgID <= msgDelivered /\ ~idRegressed
FallbackSteerOrder == ~fallbackOrderBad
SteersDisjoint == inFlightSteers \cap failedSteers = {}
OneTerminalPerRequest == ~doubleTerminal
NoDispatchWhilePaused == ~dispatchedWhilePaused
IdleAuthorized == ~idleUnauth
ResumeOrderPreserved == ~resumeOrderBad
NoDropsOnPauseResume == (hs = "Open" /\ ~shutdownSent) => (msgDelivered + Cardinality(OutboxMsgs) = msgSent)
GraceArmedInTeardown == hs \in {"Committing"} \cup Teardown => graceCause # "none"
\* The slot is occupied only while Open, and its item is still in the outbox.
AuthzWhileOpen == authz.busy => (hs = "Open" /\ ItemQueued(outbox, authz.item))
\* A withdrawn or pre-pause authorization never commits, and nothing is
\* written or dispatched while the opening renewal runs.
StaleAuthNeverCommitted == ~badCommit
\* The host's refusal of a withdrawn check is never discarded.
RefusalNeverDropped ==
    [][(authz.busy /\ authz.stale /\ ~authz'.busy /\ hs' = "Open") => AuthValid]_vars
\* Nothing is being authorized while the opening renewal runs.
GateShutWhileOpening == openRenew => (hs \in {"Starting", "Open"} /\ ~authz.busy)
\* The shutdown frame is only ever written from Closing.
ShutdownSentInTeardown == shutdownSent => hs \in {"Closing", "Committing", "Draining", "Done"}
GraceCauseStable == [][graceCause # "none" /\ hs # "Done" => graceCause' = graceCause]_vars
ToolMismatchRetiresEachStep ==
    [][toolMismatchRefusals' > toolMismatchRefusals => (retiredTools' > retiredTools /\ authTools' < authTools)]_vars

-----------------------------------------------------------------------------
(* Reachability witnesses: each must be VIOLATED, proving the scenario is reachable. *)
NeverCleanShutdown        == outcome # "exited"
NeverMessageDelivered     == ~(msgDelivered > 0 /\ outcome = "exited")
NeverConcurrentInFlight   == ~sawConcurrent
NeverRequestErrorSurvived == ~(reqErrSeen /\ outcome = "exited")
NeverAuthorizedToolRan    == ~(toolRan /\ outcome = "exited")
NeverMultiToolAuthorized  == ~(sawMultiAuth /\ outcome = "exited")
NeverTwoToolsRan          == ~(consumedTools >= 2 /\ outcome = "exited")
NeverForgedToolRefused    == ~(forgedRefused /\ outcome = "failed")
NeverToolMismatchSurvived == ~(sawToolMismatch /\ outcome = "exited")
NeverToolMismatchBoundFatal == ~(sawToolMismatchFatal /\ outcome = "failed")
NeverLeaseRenewed         == ~(renewals >= 1 /\ outcome = "exited")
NeverRepeatedLeaseRenewal == ~(renewals >= 2 /\ leaseExpiry = MaxCeiling /\ outcome = "exited")
NeverLeaseDeadlineExpired == ~(expiredDeadlineHit /\ "authority" \in causes)
NeverLeaseCeilingHit      == ~(leaseCeilingHit /\ "lease_ceiling" \in causes)
NeverPostShutdownOOM      == ~(outcome = "exited" /\ recordedEnd = "oom")
NeverCleanShutdownWithLateFault == ~(shutdownSent /\ outcome = "exited" /\ lateFaults # {})
NeverClosingGraceExpired  == ~(shutdownSent /\ "shutdown_grace" \in causes /\ outcome = "failed")
NeverDrainingGraceExpired == ~("drain_grace" \in causes /\ outcome = "failed")
NeverCrossedShutdown      == ~(crossedShutdown /\ outcome = "exited")
NeverBoundaryReleased     == ~(sawBoundaryReleased /\ outcome = "exited")
NeverSteerResolved        == ~(sawSteerResolved /\ outcome = "exited")
NeverMultiSteerInFlight   == ~(sawMultiSteer /\ outcome = "exited")
NeverMixedSteerFallback   == ~(sawMixedSteerFallback /\ outcome = "exited")
NeverFailedFallbackFIFO   == ~(sawFailedFallbackFIFO /\ outcome = "exited")
NeverDeferredIdleFired    == ~(sawDeferredIdle /\ outcome = "exited")
NeverDrained              == ~drainRead
NeverBogusStart           == "Start" \notin bogusStates
NeverBogusStarting        == "Starting" \notin bogusStates
NeverBogusOpen            == "Open" \notin bogusStates
NeverBogusClosing         == "Closing" \notin bogusStates
NeverBogusRefusalPending  == "RefusalPending" \notin bogusStates
NeverBogusDraining        == "Draining" \notin bogusStates
NeverHeldReplyReleased    == ~(sawHeldReply /\ sawHeldReplyReleased /\ outcome = "exited")
NeverQueuedReqDispatched  == ~(sawQueuedReq /\ sawQueuedReqDispatched /\ outcome = "exited")
NeverQueuedMsgDelivered   == ~(sawQueuedMsg /\ sawQueuedMsgDelivered /\ outcome = "exited")
NeverRenewWhilePaused     == ~(sawRenewWhilePaused /\ outcome = "exited")
NeverPauseTimeoutShutdown == ~(sawPauseTimeout /\ outcome = "exited")
NeverTerminateWhilePaused == ~(sawTerminateWhilePaused /\ outcome = "exited")
NeverIdleAuthorized       == ~(sawIdleAuth /\ outcome = "exited")
NeverStaleAuthDropped     == ~(sawStaleDropped /\ outcome = "exited")
NeverOpeningRenewal       == ~(sawOpenRenew /\ outcome = "exited")

=============================================================================
