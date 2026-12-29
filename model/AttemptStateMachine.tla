---------------------------- MODULE AttemptStateMachine ----------------------------
(***************************************************************************)
(* AgentTether attempt state machine.                                      *)
(*                                                                         *)
(* Parties: the host; the runner's single event loop; the CLI; a faulty-   *)
(* runner injector; the environment (authority loss, deadline, grace).     *)
(* Two asynchronous FIFO channels connect host and runner, so every host   *)
(* write can cross every runner event. A host write fails nondeterminis-   *)
(* tically once the runner has gone (closed pipe), and the runner can      *)
(* crash without a terminal frame (EOF).                                   *)
(*                                                                         *)
(* Authority has two parts, in this protocol: `lease` (CheckLease) and     *)
(* `grant`; Check needs both, while a question stop needs only the lease,  *)
(* because Check would reject the pending question itself.                 *)
(*                                                                         *)
(* Warm checkouts pre-start a box with ceiling `BoxDeadline` and idle      *)
(* watchdog lease `leaseExp = LeaseWindow` (`rLease = "idle"`). Time       *)
(* progresses via discrete ticks (`now`), and a live runner cannot make    *)
(* forward progress once `now >= effDL` or `now >= leaseExp`. On `start`,  *)
(* the box rejects any `deadline_ms` exceeding `BoxDeadline` or already    *)
(* elapsed (`dl <= now`), requires PID 1 guard confirmation (`guardOK`)    *)
(* before opening (failing closed on guard pipe/ack failure), tightens     *)
(* `effDL` monotonically to `min(effDL, dl)`, and resets only its          *)
(* box-local watchdog lease (`leaseExp' = now + LeaseWindow`). Heartbeats  *)
(* renew `leaseExp` while the host lease holds, without ever extending     *)
(* `effDL` or host authority.                                              *)
(*                                                                         *)
(* A terminal frame carries a reason and an abstract evidence bit: `ev`    *)
(* is TRUE when the reason agrees with the evidence the frame carries      *)
(* (for a CLI end, the signal and the OOM-kill counts). A correct runner   *)
(* always sends TRUE; the host rejects FALSE as a frame error.             *)
(*                                                                         *)
(* Code mode (E1-E6): a verified model call may authorize a sandbox-local  *)
(* program (`local`), opening a bounded grant (`grantActive`, `grantRem`,  *)
(* `grantExpired`) for program-originated host tool calls (`prog_tool`     *)
(* carrying tool/schema validity). Interpreter exit (`local_exit`) is      *)
(* separated from output draining (`LocalDraining` -> `local_output` ->    *)
(* `local_audit`): `local_exit` immediately invalidates the grant and      *)
(* cancels any queued or in-flight nested callback (`Dispatching` with     *)
(* `returnToLocal`), while drained `local_output` and final `local_audit`  *)
(* remain accepted until the local execution finishes. Calls outside the   *)
(* grant (budget exhausted, expired, exited, or invalid tool/schema) are   *)
(* refused. Grants close on program exit, refusal, stop, and teardown.     *)
(*                                                                         *)
(* The host asks authority twice for a tool callback: once when it admits  *)
(* the request and again at the instant it invokes the callback            *)
(* (`HostInvokeTool`), through the same lease controller. Authority can be *)
(* lost between the two; the callback then never runs. `callAuthOK`        *)
(* records that authority held when it was invoked. A model callback is    *)
(* admitted and invoked in one step, so its dispatch-time check is the     *)
(* admission check (`DispatchAuthorized`).                                 *)
(*                                                                         *)
(* Not modelled: heartbeat contents, acks and egress (reader-level frame checks    *)
(* that end the attempt with a frame error, covered by implementation      *)
(* tests); message contents; the provider and tool side effects.           *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS MaxTurns, MaxGrantCalls, EnvFaults

VARIABLES
    hs, pendingKind, commitTo,           \* host
    rs, nextKind, rTurns,                \* runner
    toHost, toRunner,                    \* channels
    outcome, causes, cbErr,              \* result
    lease, grant,                        \* authority
    admitAuth, commitAuth,               \* history: authority at admission / commitment
    runnerFail,                          \* history: first failure reason the runner sent
    cliOOMPost, recordedEnd,             \* CLI OOM after closing; the CLI end reason the host recorded on acceptance
    faulty,                              \* a bogus frame was injected
    bogusRead,                           \* the host read a bogus frame
    lateRefused,                         \* the runner refused a late request locally
    hbStopped,                           \* a heartbeat write failed; heartbeats stopped
    eofInRefusal, crossedFinal, commitRefused, leaseOnlyStop,  \* witness history
    cbReturned,                          \* what the last admitted callback returned
    cbHist,                              \* every retained error a callback returned or yielded late
    obsFail,                             \* the last authoritative failure reason the host read
    qPub,                                \* the admitted tool published a pending question
    bogusStates,                         \* host states in which a bogus frame was read
    refuseUnauth,                        \* a refuse was written without authority
    pubAuth,                             \* Check passed when the question was published
    hbCross, drainRead, obsAuth,         \* witness history: heartbeat failed with frames queued; Draining read a failure; authority at observation
    now, hostDL, effDL, leaseExp, rLease, guardOK, \* logical clock, deadline ceiling, watchdog lease, PID 1 guard ack
    guardFailed, warmTightened, leaseReset, extendedRejected, tightDeadlineFired, hbRenewed, \* warm-checkout and heartbeat witnesses
    undefined,                           \* a frame met no rule
    modelCallPending, grantActive, grantRem, grantFromModel, grantExpired, progReqValid, localInFlight, progExited, returnToLocal, toolDispatched, callAuthOK, \* E4/E5/E6 grant & local state
    progReplyPending, outSent,           \* runner-side nested prog tracking and output bound
    grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued \* E4-E6 reachability witnesses

BoxDeadline == 3
LeaseWindow == 2

host   == <<hs, pendingKind, commitTo>>
runner == <<rs, nextKind, rTurns, progReplyPending, outSent>>
result == <<outcome, causes, cbErr, cbHist>>
bounds == <<now, hostDL, effDL, leaseExp, rLease, guardOK, guardFailed, warmTightened, leaseReset, extendedRejected, tightDeadlineFired, hbRenewed>>
prog   == <<modelCallPending, grantActive, grantRem, grantFromModel, grantExpired, progReqValid, localInFlight, progExited, returnToLocal, toolDispatched, callAuthOK,
            grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>
hist   == <<admitAuth, commitAuth, runnerFail, cliOOMPost, recordedEnd, faulty, undefined,
           bogusRead, lateRefused, hbStopped, eofInRefusal, crossedFinal, commitRefused, leaseOnlyStop, hbCross, drainRead, obsAuth, cbReturned, obsFail, qPub, bogusStates, refuseUnauth, pubAuth>>
vars   == <<host, runner, toHost, toRunner, result, lease, grant, bounds, hist, prog>>

\* Runner states after a successful start (the runner has opened).
OpenStates == {"Open", "Busy", "Closing", "Local", "ProgBusy", "LocalDraining"}

RunnerExpired == now >= effDL \/ now >= leaseExp

Frame(t, r) == [type |-> t, reason |-> r, ev |-> TRUE, bogus |-> FALSE, dl |-> 0]
StartFrame(d) == [type |-> "start", reason |-> "none", ev |-> TRUE, bogus |-> FALSE, dl |-> d]
Bogus(t, r, e) == [type |-> t, reason |-> r, ev |-> e, bogus |-> TRUE, dl |-> 0]

\* Failure reasons that only the start phase produces: a start-frame
\* mismatch and a failed pre-spawn sandbox check.
StartReasons == {"start", "sandbox"}
\* How a CLI ends; the same two reasons before and after the closing state.
EndReasons == {"cli_exit", "oom"}
\* The rest of the closed failure-reason set, accepted in every readable state.
AnytimeReasons == {"listener", "concurrency", "protocol"} \cup EndReasons

Init ==
    /\ hs = "Start" /\ pendingKind = "none" /\ commitTo = "none"
    /\ rs = "Starting" /\ nextKind = "infer" /\ rTurns = 0 /\ progReplyPending = FALSE /\ outSent = FALSE
    /\ toHost = <<>> /\ toRunner = <<>>
    /\ outcome = "none" /\ causes = {} /\ cbErr = "none"
    /\ lease = TRUE /\ grant = TRUE
    /\ now = 0 /\ hostDL = 0 /\ effDL = BoxDeadline /\ leaseExp = LeaseWindow /\ rLease = "idle" /\ guardOK = FALSE
    /\ guardFailed = FALSE /\ warmTightened = FALSE /\ leaseReset = FALSE /\ extendedRejected = FALSE /\ tightDeadlineFired = FALSE /\ hbRenewed = FALSE
    /\ admitAuth = TRUE /\ commitAuth = TRUE /\ runnerFail = "none"
    /\ cliOOMPost = FALSE /\ recordedEnd = "none" /\ faulty = FALSE /\ undefined = FALSE
    /\ bogusRead = FALSE /\ lateRefused = FALSE /\ hbStopped = FALSE
    /\ eofInRefusal = FALSE /\ crossedFinal = FALSE /\ commitRefused = FALSE /\ leaseOnlyStop = FALSE
    /\ hbCross = FALSE /\ drainRead = FALSE /\ obsAuth = FALSE /\ cbReturned = "none"
    /\ cbHist = {} /\ obsFail = "none" /\ qPub = FALSE /\ bogusStates = {} /\ refuseUnauth = FALSE /\ pubAuth = TRUE
    /\ modelCallPending = FALSE /\ grantActive = FALSE /\ grantRem = 0 /\ grantFromModel = FALSE
    /\ grantExpired = FALSE /\ progReqValid = FALSE /\ localInFlight = FALSE /\ progExited = FALSE
    /\ returnToLocal = FALSE /\ toolDispatched = FALSE /\ callAuthOK = TRUE
    /\ grantUsed = FALSE /\ grantRefused = FALSE /\ grantExpiredRefused = FALSE /\ schemaRefused = FALSE
    /\ progEndedOK = FALSE /\ progErrSeen = FALSE /\ outDuringDispatch = FALSE /\ outAfterExit = FALSE
    /\ termDuringDispatch = FALSE /\ exitCancelsQueued = FALSE

Retained(e) == IF e \in {"ambiguous", "fault", "invalid"} THEN {e} ELSE {}

CloseGrantOnTeardown ==
    /\ grantActive' = FALSE /\ grantRem' = 0 /\ grantFromModel' = FALSE
    /\ grantExpired' = FALSE /\ localInFlight' = FALSE /\ progExited' = FALSE /\ returnToLocal' = FALSE /\ toolDispatched' = FALSE
    /\ UNCHANGED <<modelCallPending, progReqValid, callAuthOK, grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>

\* Failing joins the originating cause with the retained callback error. In
\* Dispatching the cancelled callback may still return an ambiguous send
\* after cancellation; the completion fence waits for it. Teardown always
\* closes any active program grant.
FailLate(c, lateSet) ==
    \E late \in lateSet :
      LET e == IF late = "none" THEN cbErr ELSE late IN
      /\ hs' = "Done" /\ outcome' = "failed" /\ cbErr' = e
      /\ causes' = causes \cup c \cup Retained(e)
      /\ cbHist' = cbHist \cup Retained(late)
      /\ CloseGrantOnTeardown
      /\ UNCHANGED <<pendingKind, commitTo>>

\* While a callback is still outstanding (Dispatching), cancelling it may
\* still yield a late independent result: an ambiguous send for a model
\* call, a tool fault for an invoked tool call. The completion fence waits for it.
Outstanding == IF hs # "Dispatching" THEN {"none"}
               ELSE IF pendingKind = "infer" THEN {"none", "ambiguous", "fault"}
               ELSE IF pendingKind = "tool" /\ toolDispatched THEN {"none", "fault"}
               ELSE {"none"}
Fail(c) == FailLate(c, Outstanding)
\* Failure after the callback has returned: nothing late can arrive.
FailDone(c) == FailLate(c, {"none"})

\* A host write: once the runner has gone it may fail, and the host drains. A
\* refusal that could not be written is still how the attempt ends.
Write(f, next) ==
    \/ /\ toRunner' = Append(toRunner, f) /\ hs' = next
    \/ /\ rs = "Done" /\ UNCHANGED toRunner
       /\ hs' = IF next = "RefusalPending" THEN "DrainRefused" ELSE "Draining"

-----------------------------------------------------------------------------
(* Host *)

HostStart ==
    /\ hs = "Start"
    /\ IF lease /\ grant
         THEN /\ \E dl \in (IF EnvFaults THEN {2, 3, 4} ELSE {2, 3}) :
                   /\ Write(StartFrame(dl), "Starting")
                   /\ hostDL' = dl
              /\ UNCHANGED <<pendingKind, commitTo, result, prog, now, effDL, leaseExp, rLease, guardOK, guardFailed, warmTightened, leaseReset, extendedRejected, tightDeadlineFired, hbRenewed>>
         ELSE /\ Fail({"authority"}) /\ UNCHANGED <<toRunner, bounds>>
    /\ UNCHANGED <<runner, toHost, lease, grant, hist>>

Admit(kind) ==
    IF lease /\ grant
      THEN /\ hs' = "Dispatching" /\ pendingKind' = kind /\ admitAuth' = (lease /\ grant)
           /\ UNCHANGED <<commitTo, result, undefined>>
      ELSE /\ Fail({"authority"}) /\ UNCHANGED <<admitAuth, undefined>>

\* A request that crossed the drain: read, never dispatched. It was the one the
\* box may have outstanding.
CrossesDrain ==
    /\ hs' = "Draining"
    /\ UNCHANGED <<pendingKind, commitTo, result, admitAuth, undefined, prog>>

FrameError == Fail({"frame"}) /\ UNCHANGED <<admitAuth, undefined>>

\* Draining, by what the box may still have sent before it could know that the
\* host had stopped: nothing ("Draining"), a failed start or its first request,
\* a request, or a call of its running program. "DrainRefused" drains after the
\* refuse frame itself could not be written.
Drains == {"Draining", "DrainStarting", "DrainWaiting", "DrainLocal", "DrainRefused"}
Refusing == {"RefusalPending", "DrainRefused"}
Readable == {"Starting", "Waiting", "Dispatching", "LocalPending", "StopPending", "FinalPending", "RefusalPending"} \cup Drains
\* The states in which frames about a program that was cut short still arrive.
Crossing == {"RefusalPending", "StopPending", "Draining", "DrainLocal", "DrainRefused"}

\* The host's acceptance rule for a failure frame, by reason and state.
HostFailureOK(f) ==
    /\ f.ev
    /\ IF f.reason = "refused" THEN hs \in Refusing
       ELSE IF f.reason = "sandbox" THEN (hs \in {"Starting", "DrainStarting"} \/ localInFlight)
       ELSE IF f.reason \in StartReasons THEN hs \in {"Starting", "DrainStarting"}
       ELSE f.reason \in AnytimeReasons

\* Writing refuse needs authority: the grant and lease, or only the lease
\* once a question is published. Writing a published stop needs only the lease.
RefuseOK == lease /\ (qPub \/ grant)
StopWriteOK == lease

\* Whether a nested program tool call is currently authorized by its grant.
ProgGrantValid == grantActive /\ grantRem > 0 /\ ~grantExpired /\ ~progExited /\ progReqValid
AllowTermDuringDispatch == TRUE

\* What the host does with one frame f in its current state. The branches
\* are an IF chain, so exactly one applies.
Handle(f) ==
    /\ IF f.type \in {"infer", "tool"}
         THEN IF hs \in {"Starting", "Waiting"}
                THEN /\ Admit(f.type)
                     /\ IF hs' = "Done" THEN TRUE ELSE UNCHANGED prog
              ELSE IF hs \in {"DrainStarting", "DrainWaiting"}
                THEN CrossesDrain
                ELSE FrameError
       ELSE IF f.type = "prog_tool"
         THEN IF hs = "LocalPending" /\ grantActive /\ ~progExited
                THEN /\ Admit("tool")
                     /\ IF hs' = "Done"
                          THEN TRUE
                          ELSE /\ returnToLocal' = TRUE
                               /\ progReqValid' = (f.reason = "valid")
                               /\ toolDispatched' = FALSE
                               /\ UNCHANGED <<modelCallPending, grantActive, grantRem, grantFromModel, grantExpired, localInFlight, progExited, callAuthOK,
                                              grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>
              ELSE IF hs = "DrainLocal" /\ localInFlight /\ ~progExited
                THEN CrossesDrain
                ELSE FrameError
       ELSE IF f.type = "local_output"
         THEN IF localInFlight /\ (hs = "LocalPending" \/ (hs = "Dispatching" /\ returnToLocal))
                THEN /\ outDuringDispatch' = (outDuringDispatch \/ (hs = "Dispatching" /\ returnToLocal))
                     /\ outAfterExit' = (outAfterExit \/ progExited)
                     /\ UNCHANGED <<host, result, admitAuth, undefined, modelCallPending, grantActive, grantRem, grantFromModel, grantExpired, progReqValid, localInFlight, progExited, returnToLocal, toolDispatched, callAuthOK,
                                    grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, termDuringDispatch, exitCancelsQueued>>
              ELSE IF localInFlight /\ hs \in Crossing
                THEN UNCHANGED <<host, result, admitAuth, undefined, prog>>
                ELSE FrameError
       ELSE IF f.type = "local_exit"
         THEN IF localInFlight /\ ~progExited /\ hs \in Crossing
                THEN /\ progExited' = TRUE
                     /\ grantActive' = FALSE /\ grantRem' = 0 /\ grantFromModel' = FALSE /\ grantExpired' = FALSE
                     /\ UNCHANGED <<host, result, admitAuth, undefined, modelCallPending, progReqValid, localInFlight, returnToLocal, toolDispatched, callAuthOK,
                                    grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>
              ELSE IF hs = "LocalPending" /\ localInFlight /\ ~progExited
                THEN \* Interpreter exited before output draining completes: close grant
                     \* immediately while keeping localInFlight so drained output and
                     \* local_audit remain valid.
                     /\ progExited' = TRUE
                     /\ grantActive' = FALSE /\ grantRem' = 0 /\ grantFromModel' = FALSE /\ grantExpired' = FALSE
                     /\ UNCHANGED <<host, result, admitAuth, undefined, modelCallPending, progReqValid, localInFlight, returnToLocal, toolDispatched, callAuthOK,
                                    grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>
              ELSE IF AllowTermDuringDispatch /\ hs = "Dispatching" /\ returnToLocal /\ localInFlight /\ ~progExited
                THEN \* Interpreter exited while a nested program tool dispatch was queued
                     \* or running: immediately invalidate grant and cancel dispatch,
                     \* preserving any published question or independent fault, else
                     \* returning to LocalPending to drain output and await local_audit.
                     /\ termDuringDispatch' = TRUE
                     /\ exitCancelsQueued' = (exitCancelsQueued \/ ~toolDispatched)
                     /\ grantActive' = FALSE /\ grantRem' = 0 /\ grantFromModel' = FALSE /\ grantExpired' = FALSE /\ returnToLocal' = FALSE /\ toolDispatched' = FALSE
                     /\ UNCHANGED <<modelCallPending, progReqValid, callAuthOK, grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit>>
                     /\ IF qPub
                          THEN IF StopWriteOK
                                 THEN /\ Write(Frame("stop", "prog"), "StopPending")
                                      /\ localInFlight' = (hs' \in {"StopPending", "Draining"})
                                      /\ progExited' = (hs' \in {"StopPending", "Draining"})
                                      /\ UNCHANGED <<pendingKind, commitTo, result, admitAuth, undefined>>
                                 ELSE /\ hs' = "Done" /\ outcome' = "failed" /\ causes' = causes \cup {"authority"}
                                      /\ localInFlight' = FALSE /\ progExited' = FALSE
                                      /\ UNCHANGED <<pendingKind, commitTo, cbErr, cbHist, admitAuth, undefined, toRunner>>
                          ELSE \/ \* Cancelled nested callback yields an independent fault (HOST-3).
                                  /\ toolDispatched
                                  /\ IF RefuseOK
                                       THEN /\ cbErr' = "fault" /\ cbHist' = cbHist \cup {"fault"}
                                            /\ Write(Frame("refuse", "prog"), "RefusalPending")
                                            /\ localInFlight' = (hs' \in Refusing)
                                            /\ progExited' = (hs' \in Refusing)
                                            /\ UNCHANGED <<pendingKind, commitTo, outcome, causes, admitAuth, undefined>>
                                       ELSE /\ hs' = "Done" /\ outcome' = "failed" /\ cbErr' = "fault" /\ cbHist' = cbHist \cup {"fault"}
                                            /\ causes' = causes \cup {"authority", "fault"}
                                            /\ localInFlight' = FALSE /\ progExited' = FALSE
                                            /\ UNCHANGED <<pendingKind, commitTo, admitAuth, undefined, toRunner>>
                               \/ \* Cancelled cleanly (or queued before HostInvokeTool): return to LocalPending with grant closed.
                                  /\ hs' = "LocalPending" /\ localInFlight' = TRUE /\ progExited' = TRUE
                                  /\ UNCHANGED <<pendingKind, commitTo, result, admitAuth, undefined, toRunner>>
                ELSE FrameError
       ELSE IF f.type = "local_audit"
         THEN IF localInFlight /\ hs \in Crossing
                THEN /\ grantActive' = FALSE /\ grantRem' = 0 /\ grantFromModel' = FALSE /\ grantExpired' = FALSE /\ localInFlight' = FALSE /\ progExited' = FALSE
                     /\ UNCHANGED <<host, result, admitAuth, undefined, modelCallPending, progReqValid, returnToLocal, toolDispatched, callAuthOK,
                                    grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>
              ELSE IF hs = "LocalPending" /\ localInFlight
                THEN /\ Admit("local_audit")
                     /\ IF hs' = "Done"
                          THEN TRUE
                          ELSE /\ grantActive' = FALSE /\ grantRem' = 0 /\ grantFromModel' = FALSE /\ grantExpired' = FALSE /\ localInFlight' = FALSE /\ progExited' = FALSE /\ returnToLocal' = FALSE /\ toolDispatched' = FALSE
                               /\ UNCHANGED <<modelCallPending, progReqValid, callAuthOK, grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>
              ELSE IF AllowTermDuringDispatch /\ hs = "Dispatching" /\ returnToLocal /\ localInFlight
                THEN \* Direct local_audit arriving during nested dispatch (without prior local_exit).
                     /\ termDuringDispatch' = TRUE
                     /\ grantActive' = FALSE /\ grantRem' = 0 /\ grantFromModel' = FALSE /\ grantExpired' = FALSE /\ localInFlight' = FALSE /\ progExited' = FALSE /\ returnToLocal' = FALSE /\ toolDispatched' = FALSE
                     /\ UNCHANGED <<modelCallPending, progReqValid, callAuthOK, grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, exitCancelsQueued>>
                     /\ IF qPub
                          THEN IF StopWriteOK
                                 THEN /\ Write(Frame("stop", "prog"), "StopPending")
                                      /\ UNCHANGED <<pendingKind, commitTo, result, admitAuth, undefined>>
                                 ELSE /\ hs' = "Done" /\ outcome' = "failed" /\ causes' = causes \cup {"authority"}
                                      /\ UNCHANGED <<pendingKind, commitTo, cbErr, cbHist, admitAuth, undefined, toRunner>>
                          ELSE \/ \* Cancelled nested callback yields an independent fault (HOST-3).
                                  /\ toolDispatched
                                  /\ IF RefuseOK
                                       THEN /\ cbErr' = "fault" /\ cbHist' = cbHist \cup {"fault"}
                                            /\ Write(Frame("refuse", "prog"), "RefusalPending")
                                            /\ UNCHANGED <<pendingKind, commitTo, outcome, causes, admitAuth, undefined>>
                                       ELSE /\ hs' = "Done" /\ outcome' = "failed" /\ cbErr' = "fault" /\ cbHist' = cbHist \cup {"fault"}
                                            /\ causes' = causes \cup {"authority", "fault"}
                                            /\ UNCHANGED <<pendingKind, commitTo, admitAuth, undefined, toRunner>>
                               \/ \* Cancelled nested callback exits cleanly (or had not dispatched); admit local_audit.
                                  /\ IF lease /\ grant
                                       THEN /\ hs' = "Dispatching" /\ pendingKind' = "local_audit" /\ admitAuth' = TRUE
                                            /\ UNCHANGED <<commitTo, result, undefined, toRunner>>
                                       ELSE /\ hs' = "Done" /\ outcome' = "failed" /\ causes' = causes \cup {"authority"}
                                            /\ UNCHANGED <<pendingKind, commitTo, cbErr, cbHist, admitAuth, undefined, toRunner>>
                ELSE FrameError
       ELSE IF f.type = "failure"
         THEN IF HostFailureOK(f) THEN Fail({f.reason}) /\ UNCHANGED <<admitAuth, undefined>> ELSE FrameError
       ELSE IF f.type = "stopped" /\ hs = "StopPending"
         THEN /\ hs' = "Committing" /\ commitTo' = "stopped"
              /\ localInFlight' = FALSE /\ progExited' = FALSE
              /\ UNCHANGED <<pendingKind, result, admitAuth, undefined, modelCallPending, grantActive, grantRem, grantFromModel, grantExpired, progReqValid, returnToLocal, toolDispatched, callAuthOK,
                             grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>
       ELSE IF f.type = "exited" /\ hs = "FinalPending" /\ f.ev /\ f.reason \in EndReasons
         THEN /\ hs' = "Committing" /\ commitTo' = "accepted"
              /\ UNCHANGED <<pendingKind, result, admitAuth, undefined, prog>>
       ELSE IF f.type \in {"stopped", "exited", "junk"}
         THEN FrameError
       ELSE /\ undefined' = TRUE /\ UNCHANGED <<host, result, admitAuth, prog>>
    /\ IF ~(AllowTermDuringDispatch /\ hs = "Dispatching" /\ returnToLocal /\ localInFlight /\ (f.type = "local_audit" \/ (f.type = "local_exit" /\ ~progExited)))
         THEN UNCHANGED toRunner ELSE TRUE
    /\ recordedEnd' = IF f.type = "exited" /\ hs = "FinalPending" /\ f.ev /\ f.reason \in EndReasons
                      THEN f.reason ELSE recordedEnd
    /\ cbReturned' = IF f.type \in {"infer", "tool", "prog_tool", "local_audit"} /\ ~(hs \in {"RefusalPending", "StopPending"}) THEN "none" ELSE cbReturned
    /\ qPub' = IF f.type \in {"infer", "tool", "prog_tool"} \/ (f.type = "local_audit" /\ hs = "LocalPending") \/ (f.type \in {"local_exit", "local_audit"} /\ hs = "Dispatching" /\ returnToLocal /\ localInFlight /\ ~qPub) THEN FALSE ELSE qPub
    /\ bogusRead' = (bogusRead \/ f.bogus)
    /\ obsFail' = IF f.type = "failure" /\ ~f.bogus THEN f.reason ELSE obsFail
    /\ drainRead' = (drainRead \/ (hs \in Drains /\ f.type = "failure" /\ ~f.bogus))
    /\ obsAuth' = IF f.type \in {"stopped", "exited"} /\ hs \in {"StopPending", "FinalPending"}
                  THEN (IF hs = "StopPending" THEN lease ELSE lease /\ grant) ELSE obsAuth
    /\ crossedFinal' = (crossedFinal \/ (hs = "FinalPending" /\ f.type = "failure"))
    /\ leaseOnlyStop' = (leaseOnlyStop \/ (hs # "StopPending" /\ hs' = "StopPending" /\ ~grant))
    /\ refuseUnauth' = (refuseUnauth \/ (toRunner' # toRunner /\ toRunner'[Len(toRunner')].type = "refuse" /\ ~RefuseOK))
    /\ UNCHANGED <<runner, lease, grant, bounds, commitAuth, runnerFail, cliOOMPost,
                   lateRefused, hbStopped, eofInRefusal, commitRefused, hbCross, pubAuth>>

HostRead ==
    /\ hs \in Readable /\ toHost # <<>>
    /\ toHost' = Tail(toHost)
    /\ Handle(Head(toHost))
    /\ UNCHANGED <<faulty, bogusStates>>

\* A faulty runner: one frame that the host's current state does not accept
\* arrives at the head of the channel, in any readable state. ValidIn is the
\* protocol's rule, written independently of the host's Handle.
ValidIn(f, st) ==
    \/ f.type \in {"infer", "tool"} /\ st \in {"Starting", "Waiting", "DrainStarting", "DrainWaiting"}
    \/ f.type = "prog_tool" /\ st = "LocalPending" /\ grantActive /\ ~progExited
    \/ f.type = "prog_tool" /\ st = "DrainLocal" /\ localInFlight /\ ~progExited
    \/ f.type = "local_output" /\ localInFlight /\ (st = "LocalPending" \/ (st = "Dispatching" /\ returnToLocal) \/ st \in Crossing)
    \/ f.type = "local_exit" /\ localInFlight /\ ~progExited /\ (st \in {"LocalPending"} \cup Crossing \/ (st = "Dispatching" /\ returnToLocal))
    \/ f.type = "local_audit" /\ localInFlight /\ (st \in {"LocalPending"} \cup Crossing \/ (st = "Dispatching" /\ returnToLocal))
    \/ /\ f.type = "failure" /\ f.ev
       /\ f.reason = "refused" => st \in Refusing
       /\ f.reason = "start" => st \in {"Starting", "DrainStarting"}
       /\ f.reason = "sandbox" => (st \in {"Starting", "DrainStarting"} \/ localInFlight)
       /\ f.reason \in {"refused"} \cup StartReasons \cup AnytimeReasons
    \/ f.type = "stopped" /\ st = "StopPending"
    \/ f.type = "exited" /\ st = "FinalPending" /\ f.ev /\ f.reason \in EndReasons
BogusFrames ==
    {Bogus(t, "none", TRUE) : t \in {"infer", "tool", "prog_tool", "local_output", "local_exit", "local_audit", "stopped", "exited", "junk"}}
    \cup {Bogus("failure", "refused", TRUE), Bogus("failure", "start", TRUE), Bogus("failure", "sandbox", TRUE), Bogus("failure", "unknown", TRUE)}
    \cup {Bogus("failure", e, FALSE) : e \in EndReasons} \cup {Bogus("exited", e, FALSE) : e \in EndReasons}

HostReadBogus ==
    /\ hs \in Readable /\ ~faulty
    /\ \E f \in BogusFrames : ~ValidIn(f, hs) /\ Handle(f)
    /\ faulty' = TRUE /\ bogusStates' = bogusStates \cup {hs}
    /\ UNCHANGED toHost

\* Commitment after observation: heartbeats fenced, authority checked, once.
HostCommit ==
    /\ hs = "Committing"
    /\ LET ok == IF commitTo = "stopped" THEN lease ELSE lease /\ grant IN
       IF ok
         THEN /\ hs' = "Done" /\ outcome' = commitTo /\ commitAuth' = TRUE
              /\ CloseGrantOnTeardown
              /\ UNCHANGED <<pendingKind, commitTo, causes, cbErr, cbHist, commitRefused>>
         ELSE /\ Fail({"authority"}) /\ commitRefused' = (commitRefused \/ obsAuth) /\ UNCHANGED commitAuth
    /\ UNCHANGED <<runner, toHost, toRunner, lease, grant, bounds, admitAuth, runnerFail, cliOOMPost, recordedEnd, faulty, undefined,
                   bogusRead, lateRefused, hbStopped, eofInRefusal, crossedFinal, leaseOnlyStop, hbCross, drainRead, obsAuth, cbReturned, obsFail, qPub, bogusStates, refuseUnauth, pubAuth>>

\* The host authorizes and invokes Host.Tool for an admitted tool or prog_tool
\* request. Authorization is recorded at dispatch (callback invocation) so
\* every subsequent outcome (reply, fault, stop, or cancellation) is covered.
\* The dispatch-time authority check passes first: authority lost since
\* admission means the callback never runs.
HostInvokeTool ==
    /\ hs = "Dispatching" /\ pendingKind = "tool" /\ ~toolDispatched
    /\ lease /\ grant   \* dispatch-time authority check (tool)
    /\ IF returnToLocal THEN ProgGrantValid ELSE modelCallPending
    /\ toolDispatched' = TRUE
    /\ callAuthOK' = (callAuthOK /\ lease /\ grant /\ IF returnToLocal
                                     THEN (grantActive /\ grantFromModel /\ grantRem > 0 /\ ~grantExpired /\ ~progExited /\ progReqValid)
                                     ELSE modelCallPending)
    /\ IF returnToLocal
         THEN /\ grantRem' = IF grantRem > 0 THEN grantRem - 1 ELSE 0
              /\ grantUsed' = TRUE
         ELSE UNCHANGED <<grantRem, grantUsed>>
    /\ UNCHANGED <<host, runner, toHost, toRunner, result, lease, grant, bounds, hist,
                   modelCallPending, grantActive, grantFromModel, grantExpired, progReqValid, localInFlight, progExited, returnToLocal,
                   grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>

\* The admitted callback returns; the host checks authority before writing.
\* Admissible outcomes for an admitted request.
CallbackOutcomes ==
    IF pendingKind = "infer" THEN {"reply", "final", "fault", "ambiguous", "invalid"}
    ELSE IF pendingKind = "local_audit" THEN {"reply", "reply_err", "invalid"}
    ELSE IF qPub THEN {"stop", "fault"}
    ELSE IF toolDispatched THEN
           (IF returnToLocal THEN (IF ~grantExpired THEN {"reply", "fault", "invalid"} ELSE {"fault", "invalid"})
            ELSE {"reply", "fault"})
    ELSE IF returnToLocal THEN {"invalid"}
    ELSE IF modelCallPending THEN {"local", "invalid"}
    ELSE {"invalid"}

\* The admitted request ends: its callback returns, or the host rejects it
\* without a callback ("invalid": verification, tool-call equality, grant
\* refusal, turn limit).
HostCallbackReturns ==
    /\ hs = "Dispatching"
    /\ \E r \in CallbackOutcomes :
       /\ cbReturned' = r
       /\ IF r \in {"fault", "ambiguous", "invalid"}
            THEN IF RefuseOK
                   THEN /\ cbErr' = r /\ cbHist' = cbHist \cup {r}
                        /\ Write(Frame("refuse", IF returnToLocal THEN "prog" ELSE "none"), "RefusalPending")
                        /\ callAuthOK' = (callAuthOK /\ ((pendingKind = "tool" /\ r = "fault") => toolDispatched))
                        /\ grantActive' = FALSE /\ grantRem' = 0 /\ grantFromModel' = FALSE /\ grantExpired' = FALSE /\ returnToLocal' = FALSE /\ toolDispatched' = FALSE
                        /\ localInFlight' = (localInFlight /\ returnToLocal /\ hs' \in Refusing)
                        /\ progExited' = (progExited /\ localInFlight /\ returnToLocal /\ hs' \in Refusing)
                        /\ grantRefused' = (grantRefused \/ (returnToLocal /\ r = "invalid"))
                        /\ grantExpiredRefused' = (grantExpiredRefused \/ (returnToLocal /\ r = "invalid" /\ grantExpired))
                        /\ schemaRefused' = (schemaRefused \/ (returnToLocal /\ r = "invalid" /\ ~progReqValid))
                        /\ UNCHANGED <<pendingKind, commitTo, outcome, causes, modelCallPending, progReqValid, grantUsed, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>
                   ELSE /\ hs' = "Done" /\ outcome' = "failed" /\ cbErr' = r /\ cbHist' = cbHist \cup {r}
                        /\ causes' = causes \cup {"authority"} \cup Retained(r)
                        /\ callAuthOK' = (callAuthOK /\ ((pendingKind = "tool" /\ r = "fault") => toolDispatched))
                        /\ grantActive' = FALSE /\ grantRem' = 0 /\ grantFromModel' = FALSE /\ grantExpired' = FALSE /\ localInFlight' = FALSE /\ progExited' = FALSE /\ returnToLocal' = FALSE /\ toolDispatched' = FALSE
                        /\ grantRefused' = (grantRefused \/ (returnToLocal /\ r = "invalid"))
                        /\ grantExpiredRefused' = (grantExpiredRefused \/ (returnToLocal /\ r = "invalid" /\ grantExpired))
                        /\ schemaRefused' = (schemaRefused \/ (returnToLocal /\ r = "invalid" /\ ~progReqValid))
                        /\ UNCHANGED <<pendingKind, commitTo, toRunner, modelCallPending, progReqValid, grantUsed, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>
          ELSE IF r = "stop" /\ ~StopWriteOK THEN FailDone({"authority"}) /\ UNCHANGED toRunner
          ELSE IF r \in {"reply", "final"} /\ ~(lease /\ grant) THEN FailDone({"authority"}) /\ UNCHANGED toRunner
          ELSE IF r = "reply_err" /\ ~(lease /\ grant) THEN FailDone({"authority"}) /\ UNCHANGED toRunner
          ELSE IF r = "local" /\ ~(lease /\ grant) THEN FailDone({"authority"}) /\ UNCHANGED toRunner
          ELSE IF r = "local" THEN
                 \E budget \in 0..MaxGrantCalls :
                   /\ Write(Frame("local", "none"), "LocalPending")
                   /\ IF hs' = "LocalPending"
                        THEN grantActive' = TRUE /\ grantRem' = budget /\ grantFromModel' = modelCallPending /\ grantExpired' = FALSE /\ localInFlight' = TRUE /\ progExited' = FALSE
                        ELSE grantActive' = FALSE /\ grantRem' = 0 /\ grantFromModel' = FALSE /\ grantExpired' = FALSE /\ localInFlight' = FALSE /\ progExited' = FALSE
                   /\ returnToLocal' = FALSE /\ toolDispatched' = FALSE
                   /\ UNCHANGED <<pendingKind, commitTo, result, modelCallPending, progReqValid, callAuthOK, grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>
          ELSE IF pendingKind = "local_audit" THEN
                 /\ Write(Frame("reply", "none"), "Waiting")
                 /\ modelCallPending' = FALSE /\ returnToLocal' = FALSE /\ toolDispatched' = FALSE /\ progEndedOK' = TRUE
                 /\ progErrSeen' = (progErrSeen \/ r = "reply_err")
                 /\ UNCHANGED <<pendingKind, commitTo, result, grantActive, grantRem, grantFromModel, grantExpired, localInFlight, progExited, progReqValid, callAuthOK, grantUsed, grantRefused, grantExpiredRefused, schemaRefused, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>
          ELSE IF returnToLocal /\ r = "reply" THEN
                 /\ Write(Frame("reply", "prog"), "LocalPending")
                 /\ callAuthOK' = (callAuthOK /\ toolDispatched /\ grantActive /\ grantFromModel /\ ~grantExpired /\ ~progExited /\ progReqValid)
                 /\ IF hs' = "LocalPending"
                      THEN grantActive' = grantActive /\ grantFromModel' = grantFromModel /\ grantExpired' = grantExpired /\ localInFlight' = localInFlight /\ progExited' = progExited /\ grantRem' = grantRem
                      ELSE grantActive' = FALSE /\ grantFromModel' = FALSE /\ grantExpired' = FALSE /\ localInFlight' = localInFlight /\ progExited' = progExited /\ grantRem' = 0
                 /\ returnToLocal' = FALSE /\ toolDispatched' = FALSE /\ grantUsed' = TRUE
                 /\ UNCHANGED <<pendingKind, commitTo, result, modelCallPending, progReqValid, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>
          ELSE /\ Write(Frame(r, IF r = "stop" /\ returnToLocal THEN "prog" ELSE "none"), CASE r = "reply" -> "Waiting" [] r = "final" -> "FinalPending" [] r = "stop" -> "StopPending")
               /\ IF pendingKind = "infer" /\ r = "reply"
                    THEN modelCallPending' = TRUE /\ toolDispatched' = FALSE /\ UNCHANGED <<grantActive, grantRem, grantFromModel, grantExpired, progReqValid, localInFlight, progExited, returnToLocal, callAuthOK, grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>
                  ELSE IF pendingKind = "infer" /\ r = "final"
                    THEN modelCallPending' = FALSE /\ toolDispatched' = FALSE /\ UNCHANGED <<grantActive, grantRem, grantFromModel, grantExpired, progReqValid, localInFlight, progExited, returnToLocal, callAuthOK, grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>
                  ELSE IF pendingKind = "tool" /\ r = "reply"
                    THEN /\ callAuthOK' = (callAuthOK /\ toolDispatched /\ modelCallPending)
                         /\ modelCallPending' = FALSE /\ toolDispatched' = FALSE
                         /\ UNCHANGED <<grantActive, grantRem, grantFromModel, grantExpired, progReqValid, localInFlight, progExited, returnToLocal, grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>
                  ELSE \* stop after tool
                    /\ callAuthOK' = (callAuthOK /\ (pendingKind = "tool" => toolDispatched))
                    /\ grantActive' = FALSE /\ grantRem' = 0 /\ grantFromModel' = FALSE /\ grantExpired' = FALSE
                    /\ localInFlight' = (localInFlight /\ returnToLocal /\ hs' \in {"StopPending", "Draining"})
                    /\ progExited' = (progExited /\ localInFlight /\ returnToLocal /\ hs' \in {"StopPending", "Draining"})
                    /\ modelCallPending' = FALSE /\ returnToLocal' = FALSE /\ toolDispatched' = FALSE
                    /\ UNCHANGED <<progReqValid, grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>
               /\ UNCHANGED <<pendingKind, commitTo, result>>
    /\ leaseOnlyStop' = (leaseOnlyStop \/ (hs # "StopPending" /\ hs' = "StopPending" /\ ~grant))
    /\ refuseUnauth' = (refuseUnauth \/ (toRunner' # toRunner /\ toRunner'[Len(toRunner')].type = "refuse" /\ ~RefuseOK))
    /\ UNCHANGED <<runner, toHost, lease, grant, bounds, admitAuth, commitAuth, runnerFail, cliOOMPost, recordedEnd, faulty, undefined,
                   bogusRead, lateRefused, hbStopped, eofInRefusal, crossedFinal, commitRefused, hbCross, drainRead, obsAuth, obsFail, qPub, bogusStates, pubAuth>>

\* The admitted tool publishes a pending question before returning stop.
\* Check must pass at publication; afterwards Check rejects the pending
\* question by design, so only the lease counts.
PublishQuestion ==
    /\ hs = "Dispatching" /\ pendingKind = "tool" /\ toolDispatched /\ ~qPub
    /\ IF returnToLocal THEN (grantActive /\ ~grantExpired /\ ~progExited) ELSE modelCallPending
    /\ lease /\ grant   \* Check passes at publication; afterwards only the lease counts
    /\ qPub' = TRUE /\ pubAuth' = (lease /\ grant)
    /\ callAuthOK' = (callAuthOK /\ toolDispatched /\ IF returnToLocal THEN (grantActive /\ grantFromModel /\ ~grantExpired /\ ~progExited /\ progReqValid) ELSE modelCallPending)
    /\ UNCHANGED <<host, runner, toHost, toRunner, result, lease, grant, bounds, admitAuth, commitAuth, runnerFail,
                   cliOOMPost, recordedEnd, faulty, undefined, bogusRead, lateRefused, hbStopped, eofInRefusal,
                   crossedFinal, commitRefused, leaseOnlyStop, hbCross, drainRead, obsAuth, cbReturned, cbHist, obsFail, bogusStates, refuseUnauth,
                   modelCallPending, grantActive, grantRem, grantFromModel, grantExpired, progReqValid, localInFlight, progExited, returnToLocal, toolDispatched,
                   grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>

\* Program grant time limit expires while a program is active (either idle in
\* LocalPending or mid-dispatch of a nested host tool call).
GrantExpires ==
    /\ grantActive /\ ~grantExpired /\ hs # "Done"
    /\ grantExpired' = TRUE
    /\ UNCHANGED <<host, runner, toHost, toRunner, result, lease, grant, bounds, hist,
                   modelCallPending, grantActive, grantRem, grantFromModel, progReqValid, localInFlight, progExited, returnToLocal, toolDispatched, callAuthOK,
                   grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>

\* The runner is gone and nothing is left to read: EOF. In Draining or
\* Refusal pending this is the expected end; elsewhere it is a transport error.
HostEOF ==
    /\ hs \in Readable
    /\ rs = "Done" /\ toHost = <<>>
    /\ Fail(IF hs \in Refusing THEN {} ELSE {"transport"})
    /\ eofInRefusal' = (eofInRefusal \/ hs \in Refusing)
    /\ UNCHANGED <<runner, toHost, toRunner, lease, grant, bounds, admitAuth, commitAuth, runnerFail, cliOOMPost, recordedEnd, faulty, undefined,
                   bogusRead, lateRefused, hbStopped, crossedFinal, commitRefused, leaseOnlyStop, hbCross, drainRead, obsAuth, cbReturned, obsFail, qPub, bogusStates, refuseUnauth, pubAuth>>

\* A heartbeat cannot be written because the runner closed its stdin. The host
\* sends heartbeats only in its working states, and one that fails starts the
\* drain. In the same step the running program's grant closes and a running
\* callback is cancelled, which may still yield a late result. The reader (or
\* the deadline) decides how the attempt ends.
HeartbeatWriteFails ==
    /\ hs \in {"Starting", "Waiting", "Dispatching", "LocalPending"} /\ rs = "Done" /\ ~hbStopped
    /\ hbStopped' = TRUE
    /\ hbCross' = (toHost # <<>>)
    /\ hs' = CASE hs = "Starting" -> "DrainStarting" [] hs = "Waiting" -> "DrainWaiting"
               [] hs = "LocalPending" -> "DrainLocal" [] OTHER -> "Draining"
    /\ \E late \in Outstanding :
         /\ cbErr' = IF late = "none" THEN cbErr ELSE late
         /\ cbHist' = cbHist \cup Retained(late)
         /\ cbReturned' = IF late = "none" THEN cbReturned ELSE late
    /\ grantActive' = FALSE /\ grantRem' = 0 /\ grantFromModel' = FALSE /\ grantExpired' = FALSE
    /\ returnToLocal' = FALSE /\ toolDispatched' = FALSE
    /\ UNCHANGED <<pendingKind, commitTo, outcome, causes, runner, toHost, toRunner, lease, grant, bounds, admitAuth, commitAuth, runnerFail,
                   cliOOMPost, recordedEnd, faulty, undefined, bogusRead, lateRefused, eofInRefusal,
                   crossedFinal, commitRefused, leaseOnlyStop, drainRead, obsAuth, obsFail, qPub, bogusStates, refuseUnauth, pubAuth,
                   modelCallPending, progReqValid, localInFlight, progExited, callAuthOK, grantUsed, grantRefused, grantExpiredRefused, schemaRefused,
                   progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>

LoseAuthority ==
    /\ EnvFaults /\ hs # "Done" /\ (lease \/ grant)
    /\ \/ lease' = FALSE /\ UNCHANGED grant
       \/ grant' = FALSE /\ UNCHANGED lease
    /\ UNCHANGED <<host, runner, toHost, toRunner, result, bounds, hist, prog>>

HostNoticesAuthorityLoss ==
    /\ hs \notin {"Start", "Done", "Committing"}
    /\ ~(lease /\ grant)
    /\ ~(qPub /\ lease)   \* after a question is published only the lease counts
    /\ Fail({"authority"})
    /\ UNCHANGED <<runner, toHost, toRunner, lease, grant, bounds, hist>>

Deadline ==
    /\ EnvFaults /\ hs # "Done"
    /\ Fail({"deadline"})
    /\ UNCHANGED <<runner, toHost, toRunner, lease, grant, bounds, hist>>

\* One deadline bounds every teardown, whatever began it.
TeardownGraceExpires ==
    /\ EnvFaults /\ hs \in Refusing \cup Drains
    /\ Fail(IF hs \in Refusing THEN {} ELSE {"drain_grace"})
    /\ UNCHANGED <<runner, toHost, toRunner, lease, grant, bounds, hist>>

-----------------------------------------------------------------------------
(* Runner: one event loop; whichever event it handles first wins. *)

Send(t, r) ==
    /\ toHost' = Append(toHost, Frame(t, r))
    /\ runnerFail' = IF t = "failure" /\ runnerFail = "none" THEN r ELSE runnerFail

RunnerRead ==
    /\ toRunner # <<>>
    /\ (rs # "Done" => ~RunnerExpired)
    /\ LET f == Head(toRunner) IN
       /\ toRunner' = Tail(toRunner)
       /\ lease' = lease
       /\ CASE rs = "Done" -> UNCHANGED <<rs, progReplyPending, outSent, toHost, runnerFail, bounds>>
            [] f.type = "start" /\ rs = "Starting" ->
                 IF f.dl > BoxDeadline THEN
                   /\ rs' = "Done"
                   /\ rLease' = "expired"
                   /\ extendedRejected' = TRUE
                   /\ UNCHANGED <<toHost, runnerFail, now, hostDL, effDL, leaseExp, guardOK, guardFailed, warmTightened, leaseReset, tightDeadlineFired, hbRenewed>>
                 ELSE IF f.dl <= now THEN
                   /\ rs' = "Done"
                   /\ tightDeadlineFired' = (tightDeadlineFired \/ f.dl < BoxDeadline)
                   /\ UNCHANGED <<toHost, runnerFail, now, hostDL, effDL, leaseExp, rLease, guardOK, guardFailed, warmTightened, leaseReset, extendedRejected, hbRenewed>>
                 ELSE
                   \/ /\ EnvFaults
                      /\ rs' = "Done"
                      /\ guardFailed' = TRUE
                      /\ UNCHANGED <<toHost, runnerFail, now, hostDL, effDL, leaseExp, rLease, guardOK, warmTightened, leaseReset, extendedRejected, tightDeadlineFired, hbRenewed>>
                   \/ /\ effDL' = IF f.dl < effDL THEN f.dl ELSE effDL
                      /\ leaseExp' = now + LeaseWindow
                      /\ rLease' = "active"
                      /\ guardOK' = TRUE
                      /\ leaseReset' = TRUE
                      /\ warmTightened' = (warmTightened \/ f.dl < BoxDeadline)
                      /\ UNCHANGED <<now, hostDL, guardFailed, extendedRejected, tightDeadlineFired, hbRenewed>>
                      /\ \/ rs' = "Open" /\ UNCHANGED <<toHost, runnerFail>>
                         \/ \E sr \in StartReasons : rs' = "Done" /\ Send("failure", sr)
            [] progReplyPending /\ f.reason = "prog" /\ f.type = "reply" /\ rs \in {"LocalDraining", "Busy"} ->
                 \* Crossing reply for an already-terminated program's tool call is discarded.
                 progReplyPending' = FALSE /\ UNCHANGED <<rs, outSent, toHost, runnerFail, bounds>>
            [] progReplyPending /\ f.reason = "prog" /\ f.type = "refuse" /\ rs \in {"LocalDraining", "Busy"} ->
                 rs' = "Done" /\ progReplyPending' = FALSE /\ Send("failure", "refused") /\ UNCHANGED <<outSent, bounds>>
            [] progReplyPending /\ f.reason = "prog" /\ f.type = "stop" /\ rs \in {"LocalDraining", "Busy"} ->
                 rs' = "Done" /\ progReplyPending' = FALSE /\ Send("stopped", "none") /\ UNCHANGED <<outSent, bounds>>
            [] f.type = "reply" /\ f.reason = "none" /\ rs = "Busy" ->
                 rs' = "Open" /\ progReplyPending' = FALSE /\ UNCHANGED <<outSent, toHost, runnerFail, bounds>>
            [] f.type = "local" /\ rs = "Busy" ->
                 rs' = "Local" /\ progReplyPending' = FALSE /\ outSent' = FALSE /\ UNCHANGED <<toHost, runnerFail, bounds>>
            [] f.type = "reply" /\ f.reason = "prog" /\ rs = "ProgBusy" ->
                 rs' = "Local" /\ UNCHANGED <<progReplyPending, outSent, toHost, runnerFail, bounds>>
            [] f.type = "final" /\ rs = "Busy" ->
                 rs' = "Closing" /\ UNCHANGED <<progReplyPending, outSent, toHost, runnerFail, bounds>>
            [] f.type = "stop" /\ ((rs = "Busy" /\ f.reason = "none") \/ (rs = "ProgBusy" /\ f.reason = "prog")) ->
                 rs' = "Done" /\ Send("stopped", "none") /\ UNCHANGED <<progReplyPending, outSent, bounds>>
            [] f.type = "refuse" /\ ((rs = "Busy" /\ f.reason = "none") \/ (rs = "ProgBusy" /\ f.reason = "prog")) ->
                 rs' = "Done" /\ Send("failure", "refused") /\ UNCHANGED <<progReplyPending, outSent, bounds>>
            [] OTHER -> rs' = "Done" /\ Send("failure", "protocol") /\ UNCHANGED <<progReplyPending, outSent, bounds>>
       \* A start frame never touches the program-tracking runner state.
       /\ IF f.type = "start" /\ rs = "Starting" THEN UNCHANGED <<progReplyPending, outSent>> ELSE TRUE
    /\ UNCHANGED <<host, nextKind, rTurns, result, grant, admitAuth, commitAuth, cliOOMPost, recordedEnd, faulty, undefined, bogusRead, lateRefused, hbStopped, eofInRefusal, crossedFinal, commitRefused, leaseOnlyStop, hbCross, drainRead, obsAuth, cbReturned, obsFail, qPub, bogusStates, refuseUnauth, pubAuth, prog>>

\* The CLI or running sandbox program sends a request, correlated local_output,
\* or program termination (local_audit). Program termination may occur while a
\* nested program tool call is still outstanding (ProgBusy).
CliRequest ==
    /\ ~RunnerExpired
    /\ \/ /\ rs = "Open" /\ (nextKind = "tool" \/ rTurns < MaxTurns)
          /\ rs' = "Busy" /\ rTurns' = IF nextKind = "infer" THEN rTurns + 1 ELSE rTurns
          /\ Send(nextKind, "none")
          /\ nextKind' = IF nextKind = "infer" THEN "tool" ELSE "infer"
          /\ UNCHANGED <<lateRefused, progReplyPending, outSent>>
       \/ /\ rs = "Open" /\ nextKind = "infer"
          /\ rs' = "Busy" /\ Send("tool", "none")
          /\ UNCHANGED <<nextKind, rTurns, lateRefused, progReplyPending, outSent>>
       \/ /\ rs = "Local"
          /\ \/ \E validity \in {"valid", "bad_schema"} :
                  /\ rs' = "ProgBusy" /\ Send("prog_tool", validity)
                  /\ UNCHANGED <<progReplyPending, outSent>>
             \/ /\ ~outSent /\ outSent' = TRUE /\ Send("local_output", "none")
                /\ UNCHANGED <<rs, progReplyPending>>
             \/ /\ rs' = "LocalDraining" /\ Send("local_exit", "none")
                /\ UNCHANGED <<progReplyPending, outSent>>
             \/ /\ rs' = "Done" /\ Send("failure", "sandbox")
                /\ UNCHANGED <<progReplyPending, outSent>>
          /\ UNCHANGED <<nextKind, rTurns, lateRefused>>
       \/ /\ rs = "ProgBusy"
          /\ \/ /\ ~outSent /\ outSent' = TRUE /\ Send("local_output", "none")
                /\ UNCHANGED <<rs, progReplyPending>>
             \/ /\ rs' = "LocalDraining" /\ progReplyPending' = TRUE /\ Send("local_exit", "none")
                /\ UNCHANGED outSent
             \/ /\ rs' = "Done" /\ Send("failure", "concurrency")
                /\ UNCHANGED <<progReplyPending, outSent>>
          /\ UNCHANGED <<nextKind, rTurns, lateRefused>>
       \/ /\ rs = "LocalDraining"
          /\ \/ /\ ~outSent /\ outSent' = TRUE /\ Send("local_output", "none")
                /\ UNCHANGED <<rs, progReplyPending>>
             \/ /\ rs' = "Busy" /\ Send("local_audit", "none")
                /\ UNCHANGED <<progReplyPending, outSent>>
             \/ /\ rs' = "Done" /\ Send("failure", "sandbox")
                /\ UNCHANGED <<progReplyPending, outSent>>
          /\ UNCHANGED <<nextKind, rTurns, lateRefused>>
       \/ /\ rs = "Busy"
          /\ rs' = "Done" /\ Send("failure", "concurrency")
          /\ UNCHANGED <<nextKind, rTurns, lateRefused, progReplyPending, outSent>>
       \/ /\ rs = "Closing" /\ ~lateRefused   \* refused locally; no frame
          /\ lateRefused' = TRUE
          /\ UNCHANGED <<rs, nextKind, rTurns, progReplyPending, outSent, toHost, runnerFail>>
    /\ UNCHANGED <<host, toRunner, result, lease, grant, bounds, admitAuth, commitAuth, cliOOMPost, recordedEnd, faulty, undefined,
                   bogusRead, hbStopped, eofInRefusal, crossedFinal, commitRefused, leaseOnlyStop, hbCross, drainRead, obsAuth, cbReturned, obsFail, qPub, bogusStates, refuseUnauth, pubAuth, prog>>

\* The CLI exits or is OOM-killed. Before Closing it is a failure; in
\* Closing it is reported on `exited` and recorded.
CliEnds ==
    /\ ~RunnerExpired
    /\ \E kind \in EndReasons :
         \/ /\ rs \in {"Open", "Busy", "Local", "ProgBusy", "LocalDraining"}
            /\ rs' = "Done" /\ Send("failure", kind)
            /\ UNCHANGED cliOOMPost
         \/ /\ rs = "Closing"
            /\ rs' = "Done" /\ Send("exited", kind)
            /\ cliOOMPost' = (kind = "oom")
    /\ UNCHANGED <<host, nextKind, rTurns, progReplyPending, outSent, toRunner, result, lease, grant, bounds, admitAuth, commitAuth, recordedEnd, faulty, undefined, bogusRead, lateRefused, hbStopped, eofInRefusal, crossedFinal, commitRefused, leaseOnlyStop, hbCross, drainRead, obsAuth, cbReturned, obsFail, qPub, bogusStates, refuseUnauth, pubAuth, prog>>

\* Grace expiry after a final: the runner kills the CLI itself, which is
\* never out-of-memory.
RunnerCloses ==
    /\ ~RunnerExpired
    /\ rs = "Closing"
    /\ rs' = "Done" /\ Send("exited", "cli_exit")
    /\ UNCHANGED <<host, nextKind, rTurns, progReplyPending, outSent, toRunner, result, lease, grant, bounds, admitAuth, commitAuth, cliOOMPost, recordedEnd, faulty, undefined, bogusRead, lateRefused, hbStopped, eofInRefusal, crossedFinal, commitRefused, leaseOnlyStop, hbCross, drainRead, obsAuth, cbReturned, obsFail, qPub, bogusStates, refuseUnauth, pubAuth, prog>>

\* Discrete time progression. Time cannot advance past an active runner's
\* effective deadline or watchdog lease bound without expiry firing first.
Tick ==
    /\ EnvFaults
    /\ now < BoxDeadline
    /\ (rs # "Done" => (now < effDL /\ now < leaseExp))
    /\ now' = now + 1
    /\ UNCHANGED <<host, runner, toHost, toRunner, result, lease, grant,
                   hostDL, effDL, leaseExp, rLease, guardOK, guardFailed,
                   warmTightened, leaseReset, extendedRejected, tightDeadlineFired, hbRenewed, hist>>
    /\ UNCHANGED prog

\* A valid host heartbeat renews the box-local watchdog lease window without
\* extending effDL or restoring host authority.
RunnerHeartbeat ==
    /\ EnvFaults
    /\ hs \notin {"Start", "Done"} /\ ~hbStopped /\ lease
    /\ rs \in OpenStates /\ ~RunnerExpired
    /\ leaseExp < now + LeaseWindow
    /\ leaseExp' = now + LeaseWindow
    /\ hbRenewed' = TRUE
    /\ UNCHANGED <<host, runner, toHost, toRunner, result, lease, grant,
                   now, hostDL, effDL, rLease, guardOK, guardFailed,
                   warmTightened, leaseReset, extendedRejected, tightDeadlineFired, hist>>
    /\ UNCHANGED prog

\* The in-box guard or watchdog deadline expires (exit 124) once `now` reaches
\* `effDL`, killing the runner independently of host heartbeats.
RunnerDeadline ==
    /\ rs # "Done" /\ now >= effDL
    /\ rs' = "Done"
    /\ tightDeadlineFired' = (tightDeadlineFired \/ effDL < BoxDeadline)
    /\ UNCHANGED <<host, nextKind, rTurns, progReplyPending, outSent, toHost, toRunner, result, lease, grant,
                   now, hostDL, effDL, leaseExp, rLease, guardOK, guardFailed,
                   warmTightened, leaseReset, extendedRejected, hbRenewed, hist, prog>>

\* The in-box watchdog lease timer expires (exit 123) once `now` reaches
\* `leaseExp`, either while an idle warm box waits for start or after start if
\* heartbeats stop.
RunnerWatchdogLeaseExpires ==
    /\ rs # "Done" /\ now >= leaseExp /\ rLease \in {"idle", "active"}
    /\ rs' = "Done" /\ rLease' = "expired"
    /\ UNCHANGED <<host, nextKind, rTurns, progReplyPending, outSent, toHost, toRunner, result, lease, grant,
                   now, hostDL, effDL, leaseExp, guardOK, guardFailed,
                   warmTightened, leaseReset, extendedRejected, tightDeadlineFired, hbRenewed, hist, prog>>

\* The runner dies without a terminal frame.
RunnerCrash ==
    /\ rs \notin {"Done"}
    /\ rs' = "Done"
    /\ UNCHANGED <<host, nextKind, rTurns, progReplyPending, outSent, toHost, toRunner, result, lease, grant, bounds, hist, prog>>

Finished == hs = "Done" /\ UNCHANGED vars

Next ==
    \/ HostStart \/ HostRead \/ HostReadBogus \/ HostInvokeTool \/ PublishQuestion \/ GrantExpires \/ HostCommit \/ HostCallbackReturns \/ HostEOF
    \/ HeartbeatWriteFails \/ LoseAuthority \/ HostNoticesAuthorityLoss \/ Deadline \/ TeardownGraceExpires
    \/ Tick \/ RunnerHeartbeat
    \/ RunnerRead \/ CliRequest \/ CliEnds \/ RunnerCloses \/ RunnerDeadline \/ RunnerWatchdogLeaseExpires \/ RunnerCrash
    \/ Finished

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Properties *)

Defined == ~undefined

\* The outcome is decided exactly when the host is Done ...
OneOutcome == (outcome # "none") <=> (hs = "Done")
\* ... and never changes afterwards.
OutcomeStable == [][outcome # "none" => (outcome' = outcome /\ causes' = causes)]_vars

CleanSuccess == outcome \in {"accepted", "stopped"} => (causes = {} /\ cbErr = "none")

\* Retained callback errors survive whatever ended the attempt.
AmbiguityKept == (outcome = "failed" /\ cbErr = "ambiguous") => "ambiguous" \in causes
RefusalCauseKept == (outcome = "failed" /\ cbErr = "fault") => "fault" \in causes

\* Authority held at admission and at commitment.
DispatchAuthorized == hs = "Dispatching" => admitAuth
AcceptedAuthorized == outcome = "accepted" => (lease /\ grant)
StoppedAuthorized == outcome = "stopped" => lease

\* A question stop ends on a tool frame (frame parity).
StopParity == outcome = "stopped" => pendingKind = "tool"

\* E4 (HOST-2 extended to program grants): no host tool call executes without
\* either a pending model call or an active, non-exhausted, unexpired program
\* grant whose tool/schema check passed (checked at dispatch, covering reply,
\* fault, stop, and cancelled outcomes); grants require a model call, close
\* immediately upon program termination (in every post-program state, not only
\* Waiting), and are closed on teardown.
\* It also carries the dispatch-time authority check: no tool callback is
\* invoked unless lease and grant hold at that instant.
CallAuthorized == callAuthOK
GrantRequiresModelCall == grantActive => (grantFromModel /\ modelCallPending /\ localInFlight /\ ~progExited /\ (hs = "LocalPending" \/ (hs = "Dispatching" /\ returnToLocal)))
GrantEndsWithProgram ==
    /\ (progExited \/ ~localInFlight \/ ~(hs = "LocalPending" \/ (hs = "Dispatching" /\ returnToLocal)))
         => (~grantActive /\ grantRem = 0 /\ ~grantExpired /\ ~grantFromModel)
    /\ (hs \in {"Starting", "Waiting", "FinalPending", "Committing", "Done"}
         \/ (hs = "Dispatching" /\ ~returnToLocal))
         => (~localInFlight /\ ~progExited)
GrantClosedOnTeardown == (hs = "Done") => (~grantActive /\ grantRem = 0 /\ ~grantExpired /\ ~localInFlight /\ ~progExited)

\* A correct runner never causes a frame error; a bogus frame always does.
NoSpuriousFrameError == "frame" \in causes => faulty
BogusDetected == (bogusRead /\ outcome # "none") => (outcome = "failed" /\ "frame" \in causes)

\* A late ambiguous send is attributed only while its callback is outstanding.
NoInventedAmbiguity == "ambiguous" \in causes => (pendingKind = "infer" /\ cbReturned \in {"none", "ambiguous"})

\* Every retained callback error and every authoritative failure the host read
\* appears in the failed outcome, checked against independent history.
CallbackErrorsKept == outcome = "failed" => cbHist \subseteq causes
ObservedFailureKept == obsFail # "none" => obsFail \in causes

\* A refusal is not reported as the loss of the box it was told to.
RefusalNotTransport ==
    [][(hs \in Refusing /\ hs' = "Done") => ("transport" \notin causes' /\ "drain_grace" \notin causes')]_vars

\* An authority failure is real: the lease or the grant is gone. The host's
\* own pending question never fails the attempt.
AuthorityFailureIsReal == "authority" \in causes => (IF qPub THEN ~lease ELSE ~(lease /\ grant))

\* A refuse is written only with authority.
RefusalAuthorized == ~refuseUnauth

\* A question is published only while Check passes, so publication never
\* masks a grant lost before it.
QuestionAuthorized == qPub => pubAuth

\* A transport error is never reported when the runner sent an authoritative failure.
TerminalPrecedence == "transport" \in causes => runnerFail = "none"

\* A CLI OOM after closing never fails the attempt as OOM or CLI exit, and an
\* accepted attempt records it.
PostFinalOOM ==
    /\ cliOOMPost => causes \cap EndReasons = {}
    /\ (cliOOMPost /\ outcome = "accepted" /\ ~faulty) => recordedEnd = "oom"   \* a correct runner's report

\* An accepted attempt always records how the CLI ended, with a reason that
\* agreed with its evidence.
EndRecorded == outcome = "accepted" => recordedEnd \in EndReasons

\* Warm checkout deadline tightening never exceeds the box's initial guard
\* ceiling or the host's requested attempt deadline once opened, and requires
\* confirmed PID 1 guard installation.
DeadlineBounded ==
    /\ effDL <= BoxDeadline
    /\ rs \in OpenStates => (hostDL \in {2, 3} /\ effDL <= hostDL /\ guardOK)

\* A live runner never runs past its effective deadline or watchdog lease bound.
ActiveWithinTimeBounds ==
    rs # "Done" => (now <= effDL /\ now <= leaseExp)

\* Once PID 1 guard deadline installation fails, the runner never opens.
GuardConfirmedBeforeOpen ==
    rs \in OpenStates => (guardOK /\ ~guardFailed)

\* Box-local watchdog lease stays bounded by LeaseWindow from the current tick.
LeaseBounded ==
    /\ leaseExp <= now + LeaseWindow
    /\ rLease = "active" => (hostDL \in {2, 3} /\ guardOK)

\* An extended start deadline past BoxDeadline never opens the runner.
ExtendedDeadlineNeverOpens == (hostDL > BoxDeadline) => rs \notin OpenStates

\* Box-local watchdog lease reset only occurs on a valid bounded start frame
\* with confirmed PID 1 guard installation.
LeaseResetOnlyAfterStart == leaseReset => (hostDL \in {2, 3} /\ ~extendedRejected /\ guardOK)

\* Logical time never moves backwards.
TimeMonotonic == [][now' >= now]_vars

\* The effective in-box deadline can only tighten, never extend.
DeadlineMonotonic == [][effDL' <= effDL]_vars

\* Once the runner's effective deadline or watchdog lease has elapsed, the
\* runner can make no forward progress and time cannot advance past expiry
\* until the runner terminates.
NoProgressPastExpiry ==
    [][(rs # "Done" /\ RunnerExpired) =>
       (rs' \in {rs, "Done"} /\ (rs' # "Done" => RunnerExpired') /\ Len(toHost') <= Len(toHost) /\ rTurns' = rTurns /\ now' = now)]_vars

\* Neither warm checkout deadline tightening nor box-local lease reset can
\* ever restore or extend host authority once revoked.
AuthorityMonotonic == [][(~lease => ~lease') /\ (~grant => ~grant')]_vars

-----------------------------------------------------------------------------
(* Reachability witnesses: each must be VIOLATED, proving the cell is reached. *)
NeverAccepted       == outcome # "accepted"
NeverStopped        == outcome # "stopped"
NeverDrained        == ~drainRead
NeverRefusalEOF     == ~eofInRefusal
NeverPostFinalOOM   == ~(outcome = "accepted" /\ recordedEnd = "oom")
NeverCrossedFinal   == ~(crossedFinal /\ outcome = "failed" /\ ~faulty)
NeverCommitRefused  == ~commitRefused
NeverLeaseOnlyStop  == ~(leaseOnlyStop /\ outcome = "stopped")
NeverLateRefused    == ~(lateRefused /\ outcome = "accepted")
NeverHeartbeatCross == ~(hbCross /\ drainRead /\ outcome = "failed" /\ ~faulty)
NeverDrainRefused   == ~(hs = "DrainRefused" /\ cbErr = "fault")
NeverDrainGrace     == "drain_grace" \notin causes
NeverBogusStarting       == "Starting" \notin bogusStates
NeverBogusWaiting        == "Waiting" \notin bogusStates
NeverBogusDispatching    == "Dispatching" \notin bogusStates
NeverBogusLocalPending   == "LocalPending" \notin bogusStates
NeverBogusStopPending    == "StopPending" \notin bogusStates
NeverBogusFinalPending   == "FinalPending" \notin bogusStates
NeverBogusRefusalPending == "RefusalPending" \notin bogusStates
NeverBogusDraining       == "Draining" \notin bogusStates
NeverStartFailure        == ~(outcome = "failed" /\ obsFail \in StartReasons)
NeverHostRejected == ~(outcome = "failed" /\ "invalid" \in causes /\ obsFail = "refused")
NeverOwedToolAtLimit == ~(rTurns = MaxTurns /\ outcome = "stopped")
NeverWarmTightened == ~(warmTightened /\ outcome = "accepted")
NeverLeaseResetAccepted == ~(leaseReset /\ outcome = "accepted")
NeverLeaseResetRevoked == ~(leaseReset /\ ~lease /\ outcome = "failed" /\ "authority" \in causes)
NeverExtendedDeadlineRejected == ~extendedRejected
NeverTightDeadlineFired == ~(tightDeadlineFired /\ outcome = "failed")
NeverGuardInstallFailed == ~(guardFailed /\ outcome = "failed")
NeverLeaseExpired == ~(rLease = "expired" /\ ~extendedRejected /\ outcome = "failed")
NeverHeartbeatRenewed == ~(hbRenewed /\ leaseExp > LeaseWindow /\ outcome = "accepted")
NeverGrantUsed          == ~(grantUsed /\ progEndedOK /\ outcome = "accepted")
NeverGrantRefused       == ~(grantRefused /\ outcome = "failed" /\ obsFail = "refused")
NeverGrantExpiredRefused == ~(grantExpiredRefused /\ outcome = "failed" /\ obsFail = "refused")
NeverSchemaRefused      == ~(schemaRefused /\ outcome = "failed" /\ obsFail = "refused")
NeverOutDuringDispatch  == ~(outDuringDispatch /\ progEndedOK /\ outcome = "accepted")
NeverOutAfterExit       == ~(outAfterExit /\ progEndedOK /\ outcome = "accepted")
NeverTermDuringDispatch == ~(termDuringDispatch /\ progEndedOK /\ outcome = "accepted")
NeverExitCancelsQueued  == ~(exitCancelsQueued /\ progEndedOK /\ outcome = "accepted")
NeverProgErrorRecovered == ~(progErrSeen /\ outcome = "accepted")
NeverLocalSandboxFailure == ~(outcome = "failed" /\ obsFail = "sandbox" /\ rTurns > 0 /\ ~faulty)
NeverProgToolFault      == ~(outcome = "failed" /\ "fault" \in causes /\ grantUsed)
NeverProgToolStop       == ~(outcome = "stopped" /\ grantUsed)

=============================================================================
