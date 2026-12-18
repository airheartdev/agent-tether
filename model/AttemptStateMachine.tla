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
(* Authority has two parts, in this protocol: `lease` (CheckLease) and  *)
(* `grant`; Check needs both, while a question stop needs only the lease,  *)
(* because Check would reject the pending question itself.                 *)
(*                                                                         *)
(* A terminal frame carries a reason and an abstract evidence bit: `ev`   *)
(* is TRUE when the reason agrees with the evidence the frame carries      *)
(* (for a CLI end, the signal and the OOM-kill counts). A correct runner   *)
(* always sends TRUE; the host rejects FALSE as a frame error.             *)
(*                                                                         *)
(* Not modelled: heartbeats, acks and egress (reader-level frame checks    *)
(* that end the attempt with a frame error, covered by implementation      *)
(* tests); message contents; the provider and tool side effects.           *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS MaxTurns, EnvFaults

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
    hbCross, drainRead, obsAuth,         \* witness history: heartbeat failed with a terminal queued; Draining read a failure; authority at observation
    undefined                            \* a frame met no rule

host   == <<hs, pendingKind, commitTo>>
runner == <<rs, nextKind, rTurns>>
result == <<outcome, causes, cbErr, cbHist>>
hist   == <<admitAuth, commitAuth, runnerFail, cliOOMPost, recordedEnd, faulty, undefined,
           bogusRead, lateRefused, hbStopped, eofInRefusal, crossedFinal, commitRefused, leaseOnlyStop, hbCross, drainRead, obsAuth, cbReturned, obsFail, qPub, bogusStates, refuseUnauth, pubAuth>>
vars   == <<host, runner, toHost, toRunner, result, lease, grant, hist>>

Frame(t, r) == [type |-> t, reason |-> r, ev |-> TRUE, bogus |-> FALSE]
Bogus(t, r, e) == [type |-> t, reason |-> r, ev |-> e, bogus |-> TRUE]

\* Failure reasons that only the start phase produces: a start-frame
\* mismatch and a failed pre-spawn sandbox check.
StartReasons == {"start", "sandbox"}
\* How a CLI ends; the same two reasons before and after the closing state.
EndReasons == {"cli_exit", "oom"}
\* The rest of the closed failure-reason set, accepted in every readable state.
AnytimeReasons == {"listener", "concurrency", "protocol"} \cup EndReasons

Init ==
    /\ hs = "Start" /\ pendingKind = "none" /\ commitTo = "none"
    /\ rs = "Starting" /\ nextKind = "infer" /\ rTurns = 0
    /\ toHost = <<>> /\ toRunner = <<>>
    /\ outcome = "none" /\ causes = {} /\ cbErr = "none"
    /\ lease = TRUE /\ grant = TRUE
    /\ admitAuth = TRUE /\ commitAuth = TRUE /\ runnerFail = "none"
    /\ cliOOMPost = FALSE /\ recordedEnd = "none" /\ faulty = FALSE /\ undefined = FALSE
    /\ bogusRead = FALSE /\ lateRefused = FALSE /\ hbStopped = FALSE
    /\ eofInRefusal = FALSE /\ crossedFinal = FALSE /\ commitRefused = FALSE /\ leaseOnlyStop = FALSE
    /\ hbCross = FALSE /\ drainRead = FALSE /\ obsAuth = FALSE /\ cbReturned = "none"
    /\ cbHist = {} /\ obsFail = "none" /\ qPub = FALSE /\ bogusStates = {} /\ refuseUnauth = FALSE /\ pubAuth = TRUE

Retained(e) == IF e \in {"ambiguous", "fault", "invalid"} THEN {e} ELSE {}

\* Failing joins the originating cause with the retained callback error. In
\* Dispatching the cancelled callback may still return an ambiguous send
\* after cancellation; the completion fence waits for it.
FailLate(c, lateSet) ==
    \E late \in lateSet :
      LET e == IF late = "none" THEN cbErr ELSE late IN
      /\ hs' = "Done" /\ outcome' = "failed" /\ cbErr' = e
      /\ causes' = causes \cup c \cup Retained(e)
      /\ cbHist' = cbHist \cup Retained(late)
      /\ UNCHANGED <<pendingKind, commitTo>>

\* While a callback is still outstanding (Dispatching), cancelling it may
\* still yield a late independent result: an ambiguous send for a model
\* call, a tool fault for a tool call. The completion fence waits for it.
Outstanding == IF hs # "Dispatching" THEN {"none"}
               ELSE IF pendingKind = "infer" THEN {"none", "ambiguous", "fault"} ELSE {"none", "fault"}
Fail(c) == FailLate(c, Outstanding)
\* Failure after the callback has returned: nothing late can arrive.
FailDone(c) == FailLate(c, {"none"})

\* A host write: once the runner has gone it may fail, and the host drains.
Write(f, next) ==
    \/ /\ toRunner' = Append(toRunner, f) /\ hs' = next
    \/ /\ rs = "Done" /\ hs' = "Draining" /\ UNCHANGED toRunner

-----------------------------------------------------------------------------
(* Host *)

HostStart ==
    /\ hs = "Start"
    /\ IF lease /\ grant
         THEN /\ Write(Frame("start", "none"), "Starting")
              /\ UNCHANGED <<pendingKind, commitTo, result>>
         ELSE /\ Fail({"authority"}) /\ UNCHANGED toRunner
    /\ UNCHANGED <<runner, toHost, lease, grant, hist>>

Admit(kind) ==
    IF lease /\ grant
      THEN /\ hs' = "Dispatching" /\ pendingKind' = kind /\ admitAuth' = (lease /\ grant)
           /\ UNCHANGED <<commitTo, result, undefined>>
      ELSE /\ Fail({"authority"}) /\ UNCHANGED <<admitAuth, undefined>>

FrameError == Fail({"frame"}) /\ UNCHANGED <<admitAuth, undefined>>

Readable == {"Starting", "Waiting", "Dispatching", "StopPending", "FinalPending", "RefusalPending", "Draining"}

\* The host's acceptance rule for a failure frame, by reason and state.
HostFailureOK(f) ==
    /\ f.ev
    /\ IF f.reason = "refused" THEN hs = "RefusalPending"
       ELSE IF f.reason \in StartReasons THEN hs = "Starting"
       ELSE f.reason \in AnytimeReasons

\* What the host does with one frame f in its current state. The branches
\* are an IF chain, so exactly one applies.
Handle(f) ==
    /\ IF f.type \in {"infer", "tool"}
         THEN IF hs \in {"Starting", "Waiting"} THEN Admit(f.type) ELSE FrameError
       ELSE IF f.type = "failure"
         THEN IF HostFailureOK(f) THEN Fail({f.reason}) /\ UNCHANGED <<admitAuth, undefined>> ELSE FrameError
       ELSE IF f.type = "stopped" /\ hs = "StopPending"
         THEN /\ hs' = "Committing" /\ commitTo' = "stopped"
              /\ UNCHANGED <<pendingKind, result, admitAuth, undefined>>
       ELSE IF f.type = "exited" /\ hs = "FinalPending" /\ f.ev /\ f.reason \in EndReasons
         THEN /\ hs' = "Committing" /\ commitTo' = "accepted"
              /\ UNCHANGED <<pendingKind, result, admitAuth, undefined>>
       ELSE IF f.type \in {"stopped", "exited", "junk"}
         THEN FrameError
       ELSE /\ undefined' = TRUE /\ UNCHANGED <<host, result, admitAuth>>
    /\ recordedEnd' = IF f.type = "exited" /\ hs = "FinalPending" /\ f.ev /\ f.reason \in EndReasons
                      THEN f.reason ELSE recordedEnd
    /\ cbReturned' = IF f.type \in {"infer", "tool"} THEN "none" ELSE cbReturned
    /\ qPub' = IF f.type \in {"infer", "tool"} THEN FALSE ELSE qPub
    /\ bogusRead' = (bogusRead \/ f.bogus)
    /\ obsFail' = IF f.type = "failure" /\ ~f.bogus THEN f.reason ELSE obsFail
    /\ drainRead' = (drainRead \/ (hs = "Draining" /\ f.type = "failure" /\ ~f.bogus))
    /\ obsAuth' = IF f.type \in {"stopped", "exited"} /\ hs \in {"StopPending", "FinalPending"}
                  THEN (IF hs = "StopPending" THEN lease ELSE lease /\ grant) ELSE obsAuth
    /\ crossedFinal' = (crossedFinal \/ (hs = "FinalPending" /\ f.type = "failure"))
    /\ UNCHANGED <<runner, toRunner, lease, grant, commitAuth, runnerFail, cliOOMPost,
                   lateRefused, hbStopped, eofInRefusal, commitRefused, leaseOnlyStop, hbCross, refuseUnauth, pubAuth>>

HostRead ==
    /\ hs \in Readable /\ toHost # <<>>
    /\ toHost' = Tail(toHost)
    /\ Handle(Head(toHost))
    /\ UNCHANGED <<faulty, bogusStates>>

\* A faulty runner: one frame that the host's current state does not accept
\* arrives at the head of the channel, in any readable state. ValidIn is the
\* protocol's rule, written independently of the host's Handle.
ValidIn(f, st) ==
    \/ f.type \in {"infer", "tool"} /\ st \in {"Starting", "Waiting"}
    \/ /\ f.type = "failure" /\ f.ev
       /\ f.reason = "refused" => st = "RefusalPending"
       /\ f.reason \in StartReasons => st = "Starting"
       /\ f.reason \in {"refused"} \cup StartReasons \cup AnytimeReasons
    \/ f.type = "stopped" /\ st = "StopPending"
    \/ f.type = "exited" /\ st = "FinalPending" /\ f.ev /\ f.reason \in EndReasons
BogusFrames ==
    {Bogus(t, "none", TRUE) : t \in {"infer", "tool", "stopped", "exited", "junk"}}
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
              /\ UNCHANGED <<pendingKind, commitTo, causes, cbErr, cbHist, commitRefused>>
         ELSE /\ Fail({"authority"}) /\ commitRefused' = (commitRefused \/ obsAuth) /\ UNCHANGED commitAuth
    /\ UNCHANGED <<runner, toHost, toRunner, lease, grant, admitAuth, runnerFail, cliOOMPost, recordedEnd, faulty, undefined,
                   bogusRead, lateRefused, hbStopped, eofInRefusal, crossedFinal, leaseOnlyStop, hbCross, drainRead, obsAuth, cbReturned, obsFail, qPub, bogusStates, refuseUnauth, pubAuth>>

\* The admitted callback returns; the host checks authority before writing.
\* Writing refuse needs authority: the grant and lease, or only the lease
\* once a question is published.
RefuseOK == lease /\ (qPub \/ grant)

\* The admitted request ends: its callback returns, or the host rejects it
\* without a callback ("invalid": verification, tool-call equality, turn limit).
HostCallbackReturns ==
    /\ hs = "Dispatching"
    /\ \E r \in (IF pendingKind = "infer" THEN {"reply", "final", "fault", "ambiguous", "invalid"}
                ELSE IF qPub THEN {"stop", "fault"} ELSE {"reply", "fault", "invalid"}) :
       /\ cbReturned' = r
       /\ IF r \in {"fault", "ambiguous", "invalid"}
            THEN IF RefuseOK
                   THEN /\ cbErr' = r /\ cbHist' = cbHist \cup {r}
                        /\ Write(Frame("refuse", "none"), "RefusalPending")
                        /\ UNCHANGED <<pendingKind, commitTo, outcome, causes>>
                   ELSE /\ hs' = "Done" /\ outcome' = "failed" /\ cbErr' = r /\ cbHist' = cbHist \cup {r}
                        /\ causes' = causes \cup {"authority"} \cup Retained(r)
                        /\ UNCHANGED <<pendingKind, commitTo, toRunner>>
          ELSE IF r = "stop" /\ ~lease THEN FailDone({"authority"}) /\ UNCHANGED toRunner
          ELSE IF r \in {"reply", "final"} /\ ~(lease /\ grant) THEN FailDone({"authority"}) /\ UNCHANGED toRunner
          ELSE /\ Write(Frame(r, "none"), CASE r = "reply" -> "Waiting" [] r = "final" -> "FinalPending" [] r = "stop" -> "StopPending")
               /\ UNCHANGED <<pendingKind, commitTo, result>>
    /\ leaseOnlyStop' = (leaseOnlyStop \/ (hs' = "StopPending" /\ ~grant))
    /\ refuseUnauth' = (refuseUnauth \/ (toRunner' # toRunner /\ toRunner'[Len(toRunner')].type = "refuse" /\ ~RefuseOK))
    /\ UNCHANGED <<runner, toHost, lease, grant, admitAuth, commitAuth, runnerFail, cliOOMPost, recordedEnd, faulty, undefined,
                   bogusRead, lateRefused, hbStopped, eofInRefusal, crossedFinal, commitRefused, hbCross, drainRead, obsAuth, obsFail, qPub, bogusStates, pubAuth>>

\* The admitted tool publishes a pending question before returning stop.
\* Check must pass at publication; afterwards Check rejects the pending
\* question by design, so only the lease counts.
PublishQuestion ==
    /\ hs = "Dispatching" /\ pendingKind = "tool" /\ ~qPub
    /\ lease /\ grant   \* Check passes at publication; afterwards only the lease counts
    /\ qPub' = TRUE /\ pubAuth' = (lease /\ grant)
    /\ UNCHANGED <<host, runner, toHost, toRunner, result, lease, grant, admitAuth, commitAuth, runnerFail,
                   cliOOMPost, recordedEnd, faulty, undefined, bogusRead, lateRefused, hbStopped, eofInRefusal,
                   crossedFinal, commitRefused, leaseOnlyStop, hbCross, drainRead, obsAuth, cbReturned, cbHist, obsFail, bogusStates, refuseUnauth>>

\* The runner is gone and nothing is left to read: EOF. In Draining or
\* Refusal pending this is the expected end; elsewhere it is a transport error.
HostEOF ==
    /\ hs \in {"Starting", "Waiting", "Dispatching", "StopPending", "FinalPending", "RefusalPending", "Draining"}
    /\ rs = "Done" /\ toHost = <<>>
    /\ Fail(IF hs = "RefusalPending" THEN {} ELSE {"transport"})
    /\ eofInRefusal' = (eofInRefusal \/ hs = "RefusalPending")
    /\ UNCHANGED <<runner, toHost, toRunner, lease, grant, admitAuth, commitAuth, runnerFail, cliOOMPost, recordedEnd, faulty, undefined,
                   bogusRead, lateRefused, hbStopped, crossedFinal, commitRefused, leaseOnlyStop, hbCross, drainRead, obsAuth, cbReturned, obsFail, qPub, bogusStates, refuseUnauth, pubAuth>>

\* A heartbeat write fails because the runner closed its stdin. Heartbeats
\* stop; the host keeps its state and the reader (or the deadline) decides.
HeartbeatWriteFails ==
    /\ hs \notin {"Start", "Done"} /\ rs = "Done" /\ ~hbStopped
    /\ hbStopped' = TRUE
    /\ hbCross' = (hs \in {"StopPending", "FinalPending", "RefusalPending"} /\ toHost # <<>>)
    /\ UNCHANGED <<host, runner, toHost, toRunner, result, lease, grant, admitAuth, commitAuth, runnerFail,
                   cliOOMPost, recordedEnd, faulty, undefined, bogusRead, lateRefused, eofInRefusal,
                   crossedFinal, commitRefused, leaseOnlyStop, drainRead, obsAuth, cbReturned, obsFail, qPub, bogusStates, refuseUnauth, pubAuth>>

LoseAuthority ==
    /\ EnvFaults /\ hs # "Done" /\ (lease \/ grant)
    /\ \/ lease' = FALSE /\ UNCHANGED grant
       \/ grant' = FALSE /\ UNCHANGED lease
    /\ UNCHANGED <<host, runner, toHost, toRunner, result, hist>>

HostNoticesAuthorityLoss ==
    /\ hs \notin {"Start", "Done", "Committing"}
    /\ ~(lease /\ grant)
    /\ ~(qPub /\ lease)   \* after a question is published only the lease counts
    /\ Fail({"authority"})
    /\ UNCHANGED <<runner, toHost, toRunner, lease, grant, hist>>

Deadline ==
    /\ EnvFaults /\ hs # "Done"
    /\ Fail({"deadline"})
    /\ UNCHANGED <<runner, toHost, toRunner, lease, grant, hist>>

RefusalGraceExpires ==
    /\ EnvFaults /\ hs = "RefusalPending"
    /\ Fail({})
    /\ UNCHANGED <<runner, toHost, toRunner, lease, grant, hist>>

-----------------------------------------------------------------------------
(* Runner: one event loop; whichever event it handles first wins. *)

Send(t, r) ==
    /\ toHost' = Append(toHost, Frame(t, r))
    /\ runnerFail' = IF t = "failure" /\ runnerFail = "none" THEN r ELSE runnerFail

RunnerRead ==
    /\ toRunner # <<>>
    /\ LET f == Head(toRunner) IN
       /\ toRunner' = Tail(toRunner)
       /\ CASE rs = "Done" -> UNCHANGED <<rs, toHost, runnerFail>>
            [] f.type = "start" /\ rs = "Starting" ->
                 \/ rs' = "Open" /\ UNCHANGED <<toHost, runnerFail>>
                 \/ \E sr \in StartReasons : rs' = "Done" /\ Send("failure", sr)
            [] f.type = "reply" /\ rs = "Busy" -> rs' = "Open" /\ UNCHANGED <<toHost, runnerFail>>
            [] f.type = "final" /\ rs = "Busy" -> rs' = "Closing" /\ UNCHANGED <<toHost, runnerFail>>
            [] f.type = "stop" /\ rs = "Busy" -> rs' = "Done" /\ Send("stopped", "none")
            [] f.type = "refuse" /\ rs = "Busy" -> rs' = "Done" /\ Send("failure", "refused")
            [] OTHER -> rs' = "Done" /\ Send("failure", "protocol")
    /\ UNCHANGED <<host, nextKind, rTurns, result, lease, grant, admitAuth, commitAuth, cliOOMPost, recordedEnd, faulty, undefined, bogusRead, lateRefused, hbStopped, eofInRefusal, crossedFinal, commitRefused, leaseOnlyStop, hbCross, drainRead, obsAuth, cbReturned, obsFail, qPub, bogusStates, refuseUnauth, pubAuth>>

\* The CLI sends a request. New requests are bounded by MaxTurns; a second
\* request while busy and a late request while closing are not.
CliRequest ==
    /\ \/ /\ rs = "Open" /\ (nextKind = "tool" \/ rTurns < MaxTurns)
          /\ rs' = "Busy" /\ rTurns' = IF nextKind = "infer" THEN rTurns + 1 ELSE rTurns
          /\ Send(nextKind, "none")
          /\ nextKind' = IF nextKind = "infer" THEN "tool" ELSE "infer"
          /\ UNCHANGED lateRefused
       \/ /\ rs = "Busy"
          /\ rs' = "Done" /\ Send("failure", "concurrency")
          /\ UNCHANGED <<nextKind, rTurns, lateRefused>>
       \/ /\ rs = "Closing" /\ ~lateRefused   \* refused locally; no frame
          /\ lateRefused' = TRUE
          /\ UNCHANGED <<rs, nextKind, rTurns, toHost, runnerFail>>
    /\ UNCHANGED <<host, toRunner, result, lease, grant, admitAuth, commitAuth, cliOOMPost, recordedEnd, faulty, undefined,
                   bogusRead, hbStopped, eofInRefusal, crossedFinal, commitRefused, leaseOnlyStop, hbCross, drainRead, obsAuth, cbReturned, obsFail, qPub, bogusStates, refuseUnauth, pubAuth>>

\* The CLI exits or is OOM-killed. Before Closing it is a failure; in
\* Closing it is reported on `exited` and recorded.
CliEnds ==
    /\ \E kind \in EndReasons :
         \/ /\ rs \in {"Open", "Busy"}
            /\ rs' = "Done" /\ Send("failure", kind)
            /\ UNCHANGED cliOOMPost
         \/ /\ rs = "Closing"
            /\ rs' = "Done" /\ Send("exited", kind)
            /\ cliOOMPost' = (kind = "oom")
    /\ UNCHANGED <<host, nextKind, rTurns, toRunner, result, lease, grant, admitAuth, commitAuth, recordedEnd, faulty, undefined, bogusRead, lateRefused, hbStopped, eofInRefusal, crossedFinal, commitRefused, leaseOnlyStop, hbCross, drainRead, obsAuth, cbReturned, obsFail, qPub, bogusStates, refuseUnauth, pubAuth>>

\* Grace expiry after a final: the runner kills the CLI itself, which is
\* never out-of-memory.
RunnerCloses ==
    /\ rs = "Closing"
    /\ rs' = "Done" /\ Send("exited", "cli_exit")
    /\ UNCHANGED <<host, nextKind, rTurns, toRunner, result, lease, grant, admitAuth, commitAuth, cliOOMPost, recordedEnd, faulty, undefined, bogusRead, lateRefused, hbStopped, eofInRefusal, crossedFinal, commitRefused, leaseOnlyStop, hbCross, drainRead, obsAuth, cbReturned, obsFail, qPub, bogusStates, refuseUnauth, pubAuth>>

\* The runner dies without a terminal frame.
RunnerCrash ==
    /\ rs \notin {"Done"}
    /\ rs' = "Done"
    /\ UNCHANGED <<host, nextKind, rTurns, toHost, toRunner, result, lease, grant, hist>>

Finished == hs = "Done" /\ UNCHANGED vars

Next ==
    \/ HostStart \/ HostRead \/ HostReadBogus \/ PublishQuestion \/ HostCommit \/ HostCallbackReturns \/ HostEOF
    \/ HeartbeatWriteFails \/ LoseAuthority \/ HostNoticesAuthorityLoss \/ Deadline \/ RefusalGraceExpires
    \/ RunnerRead \/ CliRequest \/ CliEnds \/ RunnerCloses \/ RunnerCrash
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

\* A correct runner never causes a frame error; a bogus frame always does.
NoSpuriousFrameError == "frame" \in causes => faulty
BogusDetected == (bogusRead /\ outcome # "none") => (outcome = "failed" /\ "frame" \in causes)

\* A late ambiguous send is attributed only while its callback is outstanding.
NoInventedAmbiguity == "ambiguous" \in causes => (pendingKind = "infer" /\ cbReturned \in {"none", "ambiguous"})

\* Every retained callback error and every authoritative failure the host read
\* appears in the failed outcome, checked against independent history.
CallbackErrorsKept == outcome = "failed" => cbHist \subseteq causes
ObservedFailureKept == obsFail # "none" => obsFail \in causes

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
NeverHeartbeatCross == ~(hbCross /\ outcome \in {"accepted", "stopped"})
NeverBogusStarting       == "Starting" \notin bogusStates
NeverBogusWaiting        == "Waiting" \notin bogusStates
NeverBogusDispatching    == "Dispatching" \notin bogusStates
NeverBogusStopPending    == "StopPending" \notin bogusStates
NeverBogusFinalPending   == "FinalPending" \notin bogusStates
NeverBogusRefusalPending == "RefusalPending" \notin bogusStates
NeverBogusDraining       == "Draining" \notin bogusStates
NeverStartFailure        == ~(outcome = "failed" /\ obsFail \in StartReasons)
NeverHostRejected == ~(outcome = "failed" /\ "invalid" \in causes /\ obsFail = "refused")
NeverOwedToolAtLimit == ~(rTurns = MaxTurns /\ outcome = "stopped")

=============================================================================
