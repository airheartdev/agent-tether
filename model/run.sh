#!/usr/bin/env bash
# Model-checks the AgentTether attempt and session state machines with TLC.
#   model/run.sh
#   MODEL_SHARD=2/10 model/run.sh   # every tenth check, starting with the second; shards 1 to 10 run them all
# 1. The full model with authority loss, deadline and teardown grace.
# 2. The model without environment faults, checking for deadlock.
# 3. Mutants, each reintroducing a specific protocol or state-machine defect, must violate a named invariant
#    or make a race witness unreachable (proving the witness exercises that ordering).
# 4. Reachability witnesses must be violated, proving key cells and races are reached
#    by a correct runner.
# Exit 0: every check matched. Exit 1: mismatch. Exit 2: tooling problem.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TLA_VERSION="1.7.4"
TLA_SHA256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
TLA_JAR="${TLA_JAR:-$HOME/.cache/agent-tether-tla/tla2tools-$TLA_VERSION.jar}"
JAVA="${JAVA:-}"
if [[ -z "$JAVA" ]]; then
  for c in /opt/homebrew/opt/openjdk/bin/java /usr/local/opt/openjdk/bin/java; do [[ -x "$c" ]] && JAVA="$c" && break; done
fi
[[ -n "$JAVA" && -x "$JAVA" ]] || { echo "no Java runtime: brew install openjdk" >&2; exit 2; }
[[ -f "$TLA_JAR" ]] || { echo "missing $TLA_JAR; fetch https://github.com/tlaplus/tlaplus/releases/download/v$TLA_VERSION/tla2tools.jar" >&2; exit 2; }
[[ "$(shasum -a 256 "$TLA_JAR" | cut -d' ' -f1)" == "$TLA_SHA256" ]] || { echo "tla2tools.jar checksum mismatch" >&2; exit 2; }
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
cp "$HERE"/AttemptStateMachine.tla "$HERE"/SessionStateMachine.tla "$HERE"/*.cfg "$WORK"/
cd "$WORK"
fail=0
[[ "${MODEL_SHARD:=1/1}" =~ ^([1-9][0-9]?)/([1-9][0-9]?)$ ]] && shard="${BASH_REMATCH[1]}" shards="${BASH_REMATCH[2]}" && (( shard <= shards )) ||
  { echo "MODEL_SHARD must be N/TOTAL, such as 2/10" >&2; exit 2; }
seen=0 ran=0
check() { # name cfg module expected-regex
  seen=$((seen + 1))
  (( (seen - 1) % shards == shard - 1 )) || return 0
  ran=$((ran + 1)); local began=$SECONDS
  out="$("$JAVA" -cp "$TLA_JAR" tlc2.TLC -workers auto -config "$2" "$3" 2>&1 || true)"
  if grep -Eq "$4" <<<"$out"; then echo "ok    $1 ($((SECONDS - began))s)"; else echo "FAIL  $1"; grep -E "Error|violated|rror" <<<"$out" | head -4; fail=1; fi
}
mutate() { # module old new
  python3 - "$1" "$2" "$3" <<'PY'
import sys
m, old, new = sys.argv[1:]
s = open("AttemptStateMachine.tla").read().replace("MODULE AttemptStateMachine", "MODULE " + m)
assert s.count(old) == 1, old
open(m + ".tla", "w").write(s.replace(old, new))
PY
}
check "full model" AttemptStateMachine.cfg AttemptStateMachine.tla "No error has been found"
check "no environment faults, deadlock" NoEnvFaults.cfg AttemptStateMachine.tla "No error has been found"

mutate M1 "causes' = causes \cup c \cup Retained(e)" "causes' = causes \cup c"
check "mutant: retained callback error dropped" AttemptStateMachine.cfg M1.tla "Invariant (AmbiguityKept|RefusalCauseKept|CallbackErrorsKept) is violated"
mutate M2 'LET ok == IF commitTo = "stopped" THEN lease ELSE lease /\ grant IN' 'LET ok == TRUE IN'
check "mutant: commitment without authority" AttemptStateMachine.cfg M2.tla "Invariant (AcceptedAuthorized|StoppedAuthorized) is violated"
mutate M3 'Send("exited", kind)' 'Send(IF kind = "oom" THEN "failure" ELSE "exited", kind)'
check "mutant: post-final OOM fails the attempt" AttemptStateMachine.cfg M3.tla "Invariant PostFinalOOM is violated"
mutate M4 '    IF lease /\ grant
      THEN /\ hs'"'"' = "Dispatching"' '    IF TRUE
      THEN /\ hs'"'"' = "Dispatching"'
check "mutant: dispatch without authority" AttemptStateMachine.cfg M4.tla "Invariant DispatchAuthorized is violated"
mutate M5 '    /\ rs = "Done" /\ toHost = <<>>' '    /\ rs = "Done"'
check "mutant: EOF before draining a queued failure" AttemptStateMachine.cfg M5.tla "Invariant TerminalPrecedence is violated"
mutate M6 '{"reply", "final", "fault", "ambiguous", "invalid"}' '{"reply", "final", "stop", "fault", "ambiguous", "invalid"}'
check "mutant: stop after a model call" AttemptStateMachine.cfg M6.tla "Invariant StopParity is violated"

mutate M7 'ELSE IF hs \in {"DrainStarting", "DrainWaiting"}' 'ELSE IF FALSE'
check "mutant: request crossing the drain as a frame error" AttemptStateMachine.cfg M7.tla "Invariant (NoSpuriousFrameError|ObservedFailureKept) is violated"
mutate M8 'THEN IF HostFailureOK(f) THEN' 'THEN IF HostFailureOK(f) /\ hs # "FinalPending" THEN'
check "mutant: failure crossing a final read as a frame error" AttemptStateMachine.cfg M8.tla "Invariant (NoSpuriousFrameError|ObservedFailureKept) is violated"
mutate M9 'LET ok == IF commitTo = "stopped" THEN lease ELSE lease /\ grant IN' 'LET ok == lease /\ grant IN'
printf 'SPECIFICATION Spec\nCONSTANTS MaxTurns = 2\n          MaxGrantCalls = 1\n          EnvFaults = TRUE\nINVARIANT NeverLeaseOnlyStop\nCHECK_DEADLOCK FALSE\n' > M9w.cfg
check "mutant: stop needs the grant (lease-only stop unreachable)" M9w.cfg M9.tla "No error has been found"

unreach() { # name module witness: the mutant must make the witness unreachable
  printf 'SPECIFICATION Spec\nCONSTANTS MaxTurns = 2\n          MaxGrantCalls = 1\n          EnvFaults = TRUE\nINVARIANT %s\nCHECK_DEADLOCK FALSE\n' "$3" > "$2.w.cfg"
  check "$1" "$2.w.cfg" "$2.tla" "No error has been found"
}
mutate M10 'ELSE IF r \in {"reply", "final"} /\ ~(lease /\ grant) THEN FailDone(' 'ELSE IF r \in {"reply", "final"} /\ ~(lease /\ grant) THEN Fail('
check "mutant: late ambiguity after a returned callback" AttemptStateMachine.cfg M10.tla "Invariant NoInventedAmbiguity is violated"
mutate M11 'IF f.reason = "refused" THEN hs \in Refusing' 'IF f.reason = "refused" THEN TRUE'
check "mutant: refused accepted outside a refusal" AttemptStateMachine.cfg M11.tla "Invariant BogusDetected is violated"
mutate M12 'StopWriteOK == lease' 'StopWriteOK == lease /\ grant'
unreach "mutant: stop write needs the grant (lease-only stop unreachable)" M12 NeverLeaseOnlyStop
mutate M13 '    /\ hs \in {"Starting", "Waiting", "Dispatching", "LocalPending"} /\ rs = "Done" /\ ~hbStopped' '    /\ hs \in {"Starting", "Waiting", "Dispatching", "LocalPending"} /\ rs = "Done" /\ ~hbStopped /\ toHost = <<>>'
unreach "mutant: heartbeat fails only after observation (crossing unreachable)" M13 NeverHeartbeatCross
mutate M14 '    /\ EnvFaults /\ hs # "Done" /\ (lease \/ grant)' '    /\ EnvFaults /\ hs \notin {"Done", "Committing"} /\ (lease \/ grant)'
unreach "mutant: no authority loss during commitment (refused commit unreachable)" M14 NeverCommitRefused

mutate M15 '    /\ ~(qPub /\ lease)' '    /\ TRUE'
check "mutant: published question cancelled by grant loss" AttemptStateMachine.cfg M15.tla "Invariant AuthorityFailureIsReal is violated"
mutate M20 '    /\ ~(qPub /\ lease)' '    /\ ~(hs = "StopPending" /\ lease)'
check "mutant: lease-only exception limited to Stop pending" AttemptStateMachine.cfg M20.tla "Invariant AuthorityFailureIsReal is violated"
mutate M16 "THEN /\\ cbErr' = r /\\ cbHist' = cbHist \\cup {r}" "THEN /\\ cbErr' = \"none\" /\\ cbHist' = cbHist \\cup {r}"
check "mutant: returned callback error erased" AttemptStateMachine.cfg M16.tla "Invariant (CallbackErrorsKept|AmbiguityKept|RefusalCauseKept) is violated"
mutate M17 'THEN Fail({f.reason})' 'THEN Fail({"worker"})'
check "mutant: observed failure reason replaced" AttemptStateMachine.cfg M17.tla "Invariant ObservedFailureKept is violated"
mutate M18 'ELSE IF pendingKind = "tool" /\ toolDispatched THEN {"none", "fault"}' 'ELSE IF pendingKind = "tool" /\ toolDispatched THEN {"none", "fault", "ambiguous"}'
check "mutant: outstanding tool yields ambiguity" AttemptStateMachine.cfg M18.tla "Invariant NoInventedAmbiguity is violated"
mutate M19 'IF f.reason = "refused" THEN hs \in Refusing' 'IF f.reason = "refused" THEN hs \notin {"Starting", "Waiting"}'
check "mutant: refusal guard only before dispatch" AttemptStateMachine.cfg M19.tla "Invariant BogusDetected is violated"

mutate M21 '       /\ IF r \in {"fault", "ambiguous", "invalid"}
            THEN IF RefuseOK' '       /\ IF r \in {"fault", "ambiguous", "invalid"}
            THEN IF TRUE'
check "mutant: refuse written without authority" AttemptStateMachine.cfg M21.tla "Invariant RefusalAuthorized is violated"
mutate M22 '/\ causes'"'"' = causes \cup {"authority"} \cup Retained(r)' '/\ causes'"'"' = causes \cup {"authority"}'
check "mutant: callback error dropped when refusal is unauthorized" AttemptStateMachine.cfg M22.tla "Invariant (CallbackErrorsKept|AmbiguityKept|RefusalCauseKept) is violated"

mutate M23 '    /\ lease /\ grant   \* Check passes at publication' '    /\ TRUE   \* Check passes at publication'
check "mutant: question published after grant loss" AttemptStateMachine.cfg M23.tla "Invariant QuestionAuthorized is violated"
mutate M24 '    /\ f.ev
    /\ IF f.reason = "refused"' '    /\ TRUE
    /\ IF f.reason = "refused"'
check "mutant: failure reason accepted against its evidence" AttemptStateMachine.cfg M24.tla "Invariant BogusDetected is violated"
mutate M25 'ELSE IF f.reason \in StartReasons THEN hs \in {"Starting", "DrainStarting"}' 'ELSE IF f.reason \in StartReasons THEN TRUE'
check "mutant: start-phase failure accepted after dispatch" AttemptStateMachine.cfg M25.tla "Invariant BogusDetected is violated"
mutate M26 'ELSE IF f.type = "exited" /\ hs = "FinalPending" /\ f.ev /\' 'ELSE IF f.type = "exited" /\ hs = "FinalPending" /\'
check "mutant: exited accepted against its evidence" AttemptStateMachine.cfg M26.tla "Invariant (BogusDetected|EndRecorded) is violated"
mutate M27 'f.reason \in EndReasons
         THEN /\ hs'"'"' = "Committing"' 'TRUE
         THEN /\ hs'"'"' = "Committing"'
check "mutant: exited accepted without a CLI-end reason" AttemptStateMachine.cfg M27.tla "Invariant (BogusDetected|EndRecorded) is violated"
mutate M28 'THEN f.reason ELSE recordedEnd' 'THEN "none" ELSE recordedEnd'
check "mutant: CLI-end reason not recorded on acceptance" AttemptStateMachine.cfg M28.tla "Invariant (EndRecorded|PostFinalOOM) is violated"
mutate M29 'ELSE f.reason \in AnytimeReasons' 'ELSE TRUE'
check "mutant: failure reason outside the closed set accepted" AttemptStateMachine.cfg M29.tla "Invariant BogusDetected is violated"
mutate M30 '                 IF f.dl > BoxDeadline THEN
                   /\ rs'"'"' = "Done"
                   /\ rLease'"'"' = "expired"
                   /\ extendedRejected'"'"' = TRUE
                   /\ UNCHANGED <<toHost, runnerFail, now, hostDL, effDL, leaseExp, guardOK, guardFailed, warmTightened, leaseReset, tightDeadlineFired, hbRenewed>>
                 ELSE' '                 IF FALSE THEN
                   /\ rs'"'"' = "Done"
                   /\ rLease'"'"' = "expired"
                   /\ extendedRejected'"'"' = TRUE
                   /\ UNCHANGED <<toHost, runnerFail, now, hostDL, effDL, leaseExp, guardOK, guardFailed, warmTightened, leaseReset, tightDeadlineFired, hbRenewed>>
                 ELSE'
check "mutant: extended start deadline opens runner" AttemptStateMachine.cfg M30.tla "Invariant (ExtendedDeadlineNeverOpens|DeadlineBounded|LeaseResetOnlyAfterStart|LeaseBounded) is violated"
mutate M31 '/\ effDL'"'"' = IF f.dl < effDL THEN f.dl ELSE effDL' '/\ effDL'"'"' = effDL'
check "mutant: warm checkout ignores tightened deadline" AttemptStateMachine.cfg M31.tla "Invariant DeadlineBounded is violated"
mutate M32 '       /\ lease'"'"' = lease' '       /\ lease'"'"' = IF f.type = "start" /\ rs = "Starting" /\ f.dl <= BoxDeadline THEN TRUE ELSE lease'
check "mutant: warm start lease reset restores revoked host lease" AttemptStateMachine.cfg M32.tla "Action property AuthorityMonotonic is violated"
mutate M33 '                 IF f.dl > BoxDeadline THEN
                   /\ rs'"'"' = "Done"
                   /\ rLease'"'"' = "expired"
                   /\ extendedRejected'"'"' = TRUE
                   /\ UNCHANGED <<toHost, runnerFail, now, hostDL, effDL, leaseExp, guardOK, guardFailed, warmTightened, leaseReset, tightDeadlineFired, hbRenewed>>
                 ELSE IF f.dl <= now THEN
                   /\ rs'"'"' = "Done"
                   /\ tightDeadlineFired'"'"' = (tightDeadlineFired \/ f.dl < BoxDeadline)
                   /\ UNCHANGED <<toHost, runnerFail, now, hostDL, effDL, leaseExp, rLease, guardOK, guardFailed, warmTightened, leaseReset, extendedRejected, hbRenewed>>
                 ELSE
                   \/ /\ EnvFaults
                      /\ rs'"'"' = "Done"
                      /\ guardFailed'"'"' = TRUE
                      /\ UNCHANGED <<toHost, runnerFail, now, hostDL, effDL, leaseExp, rLease, guardOK, warmTightened, leaseReset, extendedRejected, tightDeadlineFired, hbRenewed>>
                   \/ /\ effDL'"'"' = IF f.dl < effDL THEN f.dl ELSE effDL' '                 IF FALSE THEN
                   /\ rs'"'"' = "Done"
                   /\ rLease'"'"' = "expired"
                   /\ extendedRejected'"'"' = TRUE
                   /\ UNCHANGED <<toHost, runnerFail, now, hostDL, effDL, leaseExp, guardOK, guardFailed, warmTightened, leaseReset, tightDeadlineFired, hbRenewed>>
                 ELSE IF f.dl <= now THEN
                   /\ rs'"'"' = "Done"
                   /\ tightDeadlineFired'"'"' = (tightDeadlineFired \/ f.dl < BoxDeadline)
                   /\ UNCHANGED <<toHost, runnerFail, now, hostDL, effDL, leaseExp, rLease, guardOK, guardFailed, warmTightened, leaseReset, extendedRejected, hbRenewed>>
                 ELSE
                   \/ /\ EnvFaults
                      /\ rs'"'"' = "Done"
                      /\ guardFailed'"'"' = TRUE
                      /\ UNCHANGED <<toHost, runnerFail, now, hostDL, effDL, leaseExp, rLease, guardOK, warmTightened, leaseReset, extendedRejected, tightDeadlineFired, hbRenewed>>
                   \/ /\ effDL'"'"' = f.dl'
check "mutant: start frame extends effDL past BoxDeadline" AttemptStateMachine.cfg M33.tla "(Action property DeadlineMonotonic is violated|Temporal properties were violated|Invariant (DeadlineBounded|ExtendedDeadlineNeverOpens) is violated)"
mutate M34 '                   \/ /\ EnvFaults
                      /\ rs'"'"' = "Done"
                      /\ guardFailed'"'"' = TRUE
                      /\ UNCHANGED <<toHost, runnerFail, now, hostDL, effDL, leaseExp, rLease, guardOK, warmTightened, leaseReset, extendedRejected, tightDeadlineFired, hbRenewed>>' '                   \/ /\ EnvFaults
                      /\ rs'"'"' = "Open"
                      /\ guardFailed'"'"' = TRUE
                      /\ UNCHANGED <<toHost, runnerFail, now, hostDL, effDL, leaseExp, rLease, guardOK, warmTightened, leaseReset, extendedRejected, tightDeadlineFired, hbRenewed>>'
check "mutant: guard installation failure still opens runner" AttemptStateMachine.cfg M34.tla "Invariant (GuardConfirmedBeforeOpen|DeadlineBounded) is violated"
mutate M35 '    /\ (rs # "Done" => (now < effDL /\ now < leaseExp))' '    /\ TRUE'
check "mutant: time advances past elapsed deadline or lease while runner lives" AttemptStateMachine.cfg M35.tla "(Invariant ActiveWithinTimeBounds is violated|Action property NoProgressPastExpiry is violated)"
mutate M36 'CliRequest ==
    /\ ~RunnerExpired' 'CliRequest ==
    /\ TRUE'
check "mutant: CLI makes request after deadline or lease expiry" AttemptStateMachine.cfg M36.tla "Action property NoProgressPastExpiry is violated"
mutate M37 '    /\ leaseExp'"'"' = now + LeaseWindow
    /\ hbRenewed'"'"' = TRUE
    /\ UNCHANGED <<host, runner, toHost, toRunner, result, lease, grant,
                   now, hostDL, effDL, rLease, guardOK, guardFailed,
                   warmTightened, leaseReset, extendedRejected, tightDeadlineFired, hist>>' '    /\ leaseExp'"'"' = now + LeaseWindow
    /\ effDL'"'"' = now + LeaseWindow
    /\ hbRenewed'"'"' = TRUE
    /\ UNCHANGED <<host, runner, toHost, toRunner, result, lease, grant,
                   now, hostDL, rLease, guardOK, guardFailed,
                   warmTightened, leaseReset, extendedRejected, tightDeadlineFired, hist>>'
check "mutant: heartbeat extends effective deadline" AttemptStateMachine.cfg M37.tla "(Action property DeadlineMonotonic is violated|Invariant DeadlineBounded is violated)"
mutate M38 'RunnerHeartbeat ==
    /\ EnvFaults' 'RunnerHeartbeat ==
    /\ FALSE'
unreach "mutant: heartbeat disabled (heartbeat renewal unreachable)" M38 NeverHeartbeatRenewed
mutate M39 '    /\ rs \in OpenStates /\ ~RunnerExpired' '    /\ rs \in OpenStates'
check "mutant: heartbeat renews an already-expired lease" AttemptStateMachine.cfg M39.tla "Action property NoProgressPastExpiry is violated"

mutate M60 'ProgGrantValid == grantActive /\ grantRem > 0 /\ ~grantExpired /\ ~progExited /\ progReqValid' 'ProgGrantValid == grantActive /\ ~grantExpired /\ ~progExited /\ progReqValid'
check "mutant: granted tool call allowed when grant budget exhausted" AttemptStateMachine.cfg M60.tla "Invariant CallAuthorized is violated"
mutate M61 '                     /\ progExited'"'"' = TRUE
                     /\ grantActive'"'"' = FALSE /\ grantRem'"'"' = 0 /\ grantFromModel'"'"' = FALSE /\ grantExpired'"'"' = FALSE
                     /\ UNCHANGED <<host, result, admitAuth, undefined, modelCallPending, progReqValid, localInFlight, returnToLocal, toolDispatched, callAuthOK,
                                    grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>' '                     /\ progExited'"'"' = TRUE
                     /\ UNCHANGED <<host, result, admitAuth, undefined, modelCallPending, grantActive, grantRem, grantFromModel, grantExpired, progReqValid, localInFlight, returnToLocal, toolDispatched, callAuthOK,
                                    grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit, termDuringDispatch, exitCancelsQueued>>'
check "mutant: program grant left open after local_exit while draining" AttemptStateMachine.cfg M61.tla "Invariant (GrantEndsWithProgram|GrantRequiresModelCall) is violated"
mutate M62 '    /\ IF returnToLocal THEN ProgGrantValid ELSE modelCallPending' '    /\ IF returnToLocal THEN ProgGrantValid ELSE TRUE'
check "mutant: tool invoked without a pending model call" AttemptStateMachine.cfg M62.tla "Invariant CallAuthorized is violated"
mutate M62b '    ELSE IF modelCallPending THEN {"local", "invalid"}
    ELSE {"invalid"}' '    ELSE {"local", "invalid"}'
check "mutant: program grant started without a pending model call" AttemptStateMachine.cfg M62b.tla "Invariant GrantRequiresModelCall is violated"
mutate M63 'ProgGrantValid == grantActive /\ grantRem > 0 /\ ~grantExpired /\ ~progExited /\ progReqValid' 'ProgGrantValid == grantActive /\ grantRem > 0 /\ ~progExited /\ progReqValid'
check "mutant: granted tool call allowed after grant expiry" AttemptStateMachine.cfg M63.tla "Invariant CallAuthorized is violated"
mutate M64 'ProgGrantValid == grantActive /\ grantRem > 0 /\ ~grantExpired /\ ~progExited /\ progReqValid' 'ProgGrantValid == grantActive /\ grantRem > 0 /\ ~grantExpired /\ ~progExited'
check "mutant: granted tool call allowed despite schema/tool mismatch" AttemptStateMachine.cfg M64.tla "Invariant CallAuthorized is violated"
mutate M65 '      /\ cbHist'"'"' = cbHist \cup Retained(late)
      /\ CloseGrantOnTeardown' '      /\ cbHist'"'"' = cbHist \cup Retained(late)
      /\ UNCHANGED prog'
check "mutant: program grant left open on teardown" AttemptStateMachine.cfg M65.tla "Invariant (GrantClosedOnTeardown|GrantEndsWithProgram|GrantRequiresModelCall) is violated"
mutate M66 'THEN IF localInFlight /\ (hs = "LocalPending" \/ (hs = "Dispatching" /\ returnToLocal))' 'THEN IF localInFlight /\ hs = "LocalPending"'
check "mutant: correlated local_output rejected during nested dispatch" AttemptStateMachine.cfg M66.tla "Invariant NoSpuriousFrameError is violated"
mutate M67 'AllowTermDuringDispatch == TRUE' 'AllowTermDuringDispatch == FALSE'
check "mutant: program termination rejected during nested dispatch" AttemptStateMachine.cfg M67.tla "Invariant NoSpuriousFrameError is violated"
mutate M68 'ELSE IF f.reason = "sandbox" THEN (hs \in {"Starting", "DrainStarting"} \/ localInFlight)' 'ELSE IF f.reason = "sandbox" THEN hs \in {"Starting", "DrainStarting"}'
check "mutant: sandbox failure during local execution rejected as frame error" AttemptStateMachine.cfg M68.tla "Invariant (NoSpuriousFrameError|ObservedFailureKept) is violated"
mutate M69 '    ELSE IF returnToLocal THEN {"invalid"}' '    ELSE IF returnToLocal THEN {"fault", "invalid"}'
check "mutant: unauthorized program tool callback allowed to fault" AttemptStateMachine.cfg M69.tla "Invariant CallAuthorized is violated"
mutate M70 '    ELSE IF modelCallPending THEN {"local", "invalid"}
    ELSE {"invalid"}' '    ELSE IF modelCallPending THEN {"local", "invalid"}
    ELSE {"fault", "invalid"}'
check "mutant: unauthorized direct tool callback allowed to fault" AttemptStateMachine.cfg M70.tla "Invariant CallAuthorized is violated"
mutate M71 '    /\ hs = "Dispatching" /\ pendingKind = "tool" /\ toolDispatched /\ ~qPub' '    /\ hs = "Dispatching" /\ pendingKind = "tool" /\ ~qPub'
check "mutant: unauthorized tool callback allowed to publish question and stop" AttemptStateMachine.cfg M71.tla "Invariant CallAuthorized is violated"
mutate M76 '    /\ lease /\ grant   \* dispatch-time authority check (tool)
' ''
check "mutant: tool callback invoked after authority was lost" AttemptStateMachine.cfg M76.tla "Invariant CallAuthorized is violated"
mutate M72 '                     /\ termDuringDispatch'"'"' = TRUE
                     /\ exitCancelsQueued'"'"' = (exitCancelsQueued \/ ~toolDispatched)
                     /\ grantActive'"'"' = FALSE /\ grantRem'"'"' = 0 /\ grantFromModel'"'"' = FALSE /\ grantExpired'"'"' = FALSE /\ returnToLocal'"'"' = FALSE /\ toolDispatched'"'"' = FALSE
                     /\ UNCHANGED <<modelCallPending, progReqValid, callAuthOK, grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit>>' '                     /\ termDuringDispatch'"'"' = TRUE
                     /\ exitCancelsQueued'"'"' = (exitCancelsQueued \/ ~toolDispatched)
                     /\ returnToLocal'"'"' = FALSE /\ toolDispatched'"'"' = FALSE
                     /\ UNCHANGED <<modelCallPending, grantActive, grantRem, grantFromModel, grantExpired, progReqValid, callAuthOK, grantUsed, grantRefused, grantExpiredRefused, schemaRefused, progEndedOK, progErrSeen, outDuringDispatch, outAfterExit>>'
check "mutant: program grant left open on local_exit during nested dispatch" AttemptStateMachine.cfg M72.tla "Invariant (GrantEndsWithProgram|GrantRequiresModelCall) is violated"
mutate M73 '                        /\ grantActive'"'"' = FALSE /\ grantRem'"'"' = 0 /\ grantFromModel'"'"' = FALSE /\ grantExpired'"'"' = FALSE /\ returnToLocal'"'"' = FALSE /\ toolDispatched'"'"' = FALSE
                        /\ localInFlight'"'"' = (localInFlight /\ returnToLocal /\ hs'"'"' \in Refusing)' '                        /\ returnToLocal'"'"' = FALSE /\ toolDispatched'"'"' = FALSE
                        /\ UNCHANGED <<grantActive, grantRem, grantFromModel, grantExpired>>
                        /\ localInFlight'"'"' = (localInFlight /\ returnToLocal /\ hs'"'"' \in Refusing)'
check "mutant: program grant left open on refusal" AttemptStateMachine.cfg M73.tla "Invariant (GrantEndsWithProgram|GrantRequiresModelCall) is violated"
mutate M74 '                  ELSE \* stop after tool
                    /\ callAuthOK'"'"' = (callAuthOK /\ (pendingKind = "tool" => toolDispatched))
                    /\ grantActive'"'"' = FALSE /\ grantRem'"'"' = 0 /\ grantFromModel'"'"' = FALSE /\ grantExpired'"'"' = FALSE' '                  ELSE \* stop after tool
                    /\ callAuthOK'"'"' = (callAuthOK /\ (pendingKind = "tool" => toolDispatched))
                    /\ UNCHANGED <<grantActive, grantRem, grantFromModel, grantExpired>>'
check "mutant: program grant left open on question stop" AttemptStateMachine.cfg M74.tla "Invariant (GrantEndsWithProgram|GrantRequiresModelCall) is violated"
mutate M75 '         THEN IF hs = "LocalPending" /\ grantActive /\ ~progExited' '         THEN IF hs = "LocalPending" /\ localInFlight'
check "mutant: prog_tool admitted during output drain after local_exit" AttemptStateMachine.cfg M75.tla "Invariant BogusDetected is violated"
mutate M77 '    /\ grantActive'"'"' = FALSE /\ grantRem'"'"' = 0 /\ grantFromModel'"'"' = FALSE /\ grantExpired'"'"' = FALSE
    /\ returnToLocal'"'"' = FALSE /\ toolDispatched'"'"' = FALSE
    /\ UNCHANGED <<pendingKind, commitTo, outcome, causes, runner,' '    /\ UNCHANGED <<grantActive, grantRem, grantFromModel, grantExpired>>
    /\ returnToLocal'"'"' = FALSE /\ toolDispatched'"'"' = FALSE
    /\ UNCHANGED <<pendingKind, commitTo, outcome, causes, runner,'
check "mutant: program grant left open when a failed heartbeat starts the drain" AttemptStateMachine.cfg M77.tla "Invariant (GrantEndsWithProgram|GrantRequiresModelCall) is violated"
mutate M78 'ELSE IF hs = "DrainLocal" /\ localInFlight /\ ~progExited' 'ELSE IF FALSE'
check "mutant: program tool call crossing the drain as a frame error" AttemptStateMachine.cfg M78.tla "Invariant NoSpuriousFrameError is violated"
mutate M79 'hs \in {"Starting", "DrainStarting"} \/ localInFlight' 'hs = "Starting" \/ localInFlight'
check "mutant: failed start crossing the drain as a frame error" AttemptStateMachine.cfg M79.tla "Invariant (NoSpuriousFrameError|ObservedFailureKept) is violated"
mutate M80 '    /\ Fail(IF hs \in Refusing THEN {} ELSE {"transport"})' '    /\ Fail(IF hs = "RefusalPending" THEN {} ELSE {"transport"})'
check "mutant: a refusal that could not be written ends as a lost box" AttemptStateMachine.cfg M80.tla "(Action property RefusalNotTransport is violated|Temporal properties were violated)"

for w in NeverAccepted NeverStopped NeverDrained NeverRefusalEOF NeverPostFinalOOM NeverCrossedFinal NeverCommitRefused NeverLeaseOnlyStop NeverLateRefused NeverHeartbeatCross NeverDrainRefused NeverDrainGrace NeverHostRejected NeverOwedToolAtLimit NeverBogusStarting NeverBogusWaiting NeverBogusDispatching NeverBogusLocalPending NeverBogusStopPending NeverBogusFinalPending NeverBogusRefusalPending NeverBogusDraining NeverStartFailure NeverLocalSandboxFailure NeverGrantUsed NeverGrantRefused NeverGrantExpiredRefused NeverSchemaRefused NeverOutDuringDispatch NeverOutAfterExit NeverTermDuringDispatch NeverExitCancelsQueued NeverProgErrorRecovered NeverProgToolFault NeverProgToolStop NeverWarmTightened NeverLeaseResetAccepted NeverLeaseResetRevoked NeverExtendedDeadlineRejected NeverTightDeadlineFired NeverGuardInstallFailed NeverLeaseExpired NeverHeartbeatRenewed; do
  printf 'SPECIFICATION Spec\nCONSTANTS MaxTurns = 2\n          MaxGrantCalls = 1\n          EnvFaults = TRUE\nINVARIANT %s\nCHECK_DEADLOCK FALSE\n' "$w" > "$w.cfg"
  check "reachable: $w" "$w.cfg" AttemptStateMachine.tla "Invariant $w is violated"
done

# Session-mode state machine checks (S1, S3, S5, D7).
smutate() { # module old new
  python3 - "$1" "$2" "$3" <<'PY'
import sys
m, old, new = sys.argv[1:]
s = open("SessionStateMachine.tla").read().replace("MODULE SessionStateMachine", "MODULE " + m)
assert s.count(old) == 1, old
open(m + ".tla", "w").write(s.replace(old, new))
PY
}
sunreach() { # name module witness: the mutant must make the witness unreachable
  printf 'SPECIFICATION Spec\nCONSTANTS MaxConcurrency = 2\n          MaxModelCalls = 2\n          MaxLeaseWindow = 3\n          MaxCeiling = 3\n          MaxRenewals = 2\n          MaxMessages = 1\n          MaxPauses = 0\n          EnvFaults = TRUE\n          OpeningRenewal = FALSE\n          AlwaysQueue = FALSE\n          MaxToolMismatches = 0\nINVARIANT %s\nCHECK_DEADLOCK FALSE\n' "$3" > "$2.w.cfg"
  check "$1" "$2.w.cfg" "$2.tla" "No error has been found"
}

check "session: full model" SessionStateMachine.cfg SessionStateMachine.tla "No error has been found"
check "session: no environment faults, deadlock" SessionNoEnvFaults.cfg SessionStateMachine.tla "No error has been found"
check "session: turn boundaries, buffering, steer resolution" SessionTurns.cfg SessionStateMachine.tla "No error has been found"
check "session: S5 host-only pause/resume and terminate" SessionPause.cfg SessionStateMachine.tla "No error has been found"
check "session: S5 pause/resume no environment faults, deadlock" SessionPauseNoEnvFaults.cfg SessionStateMachine.tla "No error has been found"

smutate SM1 'ELSE IF kind = "tool" /\ authTools = 0' 'ELSE IF FALSE'
check "session mutant: forged tool dispatched without model call (G3)" SessionStateMachine.cfg SM1.tla "Invariant G3ToolAuthorized is violated"

smutate SM2 'ELSE IF f.type \in {"stopped", "exited", "cancelled", "junk"}' 'ELSE IF f.type = "stopped" THEN hs'"'"' = "Done" /\ outcome'"'"' = "stopped" /\ UNCHANGED <<inFlight, reqState, shutdownSent, hLastIdleID, idleCbActive, graceCause, pauseVars, runner, turns, toRunner, causes, cbErr, cbHist, lateFaults, auth, calls, actionPastExpiry, expiredDeadlineHit, msgSent, admitAuth, runnerFail, cliOOMPost, recordedEnd, forgedToolDispatched, refuseUnauth, prematureIdle, prematureBoundaryRelease, idRegressed, reqErrSeen, toolRan, forgedRefused, sawConcurrent, crossedShutdown, sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit, pauseObs, undefined>> ELSE IF f.type \in {"exited", "cancelled", "junk"}'
check "session mutant: stopped frame ends session (G6)" SessionStateMachine.cfg SM2.tla "Invariant (G6NoStopped|BogusDetected) is violated"

smutate SM3 'ELSE IF f.type = "exited" /\ hs = "Closing" /\ shutdownSent /\ f.ev /\ f.reason \in EndReasons' 'ELSE IF f.type = "exited" /\ hs \in {"Open", "Closing"} /\ f.ev /\ f.reason \in EndReasons'
check "session mutant: exited accepted without shutdown" SessionStateMachine.cfg SM3.tla "Invariant (BogusDetected|CleanShutdown|GraceArmedInTeardown) is violated"

smutate SM4 '         ELSE IF r = "req_err"
           THEN /\ inFlight'"'"' = [inFlight EXCEPT ![s] = "none"]
                /\ Write(Frame("request_error", s, "none"), "Open")
                /\ CallsAfterWrite
                /\ reqState'"'"' = IF Unsent THEN reqState ELSE [reqState EXCEPT ![s] = "errored"]
                /\ doubleTerminal'"'"' = (doubleTerminal \/ (~Unsent /\ reqState[s] # "active"))
                /\ reqErrSeen'"'"' = (reqErrSeen \/ ~Unsent)
                /\ actionPastExpiry'"'"' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
                /\ UNCHANGED <<shutdownSent, hLastIdleID, idleCbActive, pauseVars, result, refuseUnauth, sawHeldReply>>' '         ELSE IF r = "req_err"
           THEN /\ inFlight'"'"' = EmptySlots
                /\ Write(Frame("refuse", s, "none"), "RefusalPending")
                /\ CallsAfterWrite
                /\ reqState'"'"' = IF Unsent THEN reqState ELSE [reqState EXCEPT ![s] = "errored"]
                /\ doubleTerminal'"'"' = (doubleTerminal \/ (~Unsent /\ reqState[s] # "active"))
                /\ reqErrSeen'"'"' = (reqErrSeen \/ ~Unsent)
                /\ actionPastExpiry'"'"' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
                /\ UNCHANGED <<shutdownSent, hLastIdleID, idleCbActive, pauseVars, result, refuseUnauth, sawHeldReply>>'
sunreach "session mutant: request_error tears down session" SM4 NeverRequestErrorSurvived

smutate SM5 'causes'"'"' = causes \cup c \cup Retained(e) \cup cbHist' 'causes'"'"' = causes \cup c'
check "session mutant: retained callback error dropped on teardown" SessionStateMachine.cfg SM5.tla "Invariant CallbackErrorsKept is violated"

smutate SM6 'LET ok == AuthValid IN' 'LET ok == TRUE IN'
check "session mutant: shutdown committed without authority" SessionStateMachine.cfg SM6.tla "Invariant (ShutdownAuthorized|D7NoActionPastExpiry) is violated"

smutate SM7 'Admit(kind, slot) ==
    IF ~AuthValid' 'Admit(kind, slot) ==
    IF FALSE'
check "session mutant: request dispatched without authority" SessionStateMachine.cfg SM7.tla "Invariant (DispatchAuthorized|D7NoActionPastExpiry) is violated"

smutate SM8 'Send("exited", 0, kind)' 'Send(IF kind = "oom" THEN "failure" ELSE "exited", 0, kind)'
check "session mutant: post-shutdown OOM fails session" SessionStateMachine.cfg SM8.tla "Invariant PostShutdownOOM is violated"

smutate SM9 '\E u \in (clock + 1)..Min(clock + MaxLeaseWindow, MaxCeiling) :' '\E u \in (clock + 1)..(clock + MaxLeaseWindow) :'
check "session mutant: lease renewal exceeds ceiling (D7)" SessionStateMachine.cfg SM9.tla "Invariant D7ExpiryWithinCeiling is violated"

smutate SM10 'ELSE IF f.reason \in StartReasons THEN hs \in {"Starting", "DrainStarting"}' 'ELSE IF f.reason \in StartReasons THEN TRUE'
check "session mutant: start-phase failure accepted after Open" SessionStateMachine.cfg SM10.tla "Invariant BogusDetected is violated"

smutate SM11 'ELSE IF f.type = "exited" /\ hs = "Closing" /\ shutdownSent /\ f.ev /\' 'ELSE IF f.type = "exited" /\ hs = "Closing" /\ shutdownSent /\'
check "session mutant: exited accepted against its evidence" SessionStateMachine.cfg SM11.tla "Invariant (BogusDetected|EndRecorded) is violated"

smutate SM12 '         ELSE IF r \in {"fault", "ambiguous"}
           THEN IF AuthValid' '         ELSE IF r \in {"fault", "ambiguous"}
           THEN IF TRUE'
check "session mutant: refuse written without authority" SessionStateMachine.cfg SM12.tla "Invariant (RefusalAuthorized|D7NoActionPastExpiry) is violated"

smutate SM13 '                    /\ EnterTeardown("Draining", "drain_grace")
                    /\ authTools'"'"' = 0' '                    /\ EnterTeardown("Draining", "drain_grace")
                    /\ authTools'"'"' = authTools + add'
check "session mutant: failed reply delivery still commits G3 authorizations" SessionStateMachine.cfg SM13.tla "Invariant G3OnlyDeliveredAuthorized is violated"

smutate SM14 '              /\ \/ \* Successful reply queueing commits authorizations at choice.
                    /\ toRunner'"'"' = Append(toRunner, Frame("reply", s, "none"))
                    /\ hs'"'"' = "Open"
                    /\ UNCHANGED graceCause
                    /\ authTools'"'"' = authTools + add
                    /\ sawMultiAuth'"'"' = (sawMultiAuth \/ (authTools + add >= 2))' '              /\ \/ \* Successful reply queueing commits authorizations at choice.
                    /\ toRunner'"'"' = Append(toRunner, Frame("reply", s, "none"))
                    /\ hs'"'"' = "Open"
                    /\ UNCHANGED graceCause
                    /\ authTools'"'"' = IF add > 0 /\ authTools < 1 THEN 1 ELSE authTools
                    /\ sawMultiAuth'"'"' = (sawMultiAuth \/ (IF add > 0 /\ authTools < 1 THEN 1 ELSE authTools) >= 2)'
sunreach "session mutant: multiple authorizations collapsed to one" SM14 NeverMultiToolAuthorized

smutate SM15 'AuthValid == lease /\ grant /\ clock < leaseExpiry /\ clock < MaxCeiling' 'AuthValid == lease /\ grant /\ clock < MaxCeiling'
check "session mutant: granted lease expiry ignored (D7)" SessionStateMachine.cfg SM15.tla "Invariant D7NoActionPastExpiry is violated"

smutate SM16 '/\ \E u \in (clock + 1)..Min(clock + MaxLeaseWindow, MaxCeiling) :' '/\ \E u \in clock..Min(clock + MaxLeaseWindow, MaxCeiling) :'
check "session mutant: non-future lease renewal accepted (D7)" SessionStateMachine.cfg SM16.tla "Invariant (D7NoActionPastExpiry|ShutdownAuthorized) is violated"

smutate SM17 '/\ renewals < MaxRenewals' '/\ renewals < 1'
sunreach "session mutant: renewals capped at one (repeated renewal unreachable)" SM17 NeverRepeatedLeaseRenewal

smutate SM18 '/\ pendingIdleCheck'"'"' = IF ~turnActive /\ inFlightSteers = {} /\ failedSteers = {} /\ ~deferredTurnComplete THEN TRUE ELSE pendingIdleCheck' '/\ pendingIdleCheck'"'"' = pendingIdleCheck'
check "session mutant: clean message buffered while idle with pending request never arms pendingIdleCheck" SessionTurns.cfg SM18.tla "Invariant NoStrandedBoundaryMessage is violated"

smutate SM19 '               newLast == Max(rLastMsgID, nextID) IN' '               newLast == nextID IN'
check "session mutant: boundary release regresses delivered LastMessageID after overtaking steer" SessionTurns.cfg SM19.tla "Invariant DeliveredIDMonotonic is violated"

smutate SM20 '       ELSE IF f.type = "turn_idle"
         THEN IF f.slot > msgDelivered \/ f.slot < hLastIdleID
                THEN FrameError' '       ELSE IF f.type = "turn_idle"
         THEN IF FALSE
                THEN FrameError'
check "session mutant: host accepts impossible future turn_idle last_message_id" SessionTurns.cfg SM20.tla "Invariant (BogusDetected|DeliveredIDMonotonic) is violated"

smutate SM21 'CliTurnCompletes ==
    /\ hs # "Done" /\ rs = "Open" /\ turnActive
    /\ IF inFlightSteers # {}
         THEN /\ turnActive'"'"' = FALSE
              /\ deferredTurnComplete'"'"' = TRUE' 'CliTurnCompletes ==
    /\ hs # "Done" /\ rs = "Open" /\ turnActive
    /\ IF FALSE
         THEN /\ turnActive'"'"' = FALSE
              /\ deferredTurnComplete'"'"' = TRUE'
check "session mutant: turn completion publishes idle or releases boundary while steer RPC is unresolved" SessionTurns.cfg SM21.tla "Invariant (NoPrematureIdle|NoPrematureBoundaryRelease) is violated"

smutate SM22 '       ELSE IF ActiveSlots(rPending) # {}
         THEN /\ turnActive'"'"' = FALSE
              /\ pendingIdleCheck'"'"' = TRUE' '       ELSE IF FALSE
         THEN /\ turnActive'"'"' = FALSE
              /\ pendingIdleCheck'"'"' = TRUE'
check "session mutant: turn completion publishes idle or releases boundary while requests are still pending" SessionTurns.cfg SM22.tla "Invariant (NoPrematureIdle|NoPrematureBoundaryRelease) is violated"

smutate SM23 '       /\ \/ \* Steer sid succeeded.
             IF deferredTurnComplete /\ rem = {}' '       /\ \/ \* Steer sid succeeded.
             IF deferredTurnComplete'
check "session mutant: steer success releases boundary or idle while another steer is still in flight" SessionTurns.cfg SM23.tla "Invariant (NoPrematureIdle|NoPrematureBoundaryRelease|FallbackSteerOrder) is violated"

smutate SM24 '             IF deferredTurnComplete /\ rem = {}
               THEN IF failedSteers # {}' '             IF deferredTurnComplete /\ rem = {}
               THEN IF FALSE'
check "session mutant: final successful steer drops queued failed steer and releases prematurely" SessionTurns.cfg SM24.tla "Invariant (NoPrematureIdle|NoPrematureBoundaryRelease) is violated"

smutate SM25 '             IF deferredTurnComplete /\ rem = {}
               THEN LET next == MinSet(nextFailed) IN' '             IF deferredTurnComplete /\ rem = {}
               THEN LET next == MaxSet(nextFailed) IN'
check "session mutant: failed steers restart fallback turn out of FIFO RPC order" SessionTurns.cfg SM25.tla "Invariant FallbackSteerOrder is violated"

smutate SM26 '          \/ \* Steer sid failed (raced turn completion): queue fallback and wait for all remaining steers.
             LET nextFailed == failedSteers \cup {sid} IN
             IF deferredTurnComplete /\ rem = {}' '          \/ \* Steer sid failed (raced turn completion): queue fallback and wait for all remaining steers.
             LET nextFailed == failedSteers \cup {sid} IN
             IF deferredTurnComplete'
check "session mutant: failed steer starts fallback turn while another steer is still in flight" SessionTurns.cfg SM26.tla "Invariant FallbackSteerOrder is violated"

smutate SM27 '       ELSE IF failedSteers # {}
         THEN LET next == MinSet(failedSteers) IN' '       ELSE IF FALSE
         THEN LET next == MinSet(failedSteers) IN'
check "session mutant: turn completion skips remaining queued failed steers instead of starting successive fallback turns" SessionTurns.cfg SM27.tla "Invariant (NoPrematureIdle|NoPrematureBoundaryRelease) is violated"

smutate SM28 'HostRenewLease ==
    /\ hs = "Open"' 'HostRenewLease ==
    /\ hs \in {"Starting", "Open"}'
check "session mutant: heartbeats renew lease while Starting" SessionStateMachine.cfg SM28.tla "Invariant NoStartingRenewal is violated"

smutate SM29 '         ELSE /\ hs'"'"' = "Done" /\ outcome'"'"' = "exited"
              /\ actionPastExpiry'"'"' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
              /\ UNCHANGED <<inFlight, reqState, shutdownSent, hLastIdleID, idleCbActive, graceCause, pauseVars, causes, cbErr, cbHist, lateFaults>>' '         ELSE IF lateFaults # {}
                THEN /\ hs'"'"' = "Done" /\ outcome'"'"' = "failed"
                     /\ causes'"'"' = causes \cup lateFaults
                     /\ actionPastExpiry'"'"' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
                     /\ UNCHANGED <<inFlight, reqState, shutdownSent, hLastIdleID, idleCbActive, graceCause, pauseVars, cbErr, cbHist, lateFaults>>
                ELSE /\ hs'"'"' = "Done" /\ outcome'"'"' = "exited"
                     /\ actionPastExpiry'"'"' = (actionPastExpiry \/ clock >= leaseExpiry \/ clock >= MaxCeiling)
                     /\ UNCHANGED <<inFlight, reqState, shutdownSent, hLastIdleID, idleCbActive, graceCause, pauseVars, causes, cbErr, cbHist, lateFaults>>'
sunreach "session mutant: late callback fault turns clean shutdown into error" SM29 NeverCleanShutdownWithLateFault

smutate SM30 '         THEN IF hs \in {"Starting", "Open"} /\ f.slot \notin BusySlots' '         THEN IF hs \in {"Starting", "Open", "Closing"} /\ f.slot \notin BusySlots'
check "session mutant: request dispatched after shutdown requested" SessionStateMachine.cfg SM30.tla "Invariant NoDispatchAfterShutdown is violated"

smutate SM31 '         ELSE /\ toHost = <<>> /\ runnerFail = "none"
              /\ FailDone({graceCause})' '         ELSE /\ toHost = <<>> /\ runnerFail = "none"
              /\ hs'"'"' = "Done" /\ outcome'"'"' = "exited" /\ UNCHANGED <<inFlight, reqState, shutdownSent, hLastIdleID, idleCbActive, graceCause, pauseVars, causes, cbErr, cbHist, lateFaults>>'
check "session mutant: teardown grace expiry commits exited" SessionStateMachine.cfg SM31.tla "Invariant (EndRecorded|ShutdownAuthorized|CleanShutdown) is violated"

smutate SM32 '                THEN IF GateShut
                       THEN \* Stamp new infer/tool requests into the single arrival-ordered outbox while the gate is shut.' '                THEN IF FALSE
                       THEN \* Stamp new infer/tool requests into the single arrival-ordered outbox while the gate is shut.'
check "session mutant: S5 pause dispatches new request instead of queuing" SessionPause.cfg SM32.tla "Invariant NoDispatchWhilePaused is violated"

smutate SM33 '    /\ LET idx == NextOutboxIdx
           item == outbox[idx]' '    /\ LET idx == MinSet(EligibleOutboxIdxs)
           item == outbox[idx]'
check "session mutant: S5 global FIFO lets earlier message or request precede higher-priority kind" SessionPause.cfg SM33.tla "Invariant ResumeOrderPreserved is violated"

smutate SM34 '    /\ LET idx == NextOutboxIdx
           item == outbox[idx]' '    /\ LET idx == IF \E i \in EligibleOutboxIdxs : outbox[i].kind = "msg" THEN MinSet({i \in EligibleOutboxIdxs : outbox[i].kind = "msg"}) ELSE NextOutboxIdx
           item == outbox[idx]'
check "session mutant: S5 queued message precedes held reply or queued request" SessionPause.cfg SM34.tla "Invariant ResumeOrderPreserved is violated"

smutate SM35 '         IF GateShut
           THEN /\ inFlight'"'"' = [inFlight EXCEPT ![s] = "none"]' '         IF FALSE
           THEN /\ inFlight'"'"' = [inFlight EXCEPT ![s] = "none"]'
printf 'SPECIFICATION Spec\nCONSTANTS MaxConcurrency = 2\n          MaxModelCalls = 2\n          MaxLeaseWindow = 1\n          MaxCeiling = 1\n          MaxRenewals = 0\n          MaxMessages = 1\n          MaxPauses = 1\n          EnvFaults = TRUE\n          OpeningRenewal = FALSE\n          AlwaysQueue = FALSE\n          MaxToolMismatches = 0\nINVARIANT NeverHeldReplyReleased\nCHECK_DEADLOCK FALSE\n' > SM35w.cfg
check "session mutant: S5 callback writes reply instead of holding while paused" SM35w.cfg SM35.tla "No error has been found"

smutate SM36 '       IF GateShut
         THEN /\ msgSent'"'"' = nextID
              /\ outbox'"'"' = Append(outbox, OutItem("msg", nextID, mode))' '       IF GateShut
         THEN /\ msgSent'"'"' = nextID
              /\ outbox'"'"' = outbox'
check "session mutant: S5 pause drops accepted message instead of queuing" SessionPause.cfg SM36.tla "Invariant NoDropsOnPauseResume is violated"

smutate SM37 '       ELSE IF f.type \in {"stopped", "exited", "cancelled", "junk"}' '       ELSE IF f.type = "cancelled" THEN UNCHANGED <<host, pauseVars, runner, turns, toRunner, result, auth, calls, actionPastExpiry, expiredDeadlineHit, msgSent, admitAuth, runnerFail, cliOOMPost, recordedEnd, forgedToolDispatched, refuseUnauth, prematureIdle, prematureBoundaryRelease, idRegressed, reqErrSeen, toolRan, forgedRefused, sawConcurrent, crossedShutdown, sawBoundaryReleased, steerObs, sawDeferredIdle, leaseCeilingHit, pauseObs, undefined>> ELSE IF f.type \in {"stopped", "exited", "junk"}'
check "session mutant: S5 cancelled frame accepted instead of frame error" SessionPause.cfg SM37.tla "Invariant BogusDetected is violated"

smutate SM38 '         ELSE IF r = "req_err"
           THEN /\ inFlight'"'"' = [inFlight EXCEPT ![s] = "none"]
                /\ Write(Frame("request_error", s, "none"), "Open")' '         ELSE IF r = "req_err"
           THEN /\ inFlight'"'"' = inFlight
                /\ Write(Frame("request_error", s, "none"), "Open")'
check "session mutant: S5 request receives second terminal decision" SessionStateMachine.cfg SM38.tla "Invariant OneTerminalPerRequest is violated"

smutate SM39 'EnterTeardown(target, c) ==
    /\ hs'"'"' = target
    /\ graceCause'"'"' = IF graceCause = "none" THEN c ELSE graceCause' 'EnterTeardown(target, c) ==
    /\ hs'"'"' = target
    /\ graceCause'"'"' = c'
check "session mutant: teardown re-arms grace cause on second transition" SessionStateMachine.cfg SM39.tla "Temporal properties were violated|Action property GraceCauseStable is violated"

smutate SM40 '    /\ EnterTeardown(IF hs = "Starting" THEN "DrainStarting" ELSE "Draining", "drain_grace")
    /\ toRunner'"'"' = <<>>' '    /\ hs'"'"' = "Draining" /\ UNCHANGED graceCause
    /\ toRunner'"'"' = <<>>'
check "session mutant: entering Draining without arming grace" SessionStateMachine.cfg SM40.tla "Invariant GraceArmedInTeardown is violated"

smutate SM41 '                          THEN IF GateShut \/ idleCbActive' '                          THEN IF outbox # <<>> \/ openRenew \/ idleCbActive'
check "session mutant: S5 fresh OnIdle dispatches while paused" SessionPause.cfg SM41.tla "Invariant NoDispatchWhilePaused is violated"

# The authorization slot stays occupied across other steps only when work
# queued behind the opening renewal, so its mutants and witnesses use a small
# configuration with one renewal and one pause.
slotcfg() { # invariants file [always-queue]
  printf 'SPECIFICATION Spec\nCONSTANTS MaxConcurrency = 1\n          MaxModelCalls = 1\n          MaxLeaseWindow = 2\n          MaxCeiling = 2\n          MaxRenewals = 1\n          MaxMessages = 1\n          MaxPauses = 1\n          EnvFaults = TRUE\n          OpeningRenewal = TRUE\n          AlwaysQueue = %s\n          MaxToolMismatches = 0\nINVARIANTS %s\nCHECK_DEADLOCK FALSE\n' "${3:-FALSE}" "$1" > "$2"
}
slotcfg "NoDispatchWhilePaused StaleAuthNeverCommitted GateShutWhileOpening AuthzWhileOpen ResumeOrderPreserved D7NoActionPastExpiry" Slot.cfg
check "session: authorization slot and opening renewal" Slot.cfg SessionStateMachine.tla "No error has been found"

smutate SM42 'CommitAllowed == ~paused /\ authz.busy /\ ~authz.stale' 'CommitAllowed == authz.busy'
check "session mutant: S5 authorized item commits while paused" Slot.cfg SM42.tla "Invariant (NoDispatchWhilePaused|StaleAuthNeverCommitted) is violated"

smutate SM43 '            [] item.kind = "idle" ->
                 IF ~AuthValid' '            [] item.kind = "idle" ->
                 IF FALSE'
check "session mutant: S5 OnIdle dispatches without authority" SessionPause.cfg SM43.tla "Invariant (IdleAuthorized|D7NoActionPastExpiry) is violated"

smutate SM44 '    /\ LET idx == NextOutboxIdx
           item == outbox[idx]' '    /\ LET idx == IF \E i \in EligibleOutboxIdxs : outbox[i].kind = "req" THEN MinSet({i \in EligibleOutboxIdxs : outbox[i].kind = "req"}) ELSE NextOutboxIdx
           item == outbox[idx]'
check "session mutant: S5 queued request precedes held reply" SessionPause.cfg SM44.tla "Invariant ResumeOrderPreserved is violated"

smutate SM45 '    /\ LET idx == NextOutboxIdx
           item == outbox[idx]' '    /\ LET idx == IF \E i \in EligibleOutboxIdxs : outbox[i].kind = "idle" THEN MinSet({i \in EligibleOutboxIdxs : outbox[i].kind = "idle"}) ELSE NextOutboxIdx
           item == outbox[idx]'
check "session mutant: S5 queued OnIdle precedes higher-priority wire items" SessionPause.cfg SM45.tla "Invariant ResumeOrderPreserved is violated"

smutate SM46 'ELSE IF paused'"'"' /\ ~paused THEN [authz EXCEPT !.stale = TRUE]' 'ELSE IF FALSE THEN [authz EXCEPT !.stale = TRUE]'
check "session mutant: Pause leaves a running authorization valid" Slot.cfg SM46.tla "Invariant StaleAuthNeverCommitted is violated"

smutate SM47 '    /\ hs = "Open" /\ ~paused /\ ~openRenew /\ ~authz.busy /\ EligibleOutboxIdxs # {}' '    /\ hs = "Open" /\ ~paused /\ ~authz.busy /\ EligibleOutboxIdxs # {}'
check "session mutant: item authorized while the opening renewal is pending" Slot.cfg SM47.tla "Invariant (GateShutWhileOpening|StaleAuthNeverCommitted) is violated"

smutate SM48 'GateShut == paused \/ outbox # <<>> \/ openRenew \/ AlwaysQueue' 'GateShut == paused \/ outbox # <<>> \/ AlwaysQueue'
check "session mutant: request dispatched while the opening renewal is pending" Slot.cfg SM48.tla "Invariant StaleAuthNeverCommitted is violated"

smutate SM49 '    /\ hs = "Closing" /\ ~shutdownSent
    /\ IF AuthValid' '    /\ hs = "Closing" /\ ~shutdownSent
    /\ IF TRUE'
check "session mutant: shutdown frame written without authority" SessionStateMachine.cfg SM49.tla "Invariant (D7NoActionPastExpiry|ShutdownAuthorized) is violated"

smutate SM50 'CommitAllowed == ~paused /\ authz.busy /\ ~authz.stale' 'CommitAllowed == ~paused /\ authz.busy'
check "session mutant: a withdrawn authorization commits after Resume" Slot.cfg SM50.tla "Invariant StaleAuthNeverCommitted is violated"

{ cat Slot.cfg; echo 'PROPERTY RefusalNeverDropped'; } > SlotRefusal.cfg
check "session: a refused authorization ends the session although it was withdrawn" SlotRefusal.cfg SessionStateMachine.tla "No error has been found"
smutate SM55 '    /\ IF AuthValid
         THEN /\ sawStaleDropped'"'"' = TRUE' '    /\ IF TRUE
         THEN /\ sawStaleDropped'"'"' = TRUE'
check "session mutant: the refusal of a withdrawn authorization is discarded" SlotRefusal.cfg SM55.tla "(Action property RefusalNeverDropped is violated|Temporal properties were violated)"

smutate SM56 '    /\ IF AuthValid
         THEN /\ sawStaleDropped'"'"' = TRUE' '    /\ IF lease /\ grant
         THEN /\ sawStaleDropped'"'"' = TRUE'
check "session mutant: a withdrawn authorization outlives the lease" SlotRefusal.cfg SM56.tla "(Action property RefusalNeverDropped is violated|Temporal properties were violated)"
smutate SM57 '    /\ Fail(IF Refusing THEN {} ELSE {"transport"})' '    /\ Fail(IF hs = "RefusalPending" THEN {} ELSE {"transport"})'
check "session mutant: a refusal that could not be written ends as a lost box" SessionStateMachine.cfg SM57.tla "(Action property RefusalNotTransport is violated|Temporal properties were violated)"
smutate SM58 '    /\ authTools'"'"' = IF Unsent THEN 0 ELSE authTools' '    /\ authTools'"'"' = authTools'
check "session mutant: tool authorizations survive a failed write" SessionStateMachine.cfg SM58.tla "Invariant DrainKeepsNothing is violated"

smutate SM51 'ELSE IF f.type = "exited" /\ hs = "Closing" /\ shutdownSent /\ f.ev /\ f.reason \in EndReasons' 'ELSE IF f.type = "exited" /\ hs = "Closing" /\ f.ev /\ f.reason \in EndReasons'
check "session mutant: exited accepted before the shutdown frame is written" SessionStateMachine.cfg SM51.tla "Invariant (BogusDetected|CleanShutdown|ShutdownAuthorized) is violated"

# The host sends every emission through the outbox and its authorization slot,
# even when nothing else is queued. AlwaysQueue models that, so a pause can
# withdraw the first authorization of an otherwise idle outbox.
slotcfg "NoDispatchWhilePaused StaleAuthNeverCommitted GateShutWhileOpening AuthzWhileOpen ResumeOrderPreserved D7NoActionPastExpiry" SlotQueued.cfg TRUE
echo 'PROPERTY RefusalNeverDropped' >> SlotQueued.cfg
check "session: every emission through the authorization slot" SlotQueued.cfg SessionStateMachine.tla "No error has been found"
printf 'SPECIFICATION Spec\nCONSTANTS MaxConcurrency = 1\n          MaxModelCalls = 1\n          MaxLeaseWindow = 2\n          MaxCeiling = 2\n          MaxRenewals = 1\n          MaxMessages = 1\n          MaxPauses = 1\n          EnvFaults = TRUE\n          OpeningRenewal = FALSE\n          AlwaysQueue = TRUE\n          MaxToolMismatches = 0\nINVARIANTS StaleAuthNeverCommitted\nCHECK_DEADLOCK FALSE\n' > SlotIdle.cfg
smutate SM52 'ELSE IF paused'"'"' /\ ~paused THEN [authz EXCEPT !.stale = TRUE]' 'ELSE IF FALSE THEN [authz EXCEPT !.stale = TRUE]'
check "session mutant: Pause leaves the first authorization of an idle outbox valid" SlotIdle.cfg SM52.tla "Invariant StaleAuthNeverCommitted is violated"

# Tool authorization through the outbox. The host commits a reply's tool
# authorizations and dispatches tool requests from the outbox, never directly.
# The configurations above with AlwaysQueue allow no tools (a pause bounds
# them out), so this one queues every emission with tools and no pause.
queuedtools() { # invariants file [properties]
  {
    printf 'SPECIFICATION Spec\nCONSTANTS MaxConcurrency = 2\n          MaxModelCalls = 2\n          MaxLeaseWindow = 2\n          MaxCeiling = 2\n          MaxRenewals = 0\n          MaxMessages = 0\n          MaxPauses = 0\n          EnvFaults = TRUE\n          OpeningRenewal = FALSE\n          AlwaysQueue = TRUE\n          MaxToolMismatches = 1\nINVARIANTS %s\n' "$1"
    if [[ -n "${3:-}" ]]; then printf 'PROPERTIES %s\n' "$3"; fi
    printf 'CHECK_DEADLOCK FALSE\n'
  } > "$2"
}
queuedtools "G3ToolAuthorized G3OnlyDeliveredAuthorized DrainKeepsNothing ToolMismatchBounded StaleAuthNeverCommitted D7NoActionPastExpiry OneTerminalPerRequest DispatchAuthorized" QueuedTools.cfg "RefusalNotTransport ToolMismatchRetiresEachStep"
check "session: tool authorization through the outbox" QueuedTools.cfg SessionStateMachine.tla "No error has been found"

smutate SM53 '                            /\ paused'"'"' = FALSE /\ outbox'"'"' = <<>>
                            /\ authTools'"'"' = 0' '                            /\ paused'"'"' = FALSE /\ outbox'"'"' = <<>>
                            /\ authTools'"'"' = authTools + add'
check "session mutant: queued reply commits G3 authorizations when its write fails" QueuedTools.cfg SM53.tla "Invariant G3OnlyDeliveredAuthorized is violated"

smutate SM54 '                 ELSE IF item.sub = "tool" /\ authTools = 0
                   THEN /\ cbErr'"'"' = "invalid"' '                 ELSE IF FALSE
                   THEN /\ cbErr'"'"' = "invalid"'
check "session mutant: queued tool request dispatched without authorization" QueuedTools.cfg SM54.tla "Invariant G3ToolAuthorized is violated"

smutate SM59 '      /\ IF toolMismatchRefusals < MaxToolMismatches' '      /\ IF TRUE'
check "session mutant: unbounded tool claim mismatches allowed" SessionStateMachine.cfg SM59.tla "Invariant ToolMismatchBounded is violated"
check "session mutant: unbounded queued tool claim mismatches allowed" QueuedTools.cfg SM59.tla "Invariant ToolMismatchBounded is violated"

smutate SM60 '                /\ \/ /\ outbox'"'"' = nextOutbox
                      /\ toRunner'"'"' = Append(toRunner, Frame("request_error", slot, "none"))
                      /\ hs'"'"' = "Open"
                      /\ UNCHANGED <<graceCause, paused, undeliveredAuth>>
                      /\ authTools'"'"' = authTools - retire' '                /\ \/ /\ outbox'"'"' = nextOutbox
                      /\ toRunner'"'"' = Append(toRunner, Frame("request_error", slot, "none"))
                      /\ hs'"'"' = "Open"
                      /\ UNCHANGED <<graceCause, paused, undeliveredAuth>>
                      /\ authTools'"'"' = authTools'
check "session mutant: tool claim mismatch leaves pending authorization unretired" SessionStateMachine.cfg SM60.tla "Action property ToolMismatchRetiresEachStep is violated"
check "session mutant: queued tool claim mismatch leaves pending authorization unretired" QueuedTools.cfg SM60.tla "Action property ToolMismatchRetiresEachStep is violated"

smutate SM61 '                   \/ /\ rs = "Done"
                      /\ EnterTeardown("Draining", "drain_grace")
                      /\ paused'"'"' = FALSE /\ outbox'"'"' = <<>>
                      /\ authTools'"'"' = 0
                      /\ undeliveredAuth'"'"' = (undeliveredAuth \/ authTools'"'"' > 0)
                      /\ UNCHANGED toRunner' '                   \/ /\ rs = "Done"
                      /\ EnterTeardown("Draining", "drain_grace")
                      /\ paused'"'"' = FALSE /\ outbox'"'"' = <<>>
                      /\ authTools'"'"' = authTools - retire
                      /\ undeliveredAuth'"'"' = (undeliveredAuth \/ authTools'"'"' > 0)
                      /\ UNCHANGED toRunner'
check "session mutant: failed request_error write on tool claim mismatch leaves approvals in ledger" SessionStateMachine.cfg SM61.tla "Invariant (G3OnlyDeliveredAuthorized|DrainKeepsNothing) is violated"
check "session mutant: failed request_error write on queued tool claim mismatch leaves approvals in ledger" QueuedTools.cfg SM61.tla "Invariant (G3OnlyDeliveredAuthorized|DrainKeepsNothing) is violated"

for w in NeverAuthorizedToolRan NeverMultiToolAuthorized NeverTwoToolsRan NeverForgedToolRefused NeverToolMismatchSurvived NeverToolMismatchBoundFatal; do
  queuedtools "$w" "SQ_$w.cfg"
  check "session queued tools reachable: $w" "SQ_$w.cfg" SessionStateMachine.tla "Invariant $w is violated"
done

for w in NeverStaleAuthDropped NeverOpeningRenewal; do
  slotcfg "$w" "SS_$w.cfg"
  check "session slot reachable: $w" "SS_$w.cfg" SessionStateMachine.tla "Invariant $w is violated"
done

for w in NeverCleanShutdown NeverMessageDelivered NeverConcurrentInFlight NeverRequestErrorSurvived NeverAuthorizedToolRan NeverMultiToolAuthorized NeverTwoToolsRan NeverForgedToolRefused NeverLeaseRenewed NeverRepeatedLeaseRenewal NeverLeaseDeadlineExpired NeverLeaseCeilingHit NeverPostShutdownOOM NeverCleanShutdownWithLateFault NeverClosingGraceExpired NeverDrainingGraceExpired NeverCrossedShutdown NeverDrained NeverBogusStart NeverBogusStarting NeverBogusOpen NeverBogusClosing NeverBogusRefusalPending NeverBogusDraining; do
  printf 'SPECIFICATION Spec\nCONSTANTS MaxConcurrency = 2\n          MaxModelCalls = 2\n          MaxLeaseWindow = 3\n          MaxCeiling = 3\n          MaxRenewals = 2\n          MaxMessages = 1\n          MaxPauses = 0\n          EnvFaults = TRUE\n          OpeningRenewal = FALSE\n          AlwaysQueue = FALSE\n          MaxToolMismatches = 0\nINVARIANT %s\nCHECK_DEADLOCK FALSE\n' "$w" > "S_$w.cfg"
  check "session reachable: $w" "S_$w.cfg" SessionStateMachine.tla "Invariant $w is violated"
done

for w in NeverToolMismatchSurvived NeverToolMismatchBoundFatal; do
  printf 'SPECIFICATION Spec\nCONSTANTS MaxConcurrency = 2\n          MaxModelCalls = 2\n          MaxLeaseWindow = 3\n          MaxCeiling = 3\n          MaxRenewals = 2\n          MaxMessages = 1\n          MaxPauses = 0\n          EnvFaults = TRUE\n          OpeningRenewal = FALSE\n          AlwaysQueue = FALSE\n          MaxToolMismatches = 1\nINVARIANT %s\nCHECK_DEADLOCK FALSE\n' "$w" > "S_$w.cfg"
  check "session reachable: $w" "S_$w.cfg" SessionStateMachine.tla "Invariant $w is violated"
done

for w in NeverBoundaryReleased NeverSteerResolved NeverMultiSteerInFlight NeverMixedSteerFallback NeverFailedFallbackFIFO NeverDeferredIdleFired; do
  printf 'SPECIFICATION Spec\nCONSTANTS MaxConcurrency = 1\n          MaxModelCalls = 1\n          MaxLeaseWindow = 2\n          MaxCeiling = 2\n          MaxRenewals = 0\n          MaxMessages = 3\n          MaxPauses = 0\n          EnvFaults = TRUE\n          OpeningRenewal = FALSE\n          AlwaysQueue = FALSE\n          MaxToolMismatches = 0\nINVARIANT %s\nCHECK_DEADLOCK FALSE\n' "$w" > "ST_$w.cfg"
  check "session turns reachable: $w" "ST_$w.cfg" SessionStateMachine.tla "Invariant $w is violated"
done

for w in NeverHeldReplyReleased NeverQueuedReqDispatched NeverQueuedMsgDelivered NeverPauseTimeoutShutdown NeverTerminateWhilePaused NeverIdleAuthorized; do
  printf 'SPECIFICATION Spec\nCONSTANTS MaxConcurrency = 2\n          MaxModelCalls = 2\n          MaxLeaseWindow = 1\n          MaxCeiling = 1\n          MaxRenewals = 0\n          MaxMessages = 1\n          MaxPauses = 1\n          EnvFaults = TRUE\n          OpeningRenewal = FALSE\n          AlwaysQueue = FALSE\n          MaxToolMismatches = 0\nINVARIANT %s\nCHECK_DEADLOCK FALSE\n' "$w" > "SP_$w.cfg"
  check "session pause reachable: $w" "SP_$w.cfg" SessionStateMachine.tla "Invariant $w is violated"
done

printf 'SPECIFICATION Spec\nCONSTANTS MaxConcurrency = 1\n          MaxModelCalls = 1\n          MaxLeaseWindow = 2\n          MaxCeiling = 2\n          MaxRenewals = 1\n          MaxMessages = 0\n          MaxPauses = 1\n          EnvFaults = TRUE\n          OpeningRenewal = FALSE\n          AlwaysQueue = FALSE\n          MaxToolMismatches = 0\nINVARIANT NeverRenewWhilePaused\nCHECK_DEADLOCK FALSE\n' > "SP_NeverRenewWhilePaused.cfg"
check "session pause reachable: NeverRenewWhilePaused" "SP_NeverRenewWhilePaused.cfg" SessionStateMachine.tla "Invariant NeverRenewWhilePaused is violated"
echo "shard $MODEL_SHARD: ran $ran of $seen checks"
exit $fail
