#!/usr/bin/env bash
# Model-checks the AgentTether attempt state machine with TLC.
#   model/run.sh
# 1. The full model with authority loss, deadline and refusal grace.
# 2. The model without environment faults, checking for deadlock.
# 3. Mutants, each reintroducing a reviewed defect, must violate a named invariant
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
cp "$HERE"/AttemptStateMachine.tla "$HERE"/*.cfg "$WORK"/
cd "$WORK"
fail=0
check() { # name cfg module expected-regex
  out="$("$JAVA" -cp "$TLA_JAR" tlc2.TLC -workers auto -config "$2" "$3" 2>&1 || true)"
  if grep -Eq "$4" <<<"$out"; then echo "ok    $1"; else echo "FAIL  $1"; grep -E "Error|violated|rror" <<<"$out" | head -4; fail=1; fi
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

mutate M7 '    /\ hbCross'"'"' = (hs \in {"StopPending", "FinalPending", "RefusalPending"} /\ toHost # <<>>)
    /\ UNCHANGED <<host,' '    /\ hbCross'"'"' = (hs \in {"StopPending", "FinalPending", "RefusalPending"} /\ toHost # <<>>)
    /\ hs'"'"' = "Draining"
    /\ UNCHANGED <<pendingKind, commitTo,'
check "mutant: heartbeat write failure drains" AttemptStateMachine.cfg M7.tla "Invariant (NoSpuriousFrameError|ObservedFailureKept) is violated"
mutate M8 'THEN IF HostFailureOK(f) THEN' 'THEN IF HostFailureOK(f) /\ hs # "FinalPending" THEN'
check "mutant: failure crossing a final read as a frame error" AttemptStateMachine.cfg M8.tla "Invariant (NoSpuriousFrameError|ObservedFailureKept) is violated"
mutate M9 'LET ok == IF commitTo = "stopped" THEN lease ELSE lease /\ grant IN' 'LET ok == lease /\ grant IN'
printf 'SPECIFICATION Spec\nCONSTANTS MaxTurns = 3\n          EnvFaults = TRUE\nINVARIANT NeverLeaseOnlyStop\nCHECK_DEADLOCK FALSE\n' > M9w.cfg
check "mutant: stop needs the grant (lease-only stop unreachable)" M9w.cfg M9.tla "No error has been found"

unreach() { # name module witness: the mutant must make the witness unreachable
  printf 'SPECIFICATION Spec\nCONSTANTS MaxTurns = 3\n          EnvFaults = TRUE\nINVARIANT %s\nCHECK_DEADLOCK FALSE\n' "$3" > "$2.w.cfg"
  check "$1" "$2.w.cfg" "$2.tla" "No error has been found"
}
mutate M10 'ELSE IF r \in {"reply", "final"} /\ ~(lease /\ grant) THEN FailDone(' 'ELSE IF r \in {"reply", "final"} /\ ~(lease /\ grant) THEN Fail('
check "mutant: late ambiguity after a returned callback" AttemptStateMachine.cfg M10.tla "Invariant NoInventedAmbiguity is violated"
mutate M11 'IF f.reason = "refused" THEN hs = "RefusalPending"' 'IF f.reason = "refused" THEN TRUE'
check "mutant: refused accepted outside a refusal" AttemptStateMachine.cfg M11.tla "Invariant BogusDetected is violated"
mutate M12 'ELSE IF r = "stop" /\ ~lease THEN FailDone(' 'ELSE IF r = "stop" /\ ~(lease /\ grant) THEN FailDone('
unreach "mutant: stop write needs the grant (lease-only stop unreachable)" M12 NeverLeaseOnlyStop
mutate M13 '    /\ hs \notin {"Start", "Done"} /\ rs = "Done" /\ ~hbStopped' '    /\ hs \notin {"Start", "Done"} /\ rs = "Done" /\ ~hbStopped /\ toHost = <<>>'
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
mutate M18 'ELSE {"none", "fault"}' 'ELSE {"none", "fault", "ambiguous"}'
check "mutant: outstanding tool yields ambiguity" AttemptStateMachine.cfg M18.tla "Invariant NoInventedAmbiguity is violated"
mutate M19 'IF f.reason = "refused" THEN hs = "RefusalPending"' 'IF f.reason = "refused" THEN hs \notin {"Starting", "Waiting"}'
check "mutant: refusal guard only before dispatch" AttemptStateMachine.cfg M19.tla "Invariant BogusDetected is violated"

mutate M21 'THEN IF RefuseOK' 'THEN IF TRUE'
check "mutant: refuse written without authority" AttemptStateMachine.cfg M21.tla "Invariant RefusalAuthorized is violated"
mutate M22 '/\ causes'"'"' = causes \cup {"authority"} \cup Retained(r)' '/\ causes'"'"' = causes \cup {"authority"}'
check "mutant: callback error dropped when refusal is unauthorized" AttemptStateMachine.cfg M22.tla "Invariant (CallbackErrorsKept|AmbiguityKept|RefusalCauseKept) is violated"

mutate M23 '    /\ lease /\ grant   \* Check passes at publication' '    /\ TRUE   \* Check passes at publication'
check "mutant: question published after grant loss" AttemptStateMachine.cfg M23.tla "Invariant QuestionAuthorized is violated"
mutate M24 '    /\ f.ev
    /\ IF f.reason = "refused"' '    /\ TRUE
    /\ IF f.reason = "refused"'
check "mutant: failure reason accepted against its evidence" AttemptStateMachine.cfg M24.tla "Invariant BogusDetected is violated"
mutate M25 'ELSE IF f.reason \in StartReasons THEN hs = "Starting"' 'ELSE IF f.reason \in StartReasons THEN TRUE'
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

for w in NeverAccepted NeverStopped NeverDrained NeverRefusalEOF NeverPostFinalOOM NeverCrossedFinal NeverCommitRefused NeverLeaseOnlyStop NeverLateRefused NeverHeartbeatCross NeverHostRejected NeverOwedToolAtLimit NeverBogusStarting NeverBogusWaiting NeverBogusDispatching NeverBogusStopPending NeverBogusFinalPending NeverBogusRefusalPending NeverBogusDraining NeverStartFailure; do
  printf 'SPECIFICATION Spec\nCONSTANTS MaxTurns = 3\n          EnvFaults = TRUE\nINVARIANT %s\nCHECK_DEADLOCK FALSE\n' "$w" > "$w.cfg"
  check "reachable: $w" "$w.cfg" AttemptStateMachine.tla "Invariant $w is violated"
done
exit $fail
