#!/bin/bash
# Copyright 2026 NOFire AI. All rights reserved.
# Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.
#
# Smoke test for what Brig Enterprise adds to the core: the real binary's
# help, completion and version, and brig login and brig logout against the
# fake authorization server. The core has its own, script/smoke.sh at the
# root.
#
#   enterprise/script/smoke.sh
set -uo pipefail
cd "$(dirname "$0")/.."

# Nothing here is answered by a person. The refusals below are what brig
# does with nobody to ask, and brig decides that by looking at its stdin.
exec < /dev/null

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# brig runs with the caller's HOME. Telemetry would read and write that
# home's ~/.hull, so it is off.
export HULL_TELEMETRY_DISABLED=1

# Assertions capture brig's output first rather than piping it into grep -q,
# which can kill brig with SIGPIPE mid-write.
fail=0
ok()  { printf '  ok   %s\n' "$1"; }
bad() { printf '  FAIL %s\n' "$1"; fail=1; }

go build -o "$WORK/brig" ./cmd/brig || { echo "build failed"; exit 1; }

# --- the commands Brig Enterprise adds ---
out="$("$WORK/brig" version 2>&1)"
case "$out" in
  "brig "*", enterprise)") ok "brig version names the enterprise edition" ;;
  *) bad "brig version names the enterprise edition -- got: $out" ;;
esac
out="$("$WORK/brig" help 2>&1)"
case "$out" in
  *"brig login [URL]"*"brig logout [URL]"*"brig telemetry status|on|off"*) ok "brig help lists login and logout" ;;
  *) bad "brig help lists login and logout -- got: $out" ;;
esac
out="$("$WORK/brig" login --help 2>&1)"; rc=$?
case "$out" in
  "brig login -- log in to NOFire AI"*) [ "$rc" = 0 ] && ok "brig login --help prints its usage" \
    || bad "brig login --help exited $rc" ;;
  *) bad "brig login --help prints its usage -- got (exit $rc): $out" ;;
esac
out="$("$WORK/brig" __complete -- lo 2>/dev/null | tr '\n' ' ')"
[ "$out" = ":names login logout " ] && ok "completion offers login and logout" \
  || bad "completion offers login and logout -- got: $out"
out="$("$WORK/brig" __complete -- login - 2>/dev/null | tr '\n' ' ')"
[ "$out" = ":names --browser --device --ttl " ] && ok "completion offers brig login's flags" \
  || bad "completion offers brig login's flags -- got: $out"

# --- brig policy relax ---
# brig policy is registered by Brig Enterprise, so its help and completion are
# the build's: the core's text and subcommands, with relax added.
for spelling in "policy --help" "policy -h" "help policy" "policy help"; do
  out="$("$WORK/brig" $spelling 2>&1)"
  case "$out" in
    "brig policy -- manage egress policies"*"brig policy relax ..."*) ok "brig $spelling names relax" ;;
    *) bad "brig $spelling names relax -- got: $out" ;;
  esac
done
out="$("$WORK/brig" __complete -- policy "" 2>/dev/null | tr '\n' ' ')"
case "$out" in
  ":names "*" ls "*"relax "*) ok "completion offers the core's policy subcommands and relax" ;;
  *) bad "completion offers the core's policy subcommands and relax -- got: $out" ;;
esac

# --- brig recordings ---
out="$("$WORK/brig" help 2>&1)"
case "$out" in
  *"brig logout [URL]"*"brig recordings flush"*"brig telemetry status|on|off"*) ok "brig help lists recordings" ;;
  *) bad "brig help lists recordings -- got: $out" ;;
esac
out="$("$WORK/brig" __complete -- rec 2>/dev/null | tr '\n' ' ')"
[ "$out" = ":names recordings " ] && ok "completion offers recordings" \
  || bad "completion offers recordings -- got: $out"
out="$("$WORK/brig" __complete -- recordings "" 2>/dev/null | tr '\n' ' ')"
[ "$out" = ":names flush " ] && ok "completion offers recordings flush" \
  || bad "completion offers recordings flush -- got: $out"
# With nothing waiting, flush sends nothing and creates nothing in the home.
home="$WORK/recordings-home"; mkdir "$home"
out="$(HOME="$home" "$WORK/brig" recordings flush 2>&1)"; rc=$?
case "$out" in
  "recordings: 0 sent and closed, 0 waiting for a login or a live run, 0 not sent yet") [ "$rc" = 0 ] \
    && ok "brig recordings flush with nothing waiting" || bad "brig recordings flush exited $rc" ;;
  *) bad "brig recordings flush with nothing waiting -- got (exit $rc): $out" ;;
esac
[ -z "$(ls -A "$home")" ] && ok "brig recordings flush leaves the home empty" \
  || bad "brig recordings flush wrote into the home: $(ls -A "$home")"

# --- brig mcp-credential, which the broker runs ---
# Hidden: no help line and no completion, but it runs. A deployment that is
# not one normalised URL, or a call without exactly the deployment and the
# MCP URL, is a usage error before the keychain is read.
out="$("$WORK/brig" help 2>&1)"
case "$out" in
  *mcp-credential*) bad "brig help lists mcp-credential" ;;
  *) ok "brig help does not list mcp-credential" ;;
esac
out="$("$WORK/brig" __complete -- mcp 2>/dev/null | tr '\n' ' ')"
case "$out" in
  *mcp-credential*) bad "completion offers mcp-credential -- got: $out" ;;
  *) ok "completion does not offer mcp-credential" ;;
esac
"$WORK/brig" mcp-credential https://MY.nofire.ai/ https://mcp.nofire.ai/mcp >/dev/null 2>&1; rc=$?
[ "$rc" = 2 ] && ok "brig mcp-credential refuses a URL that is not normalised" \
  || bad "brig mcp-credential with a URL that is not normalised exited $rc, want 2"
"$WORK/brig" mcp-credential https://my.nofire.ai >/dev/null 2>&1; rc=$?
[ "$rc" = 2 ] && ok "brig mcp-credential without the MCP URL is a usage error" \
  || bad "brig mcp-credential without the MCP URL exited $rc, want 2"
out="$("$WORK/brig" mcp-credential --bogus 2>/dev/null)"; rc=$?
[ "$rc" != 0 ] && [ -z "$out" ] && ok "brig mcp-credential with wrong arguments fails and prints nothing on stdout" \
  || bad "brig mcp-credential with wrong arguments exited $rc and printed: $out"

# --- brig login against the fake authorization server ---
# fakenofire grants a token to whoever asks (-approve auto). brig-stored is a
# test binary of internal/login that is Brig Enterprise itself, with the
# login tokens in the JSON file BRIG_TEST_LOGIN_STORE names, so that the
# login and the logout below, two processes, share one store without
# touching the keychain of whoever runs this.
go build -o "$WORK/fakenofire" ./internal/nofireauth/fakeas/fakenofire || { echo "build failed"; exit 1; }
go test -c -o "$WORK/brig-stored.test" ./internal/login || { echo "build failed"; exit 1; }
printf '#!/bin/sh\nBRIG_TEST_BRIG_HELPER=1 exec %q "$@"\n' "$WORK/brig-stored.test" > "$WORK/brig-stored"
chmod +x "$WORK/brig-stored"
"$WORK/fakenofire" -addr 127.0.0.1:0 -approve auto -url-file "$WORK/fakenofire.url" > "$WORK/fakenofire.out" 2>&1 &
fakenofire_pid=$!
trap 'kill "$fakenofire_pid" 2>/dev/null; rm -rf "$WORK"' EXIT
for _ in $(seq 100); do [ -s "$WORK/fakenofire.url" ] && break; sleep 0.1; done
LOGIN_URL="$(cat "$WORK/fakenofire.url" 2>/dev/null)"
login_store="$WORK/login-store.json"
# brig logout writes the reporting agent's stop marker under brig's state
# directory. Without a scratch one, each run of this script left a marker and
# a lock for a fake deployment in the ~/.brig of whoever ran it.
login_state="$WORK/login-state"
if [ -z "$LOGIN_URL" ]; then
  bad "fakenofire did not report its URL -- got: $(cat "$WORK/fakenofire.out")"
else
  out="$(BRIG_STATE_DIR="$login_state" BRIG_TEST_LOGIN_STORE="$login_store" "$WORK/brig-stored" login "$LOGIN_URL" --device --ttl 1d 2>&1)"; rc=$?
  case "$out" in
    *"Logged in to"*) [ "$rc" = 0 ] && ok "brig login --device against the fake logs in" \
      || bad "brig login --device exited $rc -- got: $out" ;;
    *) bad "brig login --device prints Logged in to -- got (exit $rc): $out" ;;
  esac
  grep -qF "$LOGIN_URL" "$login_store" 2>/dev/null \
    && ok "the login store holds the deployment URL after login" \
    || bad "the login store holds $LOGIN_URL after login -- got: $(cat "$login_store" 2>&1)"

  out="$(BRIG_STATE_DIR="$login_state" BRIG_TEST_LOGIN_STORE="$login_store" "$WORK/brig-stored" logout "$LOGIN_URL" 2>&1)"; rc=$?
  if [ "$rc" = 0 ] && ! grep -qF "$LOGIN_URL" "$login_store"; then
    ok "brig logout exits 0 and removes the token from the store"
  else
    bad "brig logout exited $rc, store: $(cat "$login_store") -- got: $out"
  fi
  # The marker is the proof that logout wrote its state where BRIG_STATE_DIR
  # says, and so nowhere else.
  [ -n "$(ls "$login_state"/host/report-*.stopped 2>/dev/null)" ] \
    && ok "brig logout writes the stop marker under BRIG_STATE_DIR" \
    || bad "brig logout wrote no stop marker under $login_state -- got: $(ls -R "$login_state" 2>&1)"

  # A deployment named only by the environment is confirmed, and without a
  # terminal nobody can: the login is refused before the store is touched.
  printf '{}' > "$login_store"
  out="$(BRIG_NOFIRE_URL="$LOGIN_URL" BRIG_STATE_DIR="$login_state" BRIG_TEST_LOGIN_STORE="$login_store" "$WORK/brig-stored" login --device 2>&1 </dev/null)"; rc=$?
  case "$out" in
    *"(from BRIG_NOFIRE_URL)"*"BRIG_NOFIRE_URL names $LOGIN_URL, and brig needs a terminal to confirm it. Pass the URL as an argument to log in without one"*)
      if [ "$rc" != 0 ] && [ "$(cat "$login_store")" = '{}' ]; then
        ok "an environment deployment without a terminal is named, refused, and stores nothing"
      else
        bad "the environment deployment refusal exited $rc, store: $(cat "$login_store")"
      fi ;;
    *) bad "the environment deployment without a terminal is named and refused -- got (exit $rc): $out" ;;
  esac
fi

out="$(BRIG_STATE_DIR="$login_state" BRIG_TEST_LOGIN_STORE="$WORK/login-evil.json" "$WORK/brig-stored" login https://user@evil.example 2>&1)"; rc=$?
case "$out" in
  *"has a user name or password"*)
    [ "$rc" != 0 ] && [ ! -e "$WORK/login-evil.json" ] \
      && ok "brig login refuses a URL with user info" \
      || bad "the user info refusal exited $rc or wrote a store" ;;
  *) bad "brig login refuses a URL with user info -- got (exit $rc): $out" ;;
esac

# --- a stub hull on Linux ---
# It logs its argv and answers what a run, plan or info asks it. inspect finds
# no sandbox, so a run boots one, and every exec answers with nothing, so the
# run stops at the mount check, which reads nothing back. LH_HULL_VERSION
# lets a case play a hull older than the one this brig boots on.
mkdir -p "$WORK/lh"
cat > "$WORK/lh/hull" <<'STUB'
#!/bin/sh
{ printf 'argv:'; printf ' %s' "$@"; printf '\n'; } >> "${LH_LOG:-/dev/null}"
case "$1" in
--version) printf 'hull version %s (go1.26.8, linux/amd64)\n' "${LH_HULL_VERSION:-0.3.0}" ;;
inspect) printf 'error: instance not found: %s\n' "$2" >&2; exit 1 ;;
esac
exit 0
STUB
chmod +x "$WORK/lh/hull"

# --- the nofire MCP server on brig login ---
# A nofire server with no credential is served by the login. brig plan names
# the login and the MCP server the deployment publishes, and asks nothing: a
# preview does not sign in. A deployment that publishes no MCP server is
# refused. The runtime is the stub hull, named: with none named, brig picks
# one from /usr/bin and /bin, which is whatever this host has there (a docker,
# on many), and the plan would describe that runtime rather than the stub.
mkdir -p "$WORK/mcp-policies" "$WORK/mcp-home"
cat > "$WORK/mcp-policies/nofire-login.yaml" <<'YAML'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: nofire-login
spec:
  mcp:
    - name: nofire
      preset: nofire
      tools:
        allow: [nofire_search_entities]
YAML
mcp_env=(PATH=/usr/bin:/bin HOME="$WORK/mcp-home" HULL_TELEMETRY_DISABLED=1 BRIG_HYPERVISOR=hvi
  BRIG_RUNTIME=hull BRIG_RUNTIME_BIN="$WORK/lh/hull"
  BRIG_POLICY_DIR="$WORK/mcp-policies" BRIG_STATE_DIR="$WORK/mcp-state")
env -i "${mcp_env[@]}" "$WORK/brig" policy attach nofire-login claude-code > /dev/null 2>&1
"$WORK/fakenofire" -addr 127.0.0.1:0 -approve auto -mcp-resource https://mcp.example.com/mcp \
  -url-file "$WORK/fakenofire-mcp.url" > "$WORK/fakenofire-mcp.out" 2>&1 &
fakenofire_mcp_pid=$!
trap 'kill "$fakenofire_pid" "$fakenofire_mcp_pid" 2>/dev/null; rm -rf "$WORK"' EXIT
for _ in $(seq 100); do [ -s "$WORK/fakenofire-mcp.url" ] && break; sleep 0.1; done
MCP_URL="$(cat "$WORK/fakenofire-mcp.url" 2>/dev/null)"
if [ -z "$MCP_URL" ]; then
  bad "fakenofire with an MCP server did not report its URL -- got: $(cat "$WORK/fakenofire-mcp.out")"
else
  out="$(env -i "${mcp_env[@]}" BRIG_NOFIRE_URL="$MCP_URL" "$WORK/brig" plan claude-code 2>&1)"; rc=$?
  case "$out" in
    *"mcp nofire to https://mcp.example.com/mcp with NOFire AI login ($MCP_URL), tools nofire_search_entities, from nofire-login"*)
      case "$out" in
        *"Sign in now"*|*"run brig login"*) bad "brig plan of a nofire server asked or warned about a sign-in -- got: $out" ;;
        *) [ "$rc" = 0 ] && ok "brig plan names the NOFire AI login for a nofire server with no credential" \
          || bad "brig plan of a nofire server on the login exited $rc -- got: $out" ;;
      esac ;;
    *) bad "brig plan names the NOFire AI login for a nofire server with no credential -- got (exit $rc): $out" ;;
  esac
fi
if [ -n "$LOGIN_URL" ]; then
  out="$(env -i "${mcp_env[@]}" BRIG_NOFIRE_URL="$LOGIN_URL" "$WORK/brig" plan claude-code 2>&1)"; rc=$?
  case "$out" in
    *"deployment $LOGIN_URL does not publish an MCP server"*) [ "$rc" != 0 ] \
      && ok "brig plan refuses a nofire server on a deployment with no MCP server" \
      || bad "brig plan of a deployment with no MCP server exited 0 -- got: $out" ;;
    *) bad "brig plan refuses a nofire server on a deployment with no MCP server -- got (exit $rc): $out" ;;
  esac
fi

# --- the host reporting agent, against the fake deployment ---
# brig host report is the hidden agent a run starts. Run the real binary
# directly against the fake deployment, with a fresh state directory and no
# enrollment: the gate holds, so it sends nothing to the agent routes and writes
# no signed chain, and it exits 0 so it never fails a run. The positive path,
# that a signed batch arrives, is proven by the Go test
# TestAgentSendsSignedBatchesToOnlyTheAgentRoutes, which an un-enrolled smoke
# host cannot reach without a keychain.
agent_home="$WORK/agent-home"; mkdir -p "$agent_home"
agent_state="$WORK/agent-state"; mkdir -p "$agent_state"
: > "$WORK/fakenofire.out"   # forget the login's requests
out="$(HOME="$agent_home" BRIG_STATE_DIR="$agent_state" "$WORK/brig" host report "$LOGIN_URL" 2>&1)"; rc=$?
chain_written=no
[ -n "$(ls "$agent_state"/host/report-*.chain 2>/dev/null)" ] && chain_written=yes
if [ "$rc" = 0 ] && ! grep -q "/api/v2/control-room/agent/" "$WORK/fakenofire.out" && [ "$chain_written" = no ]; then
  ok "brig host report sends no batch from a host that is not enrolled"
else
  bad "brig host report leaked from an un-enrolled host (exit $rc, chain $chain_written) -- out: $out; requests: $(cat "$WORK/fakenofire.out" 2>/dev/null)"
fi

# --- the boot binds the run journal line, on nerdctl and detached ---
# The run journal binds a sandbox to the boot brig's boot record holds. Only
# the attach hook on hull wrote a line before, so `brig run -d` and any run on
# nerdctl booted a sandbox no deployment could claim. The stub nerdctl logs
# its argv and exits 0 with no output, so a run boots, and then stops on the
# mount check, which reads nothing back: a run that fails after its boot still
# leaves a sandbox, and its line has to be there all the same. The host is not
# enrolled, so the line names no deployment, and a host with a journal writes
# it even so. A run refused before the boot writes none. The nerdctl
# adapter's shim choice is Linux only, so the section is too.
if [ "$(uname -s)" = Linux ]; then
  bj="$WORK/bj"
  mkdir -p "$bj/ws" "$bj/state/host" "$bj/gw" "$bj/home" "$bj/assets"
  : > "$bj/state/host/runs.jsonl"
  # Stand-ins for the kernel and initrd, and no image check, as in the core
  # smoke test: a CI runner has no cosign and must not reach a registry.
  for f in Image bzImage container-initrd; do printf 'stand-in\n' > "$bj/assets/$f"; done
  cat > "$bj/nerdctl" <<'STUB'
#!/bin/sh
{ printf 'argv:'; printf ' %s' "$@"; printf '\n'; } >> "$BJ_LOG"
exit 0
STUB
  chmod +x "$bj/nerdctl"
  bj_brig() {
    HOME="$bj/home" BJ_LOG="$bj/argv.log" BRIG_RUNTIME=nerdctl BRIG_RUNTIME_BIN="$bj/nerdctl" \
      BRIG_WORKSPACE="$bj/ws" BRIG_STATE_DIR="$bj/state" BRIG_GATEWAY_DIR="$bj/gw" \
      BRIG_VERIFY=off BRIG_BOOT_ASSETS="$bj/assets" BRIG_READY_TIMEOUT=5 \
      BRIG_NOFIRE_URL="$LOGIN_URL" "$WORK/brig" "$@"
  }
  # A shim brig refuses: the run stops before anything boots.
  BRIG_CONTAINERD_RUNTIME=containerd-shim-runc-v2 bj_brig run claude -d > "$bj/refused.out" 2>&1; rc=$?
  lines="$(wc -l < "$bj/state/host/runs.jsonl" | tr -d ' ')"
  [ "$rc" != 0 ] && [ "$lines" = 0 ] && grep -q 'refusing BRIG_CONTAINERD_RUNTIME' "$bj/refused.out" &&
    ! grep -q '^argv: run ' "$bj/argv.log" 2>/dev/null && ok "a run refused before the boot writes no run journal line" \
    || bad "a refused run wrote $lines run journal lines (exit $rc) -- got: $(cat "$bj/refused.out")"

  bj_brig run claude -d > "$bj/run.out" 2>&1; rc=$?
  lines="$(wc -l < "$bj/state/host/runs.jsonl" | tr -d ' ')"
  line="$(cat "$bj/state/host/runs.jsonl")"
  # booted_at has nine digits of nanoseconds and the boot record's own form
  # drops trailing zeros, so the two are compared as times. Both must be
  # there: GNU date reads an empty string as today's midnight, so a line with
  # no booted_at and a boot record with no bootedAt would compare equal.
  journal_at="$(printf '%s' "$line" | sed -n 's/.*"booted_at":"\([^"]*\)".*/\1/p')"
  record_at="$(sed -n 's/.*"bootedAt": *"\([^"]*\)".*/\1/p' "$bj/state/boots.json" 2>/dev/null)"
  journal_ns="$(date -u -d "$journal_at" +%s%N 2>/dev/null)"
  record_ns="$(date -u -d "$record_at" +%s%N 2>/dev/null)"
  if grep -q '^argv: run ' "$bj/argv.log" && [ "$lines" = 1 ] &&
     [ "$(printf '%s\n' "$record_at" | wc -l | tr -d ' ')" = 1 ] &&
     [ -n "$journal_at" ] && [ -n "$record_at" ] &&
     [ -n "$journal_ns" ] && [ "$journal_ns" = "$record_ns" ]; then
    ok "a boot of brig run -d on nerdctl writes one run journal line bound to its boot record"
  else
    bad "brig run -d on nerdctl wrote $lines lines (exit $rc), booted_at $journal_at, boot record $record_at -- out: $(cat "$bj/run.out"); journal: $line"
  fi
fi

# --- the boot binds the run journal line, on hull on Linux and detached ---
# The same two cases on the stub hull, the runtime that is the default. hull
# reads no BRIG_CONTAINERD_RUNTIME, so the run refused before its boot is one
# on a hull older than the one this brig boots on, which brig refuses before
# anything is fetched or booted. The stub runs no network gateway, so the
# run is offline: the network is not what this checks. brig asks a hull for
# its platform only on Linux, so on a Mac this stub is not the Linux hull and
# the section is skipped.
if [ "$(uname -s)" = Linux ]; then
  bh="$WORK/bh"
  mkdir -p "$bh/ws" "$bh/state/host" "$bh/gw" "$bh/home" "$bh/assets"
  : > "$bh/state/host/runs.jsonl"
  for f in Image bzImage container-initrd; do printf 'stand-in\n' > "$bh/assets/$f"; done
  bh_brig() {
    HOME="$bh/home" LH_LOG="$bh/argv.log" BRIG_RUNTIME=hull BRIG_RUNTIME_BIN="$WORK/lh/hull" \
      BRIG_WORKSPACE="$bh/ws" BRIG_STATE_DIR="$bh/state" BRIG_GATEWAY_DIR="$bh/gw" \
      BRIG_NETWORK=offline \
      BRIG_VERIFY=off BRIG_BOOT_ASSETS="$bh/assets" BRIG_READY_TIMEOUT=5 \
      BRIG_NOFIRE_URL="$LOGIN_URL" "$WORK/brig" "$@"
  }
  # A hull brig refuses: the run stops before anything boots.
  LH_HULL_VERSION=0.2.0 bh_brig run claude -d > "$bh/refused.out" 2>&1; rc=$?
  lines="$(wc -l < "$bh/state/host/runs.jsonl" | tr -d ' ')"
  [ "$rc" = 4 ] && [ "$lines" = 0 ] && grep -q 'needs hull 0.3.0 or later' "$bh/refused.out" &&
    ! grep -q '^argv: run ' "$bh/argv.log" 2>/dev/null && ok "a run refused before the boot on hull on Linux writes no run journal line" \
    || bad "a refused run on hull on Linux wrote $lines run journal lines (exit $rc) -- got: $(cat "$bh/refused.out")"

  bh_brig run claude -d > "$bh/run.out" 2>&1; rc=$?
  lines="$(wc -l < "$bh/state/host/runs.jsonl" | tr -d ' ')"
  line="$(cat "$bh/state/host/runs.jsonl")"
  # Compared as times, and both required, for the reasons given above.
  journal_at="$(printf '%s' "$line" | sed -n 's/.*"booted_at":"\([^"]*\)".*/\1/p')"
  record_at="$(sed -n 's/.*"bootedAt": *"\([^"]*\)".*/\1/p' "$bh/state/boots.json" 2>/dev/null)"
  journal_ns="$(date -u -d "$journal_at" +%s%N 2>/dev/null)"
  record_ns="$(date -u -d "$record_at" +%s%N 2>/dev/null)"
  if grep -q '^argv: run ' "$bh/argv.log" && [ "$lines" = 1 ] &&
     [ "$(printf '%s\n' "$record_at" | wc -l | tr -d ' ')" = 1 ] &&
     [ -n "$journal_at" ] && [ -n "$record_at" ] &&
     [ -n "$journal_ns" ] && [ "$journal_ns" = "$record_ns" ]; then
    ok "a boot of brig run -d on hull on Linux writes one run journal line bound to its boot record"
  else
    bad "brig run -d on hull on Linux wrote $lines lines (exit $rc), booted_at $journal_at, boot record $record_at -- out: $(cat "$bh/run.out"); journal: $line"
  fi
fi


# --- containment commands, against the stub runtime ---
# agent.test is a test binary of internal/hostagent that is one enrolled
# agent run, with its record and a fake deployment in the process, taking one
# kill. The kill goes through the real runtime code to the stub hull below,
# which holds one sandbox in a file and logs its argv. A forged kill comes
# first and must leave the sandbox running and the stub unasked to stop it;
# the signed kill must then stop it and be confirmed by what ps reads back.
go test -c -o "$WORK/agent.test" ./internal/hostagent || { echo "build failed"; exit 1; }
cat > "$WORK/hull" <<'STUB'
#!/bin/bash
{ printf 'argv:'; printf ' %s' "$@"; printf '\n'; } >> "$STUB_LOG"
verb="$1"; shift
case "$verb" in
  --version) printf 'hull version 0.3.0 (go1.26.8, darwin/arm64)\n' ;;
  version) printf '{"version": "v0.1.0"}\n' ;;
  ps)
    [ -f "$STUB_STATE" ] && printf '%s running\n' "$(cat "$STUB_STATE")"
    [ "${1:-}" = -a ] && [ -f "$STUB_STATE.stopped" ] && \
      printf '%s stopped\n' "$(cat "$STUB_STATE.stopped")"
    ;;
  stop) [ -f "$STUB_STATE" ] && mv "$STUB_STATE" "$STUB_STATE.stopped" ;;
esac
exit 0
STUB
chmod +x "$WORK/hull"
contain_state="$WORK/contain-state"; mkdir -p "$contain_state"
contain_home="$WORK/contain-home"; mkdir -p "$contain_home"
printf brig-smoke > "$WORK/instance"
agent() {
  HOME="$contain_home" BRIG_RUNTIME=hull BRIG_RUNTIME_BIN="$WORK/hull" \
    STUB_STATE="$WORK/instance" STUB_LOG="$WORK/hull.log" \
    BRIG_TEST_AGENT_HELPER=1 BRIG_TEST_AGENT_STATE="$contain_state" BRIG_TEST_AGENT_SANDBOX=brig-smoke \
    "$WORK/agent.test" "$1" 2>&1
}
journal="$contain_state/host/commands.jsonl"

out="$(agent forged)"; rc=$?
case "$out" in
  *"result cmd-smoke-forged confirmed=false state= refused=bad_signature"*"event command_refused brig-smoke"*) ;;
  *) bad "a forged kill is refused and reported -- got (exit $rc): $out" ;;
esac
if [ "$rc" = 0 ] && [ -f "$WORK/instance" ] && ! grep -q '^argv: stop' "$WORK/hull.log" 2>/dev/null &&
   grep -q '"id":"cmd-smoke-forged".*"outcome":"refused","reason":"bad_signature"' "$journal"; then
  ok "a forged kill is refused, journaled, and leaves the sandbox running"
else
  bad "a forged kill reached the sandbox (exit $rc) -- out: $out; stub: $(cat "$WORK/hull.log" 2>/dev/null)"
fi

out="$(agent signed)"; rc=$?
case "$out" in
  *"result cmd-smoke-signed confirmed=true state=stopped refused="*) ;;
  *) bad "a signed kill is confirmed -- got (exit $rc): $out" ;;
esac
if [ "$rc" = 0 ] && [ ! -f "$WORK/instance" ] && [ -f "$WORK/instance.stopped" ] &&
   grep -q '^argv: stop brig-smoke' "$WORK/hull.log" &&
   grep -q '"id":"cmd-smoke-signed".*"outcome":"confirmed".*"state":"stopped"' "$journal"; then
  ok "a signed kill stops the sandbox and is confirmed by the read-back"
else
  bad "a signed kill did not stop the sandbox (exit $rc) -- out: $out; stub: $(cat "$WORK/hull.log" 2>/dev/null)"
fi
mode="$(stat -c %a "$journal" 2>/dev/null || stat -f %Lp "$journal")"
[ "$mode" = 600 ] && ok "the command journal is 0600" || bad "the command journal is $mode, want 600"

# --- brig host verify, over a journal with a good and a forged receipt ---
# verify.test is a test binary of internal/hostcmd that is one brig host verify
# over a receipts journal it builds in the process: one receipt the pinned key
# signed and one another key signed. The good one verifies, the forged one is
# reported with its reason, and the command exits 1. verify asks no server, so
# this needs no fake deployment.
go test -c -o "$WORK/verify.test" ./internal/hostcmd || { echo "build failed"; exit 1; }
out="$(BRIG_TEST_HOSTCMD_HELPER=1 "$WORK/verify.test" verify 2>&1)"; rc=$?
if [ "$rc" = 1 ] && printf '%s' "$out" | grep -q 'Verified:          1' &&
   printf '%s' "$out" | grep -q 'batch 2: bad_signature' &&
   printf '%s' "$out" | grep -q 'Chain:             intact'; then
  ok "brig host verify reports a good receipt and a forged one, and exits 1"
else
  bad "brig host verify over a good and a forged receipt (exit $rc) -- got: $out"
fi

# --- brig host leave, over a managed record, twice ---
# The same test binary deletes a managed record it holds in the process, then
# runs again with no record. Both runs exit 0; the first names the connector
# to revoke and no key, the second says the host is not enrolled.
out="$(BRIG_TEST_HOSTCMD_HELPER=1 "$WORK/verify.test" leave 2>&1)"; rc=$?
if [ "$rc" = 0 ] && printf '%s' "$out" | grep -q 'connector c-smoke, leaves' &&
   printf '%s' "$out" | grep -q 'Brig sends nothing to' &&
   printf '%s' "$out" | grep -q 'not enrolled with' &&
   ! printf '%s' "$out" | grep -q 'smoke-host-key'; then
  ok "brig host leave deletes a managed record, names its connector, and runs twice"
else
  bad "brig host leave over a managed record, twice (exit $rc) -- got: $out"
fi
out="$("$WORK/brig" __complete -- host "" 2>/dev/null | tr '\n' ' ')"
case "$out" in
  *" leave "*) ok "completion offers brig host leave" ;;
  *) bad "completion offers brig host leave -- got: $out" ;;
esac

[ "$fail" = 0 ] && echo PASS || echo FAILURES
exit "$fail"
