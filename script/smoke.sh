#!/bin/bash
# End-to-end smoke test for brig against a stub runtime.
#
# It drives the real binary through the real code path -- workspace
# preparation, credential resolution, boot, readiness probe, share check,
# exec -- with a fake `hull` standing in for the microVM. That covers
# everything except the VM itself, on any machine, in CI included.
#
#   script/smoke.sh
set -uo pipefail
cd "$(dirname "$0")/.."

# Nothing here is answered by a person. Several cases assert the outcome brig
# reaches when it has nobody to ask -- a bad signature refused, a profile rm
# that will not guess -- and brig decides that by looking at its own stdin.
# `out="$(brig ... 2>&1)"` redirects stdout and stderr and leaves stdin alone,
# so run from a terminal those same cases found one, printed a [y/N] into the
# captured stream where nobody could see it, and blocked on the answer. CI has
# no terminal and never hit it. Detach stdin once, here, so the script behaves
# the same either way; the two `profile import -` cases feed brig through a
# pipe and supply their own.
exec < /dev/null

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# brig runs with the caller's HOME here, which one assertion below depends on.
# Telemetry would read and write that home's ~/.hull, so it is off.
export HULL_TELEMETRY_DISABLED=1
# brig opens $VISUAL before $EDITOR. A developer's own VISUAL would win over
# the fake editor the edit checks set, so those checks would never run it and
# a real editor (a GUI one, often) would open instead.
unset VISUAL
export STUB_LOG="$WORK/argv.log"
export STUB_STATE="$WORK/instance"
# Where the stub keeps each instance's home and tmp, as hull keeps them under
# its store; see the stub's run and inspect.
export STUB_INSTANCES="$WORK/instances"
WS="$WORK/ws"

# The guest home the claude-code profile mounts the workspace at, spelled once
# because six assertions below check it. It follows that profile's guestHome:
# change it there and this is the single line to match.
GUEST_HOME=/root

# Assertions on brig's own output capture it first rather than piping into
# `grep -q`. grep -q exits at the first match, brig then dies of SIGPIPE
# writing the rest, and `set -o pipefail` reports the pipeline as failed --
# intermittently, depending on how much was left to write. Reading from a file
# is fine; reading from a process is not.
fail=0
ok()  { printf '  ok   %s\n' "$1"; }
bad() { printf '  FAIL %s\n' "$1"; fail=1; }

# --- the stub runtime ---
# It answers the questions brig asks (ps, run, exec, stop/rm, and the network
# gateway cases below) and logs every argument so the test can assert on argv.
# The words: line brackets each argument, for a check that has to see where
# one ends and the next begins, which the space-joined argv: line cannot show.
cat > "$WORK/hull" <<'STUB'
#!/bin/bash
{ printf 'argv:'; printf ' %s' "$@"; printf '\n'; } >> "$STUB_LOG"
{ printf 'words:'; printf '[%s]' "$@"; printf '\n'; } >> "$STUB_LOG"
verb="$1"; shift
case "$verb" in
  --version)
    # What the real one prints. 0.3.0 is the oldest hull this brig boots on,
    # runtime.MinHullVersion, so every run here proves the minimum is taken;
    # a case below drives an older one, which brig refuses. It ends
    # with the platform the build is for, and on a Linux host brig drives a
    # hull as the macOS one only when that says darwin, as internal/hullstub
    # has the Go tests' stubs say. A version that names its own platform, as
    # the hull on Linux section's does, is printed as is.
    v="${STUB_HULL_VERSION:-0.3.0}"
    case "$v" in *'('*) ;; *) v="$v (go1.26.8, darwin/arm64)" ;; esac
    printf 'hull version %s\n' "$v"
    ;;
  version)
    # `version --json`. A hull new enough says what its gateway can do, and
    # brig then starts no probe. Off by default, so every other case drives
    # brig the way an older hull does: by the probes below.
    # STUB_HULL_HOSTNAME is a hull whose run takes --hostname, and says so
    # under capabilities.run; its gateway has no report, so brig still probes
    # it the way it probes an older hull.
    # STUB_HULL_ISOLATION is a hull whose run takes --isolation process, and
    # says so under capabilities.run beside whatever else it reports.
    iso=""
    [ -n "${STUB_HULL_ISOLATION:-}" ] && iso=', "isolation": true'
    # STUB_HULL_PROCESS_INIT is a hull r2: its process sandbox runs under an
    # init that takes --idle, which runs no command at all, and on darwin
    # behind a gateway proxy. hull reports processInit and processIdle
    # together.
    if [ -n "${STUB_HULL_PROCESS_INIT:-}" ]; then
      iso="$iso"', "processInit": true, "processIdle": true'
      case "${STUB_HULL_VERSION:-}" in *linux/*) ;; *) iso="$iso"', "processProxy": true' ;; esac
      # STUB_HULL_PROCESS_EXECHOST is a hull whose --idle takes --exec-host:
      # it binds and pins the binary, and runs nothing.
      [ -n "${STUB_HULL_PROCESS_EXECHOST:-}" ] && iso="$iso"', "processIdleExecHost": true'
    fi
    if [ -n "${STUB_HULL_REPORT:-}" ]; then
      printf '{"version": "v0.2.0", "capabilities": {"gateway": {"api": true, "egressDefault": true, "divert": true, "divertLinkLocal": true}, "run": {"hostname": true%s}}}\n' "$iso"
    elif [ -n "${STUB_HULL_HOSTNAME:-}" ]; then
      printf '{"version": "v0.2.0", "capabilities": {"run": {"hostname": true%s}}}\n' "$iso"
    elif [ -n "$iso" ]; then
      printf '{"version": "v0.4.0", "capabilities": {"run": {"hostname": true%s}}}\n' "$iso"
    else
      printf '{"version": "v0.1.0"}\n'
    fi
    ;;
  ps)
    # `ps -a` also lists an instance that is merely holding its name. A hull
    # that takes --isolation prints its table as hull does, with the
    # instance's isolation in the last column.
    if [ -n "${STUB_HULL_ISOLATION:-}" ]; then
      iso="$(cat "$STUB_STATE.isolation" 2>/dev/null || echo microvm)"
      printf 'ID  STATUS  EXIT  PID  IP  CREATED  ISOLATION\n'
      [ -f "$STUB_STATE" ] && printf '%s  running  -  4242  -  2026-12-11 09:00:00  %s\n' "$(cat "$STUB_STATE")" "$iso"
      [ "${1:-}" = -a ] && [ -f "$STUB_STATE.stopped" ] && \
        printf '%s  stopped  0  -  -  2026-12-11 09:00:00  %s\n' "$(cat "$STUB_STATE.stopped")" "$iso"
      exit 0
    fi
    [ -f "$STUB_STATE" ] && printf '%s running\n' "$(cat "$STUB_STATE")"
    [ "${1:-}" = -a ] && [ -f "$STUB_STATE.stopped" ] && \
      printf '%s stopped\n' "$(cat "$STUB_STATE.stopped")"
    ;;
  run)
    # What a real runtime says on its way up: a pull, then a boot. brig holds
    # this rather than passing it through, so the cases below can ask where it
    # ended up. STUB_RUN_FAIL turns the boot into the one that has to stay
    # reportable however quiet brig is.
    printf 'pulling ghcr.io/brig-sh/claude-code-stock:latest\n' >&2
    # STUB_RUN_PULL prints what hull prints while it pulls an image that is not
    # in its store, in the format of its pkg/ociclient/progress.go.
    if [ -n "${STUB_RUN_PULL:-}" ]; then
      printf 'pull: layer 1/2, 12.0 MB extracted (image 480.2 MB compressed)\n' >&2
      printf 'pull: 2/2 layers, 1.1 GB extracted\n' >&2
    fi
    if [ -n "${STUB_RUN_FAIL:-}" ]; then
      printf 'FATAL: no space left on device\n' >&2
      exit 1
    fi
    # Remember the instance name and the shared directory the way a real
    # runtime binds them at boot.
    #
    # Every share is logged, and the FIRST one is the home: brig puts the
    # workspace first and a project after it, and it is the home the marker is
    # read back out of below.
    #
    # The isolation is kept too, for ps and inspect: a process run's
    # --isolation process, and microvm for every other. hull keeps a
    # process instance's home and tmp beside its log, so the stub makes both
    # under STUB_INSTANCES for every instance, as inspect's logFile names.
    name=""; share=""; iso=microvm; idle=""
    : > "$STUB_STATE.shares"
    # What a process run ends on, as hull r2 reads it: with no --idle and no
    # command after the image, the image's own CMD runs. STUB_HULL_IMAGE_CMD
    # gives the stub image one, and running it leaves a marker.
    last=""; for a in "$@"; do last="$a"; done
    while [ $# -gt 0 ]; do
      case "$1" in
        --idle) idle=1; shift ;;
        --name) name="$2"; shift 2 ;;
        --isolation) iso="$2"; shift 2 ;;
        --shared-dir)
          printf '%s\n' "$2" >> "$STUB_STATE.shares"
          [ -z "$share" ] && share="$2"
          shift 2 ;;
        *) shift ;;
      esac
    done
    printf '%s' "$name" > "$STUB_STATE"
    printf '%s' "${share%%:*}" > "$STUB_STATE.share"
    printf '%s' "$iso" > "$STUB_STATE.isolation"
    mkdir -p "$STUB_INSTANCES/$name/home" "$STUB_INSTANCES/$name/tmp"
    if [ -n "${STUB_HULL_IMAGE_CMD:-}" ] && [ "$iso" = process ] && [ -z "$idle" ]; then
      case "$last" in */*) : > "$(dirname "$STUB_STATE")/image-cmd-ran" ;; esac
    fi
    # Record which credential values arrived through the environment rather
    # than through argv, and the HOME this process runs with.
    printf 'env-token:%s\n' "${CLAUDE_CODE_OAUTH_TOKEN:-<unset>}" >> "$STUB_LOG"
    printf 'env-gh:%s\n' "${GH_TOKEN:-<unset>}" >> "$STUB_LOG"
    printf 'env-base-url:%s\n' "${ANTHROPIC_BASE_URL:-<unset>}" >> "$STUB_LOG"
    printf 'env-node-ca:%s\n' "${NODE_EXTRA_CA_CERTS:-<unset>}" >> "$STUB_LOG"
    printf 'env-home:%s\n' "${HOME:-<unset>}" >> "$STUB_LOG"
    printf 'env-inventory-token:%s\n' "${INVENTORY_TOKEN:-<unset>}" >> "$STUB_LOG"
    printf 'env-nocert-token:%s\n' "${NOCERT_TOKEN:-<unset>}" >> "$STUB_LOG"
    printf 'env-mcp-token:%s\n' "${BRIG_MCP_TOKEN:-<unset>}" >> "$STUB_LOG"
    ;;
  exec)
    # Everything after -- is the guest command. /bin/true is the readiness
    # probe; a cat of the marker is answered from the bound share.
    #
    # The mount cases below exist because brig's volume delivery is
    # fail-closed: it mounts, then reads the guest's own mount table back and
    # refuses the run if what it asked for is not there. A stub that accepts a
    # mount and then reports nothing mounted is indistinguishable from a mount
    # that silently failed, which is precisely what the check is for -- so the
    # stub has to remember what it was told to mount.
    while [ $# -gt 0 ] && [ "$1" != "--" ]; do shift; done
    shift
    # A process sandbox runs its commands on the host, so the scripts brig
    # hands one (the readiness probe, the marker read, the layout of its
    # directories and the files it writes) run here, on the paths under
    # STUB_INSTANCES and the workspace that brig names. Nothing else does.
    if [ "$(cat "$STUB_STATE.isolation" 2>/dev/null)" = process ] && { [ "$1" = sh ] || [ "$1" = true ]; }; then
      exec "$@"
    fi
    # Credential delivery feeds the value on stdin to one script that creates
    # the file, checks it and fills it (`cat >&3`). The brig CA is fed to
    # `sh -c 'cat >> "$1"'`. Keep what was fed, per target, so a check can
    # read the truth rather than a fixed answer.
    if [ "$1" = sh ] && case "${3:-}" in *'cat >'*|*'set -C'*) true ;; *) false ;; esac; then
      fed="$STUB_STATE.fed.$(printf '%s' "${5:-}" | tr / _)"
      case "$3" in
        *'cat >&3'*) cat > "$fed" ;;
        *'set -C'*) rm -f "$fed" ;;   # the create step empties the file first
        *) cat >> "$fed" ;;
      esac
      exit 0
    fi
    # A file brig replaces whole is fed to a temporary path and renamed over
    # the target (a directory check, then `mv -f -- "$1" "$2"`), or the
    # temporary is dropped on failure (`rm -f -- "$1"`). Follow both, so the
    # fed copy sits at the path a check reads.
    if [ "$1" = sh ] && case "${3:-}" in *'mv -f -- '*|'rm -f -- '*) true ;; *) false ;; esac; then
      src="$STUB_STATE.fed.$(printf '%s' "${5:-}" | tr / _)"
      case "$3" in
        *'mv -f -- '*) mv -f "$src" "$STUB_STATE.fed.$(printf '%s' "${6:-}" | tr / _)" ;;
        rm*) rm -f "$src" ;;
      esac
      exit 0
    fi
    # The workspace marker is read through `sh -c 'cat -- "$1" 2>/dev/null || :'`,
    # so a guest whose home has no marker answers with nothing rather than
    # failing. Read it from the share this sandbox booted with.
    if [ "$1" = sh ] && [ "${3:-}" = 'cat -- "$1" 2>/dev/null || :' ]; then
      cat "$(cat "$STUB_STATE.share")/.brig-workspace" 2>/dev/null || :
      exit 0
    fi
    # The plugin installer, which says how it went in its last line.
    if [ "$1" = sh ] && case "${3:-}" in *.brig-plugins*) true ;; *) false ;; esac; then
      printf 'env-plugin:%s|%s|%s\n' "${6:-}" "${7:-}" "${8:-}" >> "$STUB_LOG"
      echo installed
      exit 0
    fi
    case "$1" in
      /bin/true) exit 0 ;;
      cat)
        case "${2:-}" in
          /proc/self/mountinfo) [ -f "$STUB_STATE.mounts" ] && cat "$STUB_STATE.mounts" ;;
          /proc/swaps) printf 'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n' ;;
          *) cat "$(cat "$STUB_STATE.share")/.brig-workspace" 2>/dev/null ;;
        esac
        ;;
      stat)
        # `stat -f -c %T <path>` asks what a path sits on; `stat -c ...` asks
        # about the file itself.
        if [ "${2:-}" = -f ]; then
          # A path inherits the filesystem of the nearest mount point above
          # it, so walk up until one matches rather than asking only about the
          # path itself: a credential file created inside a tmpfs has no mount
          # entry of its own, and answering virtiofs for it is a fstype the
          # guest would never report. Match on field 5, the mount point --
          # field 4 is the mount's root and reads `/` on every line, so a
          # looser match answers for a path under no mount at all.
          target="${5:-}"
          line=""
          probe="$target"
          while [ -n "$probe" ]; do
            line=$(awk -v p="$probe" '$5 == p' "$STUB_STATE.mounts" 2>/dev/null | tail -1)
            [ -n "$line" ] && break
            [ "$probe" = / ] && break
            probe="${probe%/*}"
            [ -z "$probe" ] && probe=/
          done
          case "$line" in
            *tmpfs) printf 'tmpfs\n' ;;
            *fuseblk) printf 'fuseblk\n' ;;
            *) printf 'virtiofs\n' ;;
          esac
        else
          case "${3:-}" in
            %s)
              fed="$STUB_STATE.fed.$(printf '%s' "${4:-}" | tr / _)"
              if [ -f "$fed" ]; then wc -c < "$fed" | tr -d ' '; else printf '512\n'; fi
              ;;
            *) printf 'regular file|root|600\n' ;;
          esac
        fi
        ;;
      mount)
        # `mount -t tmpfs -o ... tmpfs <target>` or `mount --bind <src> <target>`.
        target="${!#}"
        if [ "${2:-}" = -t ]; then
          printf '1 1 0:1 / %s rw - tmpfs\n' "$target" >> "$STUB_STATE.mounts"
        else
          printf '1 1 0:2 / %s rw - fuseblk\n' "$target" >> "$STUB_STATE.mounts"
        fi
        ;;
      *)
        printf 'env-token:%s\n' "${CLAUDE_CODE_OAUTH_TOKEN:-<unset>}" >> "$STUB_LOG"
        printf 'env-home:%s\n' "${HOME:-<unset>}" >> "$STUB_LOG"
        printf 'env-inventory-token:%s\n' "${INVENTORY_TOKEN:-<unset>}" >> "$STUB_LOG"
        printf 'env-nocert-token:%s\n' "${NOCERT_TOKEN:-<unset>}" >> "$STUB_LOG"
        printf 'env-claude-config:%s\n' "${CLAUDE_CONFIG_DIR:-<unset>}" >> "$STUB_LOG"
        printf 'env-probe-dir:%s\n' "${PROBE_DIR:-<unset>}" >> "$STUB_LOG"
        # The agent (or login shell) exec. STUB_EXEC_EXIT makes it exit non-zero,
        # which is how the --json case drives the child path: brig runs this as a
        # child rather than replacing itself, so it survives to report the status.
        [ -n "${STUB_EXEC_EXIT:-}" ] && exit "$STUB_EXEC_EXIT"
        ;;
    esac
    ;;
  network-gateway)
    # brig asks a gateway two things before it trusts one with rules: that its
    # help mentions --egress-default, so an older runtime is refused rather
    # than handed a flag it would reject, and that something answers on the
    # qemu socket, which is what it judges readiness on. Answer both, so a run
    # carrying a policy gets past the boot and the rules it passed can be read
    # out of the log above. Nothing here filters anything: what is under test
    # is whether the rules travel, and hull tests the filter itself.
    case " $* " in
      *" --help "*)
        printf -- '   --egress-default string  verdict for a connection no egress rule matches\n'
        printf -- '   --divert host:port=socket  hand the connections to host:port to the unix socket\n'
        exit 0
        ;;
    esac
    qsock=""; prev=""
    for a in "$@"; do [ "$prev" = --qemu-socket ] && qsock="$a"; prev="$a"; done
    # exec, so the process brig started is the one holding the socket: it
    # records the gateway only for a pid that owns it.
    # The trailing arguments are for ps, not for python, which ignores them:
    # brig records a gateway as one it owns only when `ps -o command=` on the
    # pid it started shows both "network-gateway" and the control socket, and
    # exec leaves an argv holding neither otherwise. Without the record,
    # `brig rm --all` finds no gateway to stop and the listener outlives the
    # run. One line, so ps prints the whole argv on one line. A socket file
    # nothing answers on is removed first, the way hull claims the path: a
    # gateway brig replaced leaves its file behind.
    exec python3 -c "$STUB_GATEWAY" "$qsock" network-gateway "$@"
    ;;
  inspect)
    # An instance holds its name while it runs and once it stops. Any other
    # name is not there, in the words brig reads for that.
    # A hull that takes --isolation prints its record as hull does: the id,
    # the isolation the instance was run with (STUB_INSPECT_ISOLATION says
    # another), the boundary, and the log hull keeps beside the instance's
    # home and tmp.
    if [ "$1" = "$(cat "$STUB_STATE" 2>/dev/null)" ] ||
       [ "$1" = "$(cat "$STUB_STATE.stopped" 2>/dev/null)" ]; then
      if [ -n "${STUB_HULL_ISOLATION:-}" ]; then
        iso="${STUB_INSPECT_ISOLATION:-$(cat "$STUB_STATE.isolation" 2>/dev/null || echo microvm)}"
        boundary='"type": "microvm", "sharedKernel": false'
        [ "$iso" = process ] &&
          boundary='"type": "process", "sharedKernel": true, "mechanism": "a host process under Seatbelt (sandbox-exec)"'
        printf '{"id": "%s", "isolation": "%s", "logFile": "%s/%s/log", "boundary": {%s}}\n' \
          "$1" "$iso" "$STUB_INSTANCES" "$1" "$boundary"
      else
        printf '{"name": "%s"}\n' "$1"
      fi
    else
      printf 'error: instance not found: %s\n' "$1" >&2
      exit 1
    fi
    ;;
  logs)
    # The guest console. Empty unless a case sets STUB_CONSOLE, which the
    # report case uses to plant a credential the report must not repeat.
    [ -n "${STUB_CONSOLE:-}" ] && printf '%s\n' "$STUB_CONSOLE"
    ;;
  stop)
    [ -f "$STUB_STATE" ] && mv "$STUB_STATE" "$STUB_STATE.stopped"
    ;;
  rm)
    rm -f "$STUB_STATE" "$STUB_STATE.stopped" "$STUB_STATE.mounts" "$STUB_STATE.isolation"
    # The instance's home and tmp go with it, as hull removes them.
    case "${1:-}" in ''|*/*|.|..) ;; *) rm -rf "${STUB_INSTANCES:?}/$1" ;; esac
    ;;
esac
exit 0
STUB
chmod +x "$WORK/hull"
# The stub gateway's listener, also started by hand below as a gateway from an
# older brig.
export STUB_GATEWAY='import os, socket, sys, time; p = sys.argv[1]; c = socket.socket(socket.AF_UNIX); r = c.connect_ex(p); c.close(); r != 0 and os.path.exists(p) and os.unlink(p); s = socket.socket(socket.AF_UNIX); s.bind(p); s.listen(8); time.sleep(120)'

go build -o "$WORK/brig" ./cmd/brig || { echo "build failed"; exit 1; }

export BRIG_RUNTIME=hull
export BRIG_RUNTIME_BIN="$WORK/hull"
export BRIG_WORKSPACE="$WS"
export BRIG_READY_TIMEOUT=5
# brig remembers which workspace each sandbox was started with, in a file under
# its state directory. Scratch, like the profile directory: the test creates and
# removes sandboxes, and it must not edit the state of whoever is running it.
export BRIG_STATE_DIR="$WORK/state"
# The gateway directory is scratch for the same reason. Every boot records its
# network posture there, and rm and the listing prune those records against
# the stub's sandboxes, so the developer's own ~/.brig/networks.json would
# lose the posture of every real sandbox. It also holds the gateway sockets
# and the address ledger, which the EXIT trap takes with everything else. It
# fits: a sockaddr_un holds 103 bytes, and the longest path built under here
# -- $WORK/gw/sandbox-brig-claude-code.sock.qemu -- measures 101 on a Mac,
# where mktemp -d is at its longest.
export BRIG_GATEWAY_DIR="$WORK/gw"
# BRIG_GATEWAY_SOCK names the shared socket ahead of the directory, and rm
# --all stops the gateway on it. One exported by the caller is not the
# script's to stop.
unset BRIG_GATEWAY_SOCK
# Either one turns the default overlay root off, which the ISOLATION check
# below does not expect.
unset HULL_ROOTFS_MODE HULL_HVI_ROOTFS_UPPER
# The image checks get their own cases below, with a stub cosign. Everywhere
# else they are off: a CI runner has no cosign and must not reach a registry.
export BRIG_VERIFY=off
# The built-in profiles boot generically now, which means brig wants a kernel
# and an initrd before it starts anything. Point it at a pair of stand-ins: the
# stub runtime never reads them, and without this every run would try to
# download the real bundle from a registry -- on a CI runner, for a test that
# is about argv.
mkdir -p "$WORK/assets"
: > "$WORK/assets/Image"
: > "$WORK/assets/bzImage"
: > "$WORK/assets/container-initrd"
printf 'stand-in\n' > "$WORK/assets/Image"
printf 'stand-in\n' > "$WORK/assets/bzImage"
printf 'stand-in\n' > "$WORK/assets/container-initrd"
export BRIG_BOOT_ASSETS="$WORK/assets"
# The built-in profiles ask for hvi, and brig starts a network gateway for it
# before booting anything. Most cases here are about what reaches argv and have
# no use for one, so those fixtures explicitly select vz and shared. The
# default-network and egress cases override these settings per command, and
# the stub answers as a gateway for them.
export BRIG_HYPERVISOR=vz
export BRIG_NETWORK=shared
# Your own profiles go in a scratch directory, never the caller's own.
export BRIG_PROFILE_DIR="$WORK/profiles"
# So are policies and their attachments. One the caller attached to
# claude-code would refuse or reshape every run below. The policy cases point
# BRIG_POLICY_DIR at their own directory, and come back to this empty one when
# they are done.
export BRIG_POLICY_DIR="$WORK/no-policies"
# Brig's own secret store is read here: it is the login keychain, so on a
# developer's Mac a stored secret (an imported claude credential, say) reaches
# these runs, and on CI's Linux host there is none. That is why the stub's
# stat answers for the root guest the shipped profiles use. hostCredential:,
# the one profile key that read the keychain outside that store, is removed,
# and so is BRIG_CREDENTIALS_CMD; the case below is what is left to assert
# about it.

echo "== run =="
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret GH_TOKEN=gh-secret \
  "$WORK/brig" run claude -p hi > "$WORK/run.out" 2> "$WORK/run.err"
rc=$?
[ "$rc" = 0 ] && ok "run exits 0" || bad "run exits 0 -- got $rc: $(cat "$WORK/run.err")"

# The whole reason brig builds the command line itself: a forwarded value
# must never be readable in `ps`.
if grep -q 'env-token-secret\|gh-secret' "$STUB_LOG"; then
  if grep '^argv:' "$STUB_LOG" | grep -q 'env-token-secret\|gh-secret'; then
    bad "a credential value reached argv"
  else
    ok "credential values reach the runtime, but never through argv"
  fi
else
  bad "no credential reached the runtime at all"
fi
grep -q 'env-token:env-token-secret' "$STUB_LOG" \
  && ok "the environment token is forwarded" || bad "the environment token is forwarded"
# GH_TOKEN alone: claude-code delivers its OAuth credential as a file into a
# tmpfs rather than as a variable, so the only thing left on the env line is
# the token brig's git helper reads.
grep '^argv:' "$STUB_LOG" | grep -q -- '--env GH_TOKEN' \
  && ok "argv names the variables only" || bad "argv names the variables only"
# hull keeps its store under the HOME it runs with. The guest HOME travels on
# the command line, and hull keeps the caller's own (#337).
grep '^argv: run ' "$STUB_LOG" | grep -q -- "--env HOME=$GUEST_HOME " \
  && ok "the guest HOME is on the run line" || bad "the guest HOME is on the run line"
grep '^argv: exec ' "$STUB_LOG" | grep -- '-- claude -p hi' | grep -q -- "--env HOME=$GUEST_HOME " \
  && ok "the guest HOME is on the exec line" || bad "the guest HOME is on the exec line"
homes="$(grep '^env-home:' "$STUB_LOG" | sort -u)"
[ "$homes" = "env-home:$HOME" ] \
  && ok "hull runs with the caller's HOME" \
  || bad "hull runs with the caller's HOME ($HOME) -- got: $homes"

# shared_dir SPEC succeeds when a run line carries --shared-dir SPEC as a
# whole argument. A substring match would take SPEC:ro for SPEC, and the
# claims these checks back say read-write.
shared_dir() {
  awk -v want=" --shared-dir $1 " \
    '/^argv: run / && index($0 " ", want) { found = 1 } END { exit !found }' "$STUB_LOG"
}

shared_dir "$WS:$GUEST_HOME" \
  && ok "the workspace is mounted as the guest home" || bad "workspace is mounted as the guest home"
grep -q -- '-- claude -p hi' "$STUB_LOG" \
  && ok "agent arguments pass through" || bad "agent arguments pass through"

echo "== envelope =="
# The block is a notice, printed to stderr so it never pollutes the agent's
# stdout or a scripted create's sandbox name. It names the boundary before the
# boot noise.
#
# Behind --verbose: nine rows of boundary before the agent says anything is
# machinery, and `brig info` is the command whose whole output it is. So the
# assertions below read a --verbose run, and the first pair pins the
# default: the block is absent, and what a quiet run still says about the
# boundary is the verification line.
grep -q '^SANDBOX ' "$WORK/run.err" \
  && bad "a default run printed the envelope -- got: $(cat "$WORK/run.err")" \
  || ok "a default run does not print the envelope"
: > "$STUB_LOG"
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret GH_TOKEN=gh-secret \
  "$WORK/brig" --verbose run claude -p hi > /dev/null 2> "$WORK/env.err"
grep -q '^SANDBOX .*brig-claude-code' "$WORK/env.err" \
  && ok "--verbose prints the execution envelope" \
  || bad "--verbose prints the execution envelope: $(cat "$WORK/env.err")"
grep -q '^WORKSPACE ' "$WORK/env.err" \
  && ok "the envelope names the workspace" || bad "the envelope names the workspace"
# What the sandbox stands on, not only what drives it. The stub is a hull
# stand-in and BRIG_HYPERVISOR is pinned to vz above, so the row names that
# backend; which containerd shim maps to which boundary is settled in the
# runtime package's own tests, there being no containerd here to ask. With
# no rootfs mode set, brig asks for the overlay root where hull's mke2fs is
# installed and passes no mode where it is not.
if [ -x /opt/homebrew/opt/e2fsprogs/sbin/mke2fs ]; then
  want_rootfs="rootfs overlay-block"
else
  want_rootfs="rootfs hull default"
fi
grep -q "^ISOLATION .*microVM (hull, vz backend, $want_rootfs)" "$WORK/env.err" \
  && ok "the envelope names the isolation boundary" \
  || bad "the envelope names the isolation boundary -- got: $(grep '^ISOLATION' "$WORK/env.err")"
# A value must never reach the block, the same promise argv keeps. Scan the
# whole envelope output rather than a fixed list of rows, so a row added later
# is covered without touching this check.
grep -q 'env-token-secret\|gh-secret\|host-token' "$WORK/env.err" \
  && bad "the envelope printed a credential value" \
  || ok "the envelope names credentials, never values"

# -q prints no envelope either, which is no longer -q's doing -- the default
# prints none. Kept as the guard that asking for less never yields more.
: > "$STUB_LOG"
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret GH_TOKEN=gh-secret \
  "$WORK/brig" -q run claude -p hi > /dev/null 2> "$WORK/quiet.err"
grep -q '^SANDBOX ' "$WORK/quiet.err" \
  && bad "--quiet printed the envelope" || ok "--quiet prints no envelope"

echo "== workspace =="
[ -f "$WS/.claude/.claude.json" ] && ok "onboarding is seeded" || bad "onboarding is seeded"
grep -q hasCompletedOnboarding "$WS/.claude/.claude.json" \
  && ok "the seed carries the onboarding flags" || bad "the seed carries the onboarding flags"
# Every file in the guest home, for every value the runs above delivered.
# grep exits 1 only when it read all of them and found none.
leaked="$(grep -rlF -e env-token-secret -e gh-secret "$WS")"
rc=$?
if [ "$rc" = 1 ] && ! grep -qi 'token' "$WS/.claude/.claude.json"; then
  ok "no credential is written into the workspace"
else
  bad "a credential was written into the workspace (grep exit $rc): $leaked"
fi
[ -f "$WS/.brig-workspace" ] && ok "the workspace marker is written" || bad "workspace marker is written"

echo "== reuse =="
: > "$STUB_LOG"
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret "$WORK/brig" run claude -p again \
  > /dev/null 2>&1
grep -q '^argv: run ' "$STUB_LOG" \
  && bad "a second run booted a second sandbox" \
  || ok "a running sandbox is reused, not rebooted"

echo "== project =="
# The positional: `brig run <ref> <project>` mounts that directory at
# /work/<basename>, OUTSIDE the guest home, and starts the agent in it. Outside
# is the property that matters -- the home is the agent's home, dotfiles and
# state included, and a project under it could be mistaken for either.
"$WORK/brig" rm --all -y > /dev/null 2>&1
PROJ="$WORK/myproject"
mkdir -p "$PROJ"
: > "$STUB_LOG"
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret \
  "$WORK/brig" --verbose run claude "$PROJ" -p hi > "$WORK/proj.out" 2> "$WORK/proj.err"
rc=$?
[ "$rc" = 0 ] && ok "a run with a project exits 0" \
  || bad "a run with a project exits 0 -- got $rc: $(cat "$WORK/proj.err")"
shared_dir "$PROJ:/work/myproject" \
  && ok "the project is mounted at /work/<basename>" \
  || bad "the project is mounted at /work/<basename> -- got: $(grep '^argv: run' "$STUB_LOG")"
grep -q -- "--shared-dir $WS:$GUEST_HOME" "$STUB_LOG" \
  && ok "the home share is unchanged by a project" \
  || bad "the home share is unchanged by a project -- got: $(grep '^argv: run' "$STUB_LOG")"
grep -q -- '--cwd /work/myproject' "$STUB_LOG" \
  && ok "the agent starts in the project" \
  || bad "the agent starts in the project -- got: $(grep '^argv: exec' "$STUB_LOG" | tail -1)"
grep -q -- '-- claude -p hi' "$STUB_LOG" \
  && ok "agent arguments still pass through beside a project" \
  || bad "agent arguments still pass through beside a project"
grep -q "^PROJECT .*myproject (read-write, mounted at /work/myproject)" "$WORK/proj.err" \
  && ok "the envelope names the project" \
  || bad "the envelope names the project -- got: $(cat "$WORK/proj.err")"
grep -q "\"project\": \"$PROJ\"" "$BRIG_STATE_DIR/sessions.json" \
  && ok "the index records the project the session ran with" \
  || bad "the index records the project -- got: $(cat "$BRIG_STATE_DIR/sessions.json" 2>&1)"

# A project is the documented spelling, so it runs without a notice. The
# one-release warning that the word used to reach the agent is gone (#315).
# Two markers, as in the Go test: the sentence that named the new reading,
# and the `--` hint that named the old one.
grep -q -e 'project directory this run mounts' -e 'put it after --' "$WORK/proj.err" \
  && bad "a run naming a project printed the old notice -- got: $(cat "$WORK/proj.err")" \
  || ok "a run naming a project prints no notice"

# A share is bound at boot and cannot be attached to a live sandbox, so the
# same project reuses the sandbox and a different one recreates it.
: > "$STUB_LOG"
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret \
  "$WORK/brig" run claude "$PROJ" -p again > /dev/null 2>&1
grep -q '^argv: run ' "$STUB_LOG" \
  && bad "the same project restarted the sandbox" \
  || ok "the same project reuses the sandbox"

# git on the host runs a hook the guest writes into the project's .git, and
# git diff does not show it (#413). The next command for the session names it,
# here a stop, and the one after has nothing new to say.
mkdir -p "$PROJ/.git/hooks"
printf '#!/bin/sh\necho planted\n' > "$PROJ/.git/hooks/post-checkout"
chmod +x "$PROJ/.git/hooks/post-checkout"
"$WORK/brig" stop claude > /dev/null 2> "$WORK/gitwatch.err"
grep -q 'added .git/hooks/post-checkout' "$WORK/gitwatch.err" \
  && ok "a hook planted in the project's .git is named on the next command" \
  || bad "a hook planted in the project's .git is named -- got: $(cat "$WORK/gitwatch.err")"
"$WORK/brig" stop claude > /dev/null 2> "$WORK/gitwatch.err"
grep -q '\.git changed' "$WORK/gitwatch.err" \
  && bad "a .git change already named is named again -- got: $(cat "$WORK/gitwatch.err")" \
  || ok "a .git change is named once"
# rm --all forgets every sandbox's look, so it compares first, or a hook
# planted since the last command is never named.
printf '#!/bin/sh\necho planted\n' > "$PROJ/.git/hooks/pre-push"
chmod +x "$PROJ/.git/hooks/pre-push"
"$WORK/brig" rm --all -y > /dev/null 2> "$WORK/gitwatch.err"
grep -q 'added .git/hooks/pre-push' "$WORK/gitwatch.err" \
  && ok "rm --all names a hook planted since the last command" \
  || bad "rm --all names a hook planted since the last command -- got: $(cat "$WORK/gitwatch.err")"
rm -rf "$PROJ/.git"
# Every verb that acts on a sandbox looks, and info and plan, which only report,
# do not, so the look they leave alone is still there for the next verb that can
# name it. Each case starts from a fresh sandbox, with the project mounted, and
# plants a hook of its own after the look that run takes.
GP="$WORK/gitproject"
mkdir -p "$GP/.git/hooks"
for verb in sh exec rm; do
  "$WORK/brig" rm --all -y > /dev/null 2>&1
  CLAUDE_CODE_OAUTH_TOKEN=env-token-secret "$WORK/brig" run claude "$GP" -d > /dev/null 2>&1
  printf '#!/bin/sh\n' > "$GP/.git/hooks/pre-$verb"
  chmod +x "$GP/.git/hooks/pre-$verb"
  case "$verb" in
    sh)     "$WORK/brig" sh claude true > /dev/null 2> "$WORK/gitwatch.err" ;;
    exec)   "$WORK/brig" exec claude true > /dev/null 2> "$WORK/gitwatch.err" ;;
    rm)     "$WORK/brig" rm claude > /dev/null 2> "$WORK/gitwatch.err" ;;
  esac
  grep -q "added .git/hooks/pre-$verb" "$WORK/gitwatch.err" \
    && ok "$verb names a hook planted in the project's .git" \
    || bad "$verb names a hook planted in the project's .git -- got: $(cat "$WORK/gitwatch.err")"
done
"$WORK/brig" rm --all -y > /dev/null 2>&1
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret "$WORK/brig" run claude "$GP" -d > /dev/null 2>&1
printf '#!/bin/sh\n' > "$GP/.git/hooks/pre-info"
chmod +x "$GP/.git/hooks/pre-info"
for verb in info plan; do
  "$WORK/brig" "$verb" claude > /dev/null 2> "$WORK/gitwatch.err"
  grep -q 'added .git/hooks/pre-info' "$WORK/gitwatch.err" \
    && bad "$verb looked at the project's .git -- got: $(cat "$WORK/gitwatch.err")" \
    || ok "$verb does not look at the project's .git"
done
"$WORK/brig" stop claude > /dev/null 2> "$WORK/gitwatch.err"
grep -q 'added .git/hooks/pre-info' "$WORK/gitwatch.err" \
  && ok "the change info and plan left alone is named by the next stop" \
  || bad "the change info and plan left alone is named by the next stop -- got: $(cat "$WORK/gitwatch.err")"
"$WORK/brig" rm --all -y > /dev/null 2>&1
OTHER="$WORK/otherproject"
mkdir -p "$OTHER"
: > "$STUB_LOG"
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret \
  "$WORK/brig" run claude "$OTHER" -p again > /dev/null 2> "$WORK/reproj.err"
grep -q '^argv: run ' "$STUB_LOG" \
  && ok "a different project recreates the sandbox" \
  || bad "a different project recreates the sandbox -- got: $(cat "$WORK/reproj.err")"
grep -q -- "--shared-dir $OTHER:/work/otherproject" "$STUB_LOG" \
  && ok "the recreated sandbox mounts the new project" \
  || bad "the recreated sandbox mounts the new project -- got: $(grep '^argv: run' "$STUB_LOG")"

# After an explicit -- the line said the word is the agent's, and it still
# reaches the agent untouched. This run names no project, so it recreates the
# sandbox the block above left mounting one -- which is the same rule, read in
# the other direction.
: > "$STUB_LOG"
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret \
  "$WORK/brig" -q run claude -- --version > /dev/null 2> "$WORK/dashdash.err"
grep -q -- '-- claude --version' "$STUB_LOG" \
  && ok "a word after -- still reaches the agent" \
  || bad "a word after -- still reaches the agent -- got: $(grep '^argv: exec' "$STUB_LOG" | tail -1) $(cat "$WORK/dashdash.err")"

# A word that names no directory is refused rather than mounted, and the
# refusal carries the way past it. This is the line the grammar change breaks,
# so it has to fail loudly instead of booting something odd.
out="$("$WORK/brig" run claude notadirectory -p hi 2>&1)"; rc=$?
[ "$rc" != 0 ] && ok "a project that is not a directory refuses the run" \
  || bad "a project that is not a directory started anyway: $out"
case "$out" in
  *"put it after --"*) ok "the refusal names the way past it" ;;
  *) bad "the refusal names the way past it -- got: $out" ;;
esac

# sh takes no positional: a second bare word there is already the guest
# command, and this change must not take it away.
"$WORK/brig" rm --all -y > /dev/null 2>&1
"$WORK/brig" run claude -d > /dev/null 2>&1
: > "$STUB_LOG"
"$WORK/brig" sh claude echo hi > /dev/null 2> "$WORK/shproj.err"
grep -qF -- '[--][bash][-lc]["$@"][bash][echo][hi]' "$STUB_LOG" \
  && ok "sh still reads a second bare word as the guest command" \
  || bad "sh still reads a second bare word as the guest command -- got: $(grep '^words:' "$STUB_LOG" | tail -1) $(cat "$WORK/shproj.err")"

# The project is inherited by a verb that names none, the way the home already
# is. Reading that silence as "no project" is what real-runtime testing caught:
# `brig sh <ref>` after a run with a project stopped, removed and recreated the
# sandbox without the mount, taking the guest's memory-only state with it and
# overwriting the index entry that recorded the project.
#
# Driven on the ubuntu profile, which delivers no credential files and so
# reaches the guest exec on any host -- which is what makes the working
# directory assertable rather than only the boot.
"$WORK/brig" rm --all -y > /dev/null 2>&1
: > "$STUB_LOG"
"$WORK/brig" run ubuntu "$PROJ" -- pwd > /dev/null 2>&1
grep -q -- "--shared-dir $PROJ:/work/myproject" "$STUB_LOG" \
  && ok "a shell profile takes a project too" \
  || bad "a shell profile takes a project too -- got: $(grep '^argv: run' "$STUB_LOG")"
grep -q -- '--cwd /work/myproject' "$STUB_LOG" \
  && ok "the run starts in the project" \
  || bad "the run starts in the project -- got: $(grep '^argv: exec' "$STUB_LOG" | tail -1)"

: > "$STUB_LOG"
"$WORK/brig" sh ubuntu -- pwd > /dev/null 2>&1
grep -q '^argv: run ' "$STUB_LOG" \
  && bad "a flagless sh recreated the sandbox" \
  || ok "a flagless sh keeps the sandbox it was given"
grep -q -- '--cwd /work/myproject' "$STUB_LOG" \
  && ok "a flagless sh inherits the project" \
  || bad "a flagless sh inherits the project -- got: $(grep '^argv: exec' "$STUB_LOG" | tail -1)"
grep -q "\"project\": \"$PROJ\"" "$BRIG_STATE_DIR/sessions.json" \
  && ok "the index keeps the project across a flagless verb" \
  || bad "the index keeps the project -- got: $(cat "$BRIG_STATE_DIR/sessions.json" 2>&1)"

: > "$STUB_LOG"
"$WORK/brig" run ubuntu -- pwd > /dev/null 2>&1
grep -q '^argv: run ' "$STUB_LOG" \
  && bad "a flagless run recreated the sandbox" \
  || ok "a flagless run keeps the sandbox it was given"
grep -q -- '--cwd /work/myproject' "$STUB_LOG" \
  && ok "a flagless run inherits the project" \
  || bad "a flagless run inherits the project -- got: $(grep '^argv: exec' "$STUB_LOG" | tail -1)"

# Naming a different one is a request rather than an accident, so it still
# recreates -- inheritance is only about a line that named nothing.
: > "$STUB_LOG"
"$WORK/brig" run ubuntu "$OTHER" -- pwd > /dev/null 2>&1
grep -q '^argv: run ' "$STUB_LOG" \
  && ok "a different project still recreates the sandbox" \
  || bad "a different project still recreates the sandbox"
grep -q -- '--cwd /work/otherproject' "$STUB_LOG" \
  && ok "the recreated sandbox starts in the new project" \
  || bad "the recreated sandbox starts in the new project -- got: $(grep '^argv: exec' "$STUB_LOG" | tail -1)"
"$WORK/brig" rm --all -y > /dev/null 2>&1

echo "== the home flag =="
# --home is what sets the guest home. v0.5.0 removed -w and --workspace: after
# the ref they are the agent's, and before it they are refused naming --home,
# with nothing booted.
HOMEDIR="$WORK/named-home"
: > "$STUB_LOG"
env -u BRIG_WORKSPACE "$WORK/brig" run claude --home "$HOMEDIR" -d \
  > /dev/null 2> "$WORK/home.err"
grep -q -- "--shared-dir $HOMEDIR:$GUEST_HOME" "$STUB_LOG" \
  && ok "--home is mounted as the guest home" \
  || bad "--home is mounted as the guest home -- got: $(grep '^argv: run' "$STUB_LOG")"
grep -q 'is now' "$WORK/home.err" \
  && bad "--home printed a deprecation notice -- got: $(cat "$WORK/home.err")" \
  || ok "--home prints no notice"
"$WORK/brig" rm --all -y > /dev/null 2>&1
for spelling in -w --workspace; do
  : > "$STUB_LOG"
  env -u BRIG_WORKSPACE "$WORK/brig" run "$spelling" "$HOMEDIR" claude -d \
    > /dev/null 2> "$WORK/oldhome.err"
  rc=$?
  [ "$rc" = 2 ] \
    && ok "$spelling before the ref is a usage error" \
    || bad "$spelling before the ref is a usage error -- got $rc: $(cat "$WORK/oldhome.err")"
  grep -q "\`$spelling\` was removed; use \`--home\`" "$WORK/oldhome.err" \
    && ok "$spelling names --home as its replacement" \
    || bad "$spelling names --home -- got: $(cat "$WORK/oldhome.err")"
  grep -q '^argv: run ' "$STUB_LOG" \
    && bad "$spelling before the ref booted a sandbox" \
    || ok "$spelling before the ref boots nothing"
  "$WORK/brig" rm --all -y > /dev/null 2>&1
done

echo "== network =="
# The posture the run resolved to is the posture the runtime is told about.
# Net was a hardcoded "shared" for the whole life of the field, so this is the
# check that the resolved value actually travels.
"$WORK/brig" rm --all -y > /dev/null 2>&1
: > "$STUB_LOG"
"$WORK/brig" --verbose run claude --offline -d > "$WORK/off.out" 2>&1
grep -q -- '--net none' "$STUB_LOG" \
  && ok "--offline reaches the runtime as --net none" \
  || bad "--offline reaches the runtime as --net none -- got: $(grep '^argv: run' "$STUB_LOG")"
grep -q '^NETWORK .*offline' "$WORK/off.out" \
  && ok "the envelope says the sandbox is offline" \
  || bad "the envelope says the sandbox is offline -- got: $(cat "$WORK/off.out")"

"$WORK/brig" rm --all -y > /dev/null 2>&1
: > "$STUB_LOG"
# An unset posture on vz still takes its documented shared fallback. Use a
# profile that leaves the field unset and remove the fixture's override, so
# this proves the fallback instead of merely echoing BRIG_NETWORK=shared.
mkdir -p "$BRIG_PROFILE_DIR"
cat > "$BRIG_PROFILE_DIR/vz-default.yaml" <<'YAML'
name: vz-default
image: smoke/image:latest
binary: sh
guestHome: /root
mem: 256
cpus: 1
hypervisor: vz
YAML
env -u BRIG_NETWORK "$WORK/brig" --verbose run vz-default -d > "$WORK/on.out" 2>&1
grep -q -- '--net shared' "$STUB_LOG" \
  && ok "a default run still asks for the shared network" \
  || bad "a default run still asks for the shared network -- got: $(grep '^argv: run' "$STUB_LOG")"
grep -q '^NETWORK .*shared' "$WORK/on.out" \
  && ok "the envelope names the shared posture" \
  || bad "the envelope names the shared posture -- got: $(cat "$WORK/on.out")"
grep -q '^NETWORK .*vz does not support isolated networking' "$WORK/on.out" \
  && ok "the vz default explains why its network is shared" \
  || bad "the vz default did not explain its fallback -- got: $(cat "$WORK/on.out")"
rm -f "$BRIG_PROFILE_DIR/vz-default.yaml"

# isolated gives the sandbox a network of its own, which brig can only do where
# it owns the gateway. This run is pinned to vz, where the network comes from
# vmnet, so the posture is refused rather than accepted and dropped -- it was
# accepted and dropped before, and the envelope reported a network of the
# sandbox's own over a sandbox on the shared one. The negative half is the half
# worth testing: "it booted" would pass with the whole thing deleted. That two
# sandboxes on separate networks genuinely cannot reach each other is a
# real-runtime fact, recorded in docs/manual-tests.
"$WORK/brig" rm --all -y > /dev/null 2>&1
: > "$STUB_LOG"
if "$WORK/brig" run claude --network isolated -d > "$WORK/iso.out" 2>&1; then
  bad "--network isolated was accepted on a backend that cannot give one"
else
  grep -q 'hvi' "$WORK/iso.out" \
    && ok "isolated refuses where brig owns no network, naming the backend that does" \
    || bad "the refusal does not name the backend -- got: $(cat "$WORK/iso.out")"
fi
grep -q '^argv: run' "$STUB_LOG" \
  && bad "the runtime was invoked for a posture it cannot honour" \
  || ok "nothing reached the runtime for isolated"
"$WORK/brig" rm --all -y > /dev/null 2>&1

# A policy is enforced at the user-mode gateway, which only the hvi backend
# uses. This run is pinned to vz, so the boot must be refused rather than
# started with the rules dropped: a sandbox that reports a policy and enforces
# nothing is worse than one with no policy. The negative half is the half worth
# testing -- "it booted" would pass with the whole feature deleted.
mkdir -p "$WORK/policies"
cat > "$WORK/policies/no-net.yaml" <<'YAML'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: no-net
spec:
  egress:
    default: deny
    allow:
      - host: api.anthropic.com
YAML
export BRIG_POLICY_DIR="$WORK/policies"
"$WORK/brig" policy attach no-net claude-code > /dev/null 2>&1 \
  && ok "a policy attaches to a profile" \
  || bad "a policy attaches to a profile"
: > "$STUB_LOG"
if "$WORK/brig" run claude -d > "$WORK/pol.out" 2>&1; then
  bad "a policy on a backend that cannot enforce it was booted anyway"
else
  grep -q 'hvi' "$WORK/pol.out" \
    && ok "a policy brig cannot enforce refuses the boot, naming the backend that can" \
    || bad "the refusal does not name the backend -- got: $(cat "$WORK/pol.out")"
fi
grep -q '^argv: run' "$STUB_LOG" \
  && bad "the runtime was invoked for a policy that could not be enforced" \
  || ok "nothing reached the runtime"
"$WORK/brig" policy detach no-net claude-code > /dev/null 2>&1

# A route in mode endpoint reaches a hull guest at brig.internal on hvi, where
# brig owns the gateway, and on no other backend. The binary is held to what
# it prints: the preset a route expands to, a row per run path with the
# transport, and the posture check plans for a run with one. On vz, check
# and run refuse the route before the runtime is asked anything. The served
# run on hvi is in the gateway cases below.
cat > "$WORK/policies/claude-only.yaml" <<'YAML'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: claude-only
spec:
  egress:
    default: deny
  routes:
    - name: anthropic
      preset: claude-code
      credential:
        secretRef: { name: claude-credentials }
YAML
"$WORK/brig" policy show --preset claude-code 2>&1 | grep -q 'CLAUDE_CODE_OAUTH_TOKEN' \
  && ok "policy show --preset prints the claude-code route" \
  || bad "policy show --preset prints the claude-code route"
"$WORK/brig" policy attach claude-only claude-code > /dev/null 2>&1
BRIG_HYPERVISOR=hvi "$WORK/brig" policy check claude-code > "$WORK/routes.out" 2> "$WORK/routes.err"
if [ "$(cat "$WORK/routes.out")" = "claude-only" ] \
  && grep -q '^  route anthropic  preset claude-code  mode endpoint$' "$WORK/routes.err" \
  && grep -q '^    hull on hvi  enforced: .*; transport: brig.internal$' "$WORK/routes.err" \
  && grep -q '^posture: isolated$' "$WORK/routes.err"; then
  ok "policy check lists a route with its transport and plans the isolated posture, with stdout one name per line"
else
  bad "policy check lists a route with its transport and plans the isolated posture -- got: $(cat "$WORK/routes.out" "$WORK/routes.err")"
fi
if BRIG_HYPERVISOR=vz "$WORK/brig" policy check claude-code > /dev/null 2> "$WORK/routes.err"; then
  bad "policy check passed an endpoint route on vz"
else
  grep -q 'declares a route in mode endpoint, and brig refuses the run before boot: .*vz takes its network from vmnet' "$WORK/routes.err" \
    && ok "policy check refuses an endpoint route on vz, naming why" \
    || bad "policy check refuses an endpoint route on vz, naming why -- got: $(cat "$WORK/routes.err")"
fi
: > "$STUB_LOG"
env BRIG_HYPERVISOR=vz "$WORK/brig" run claude -d > "$WORK/routes-run.out" 2>&1
rc=$?
if [ "$rc" = 0 ]; then
  bad "a run bound to a route was booted on vz, which has no gateway to answer brig.internal"
else
  [ "$rc" = 7 ] && grep -q 'declares a route in mode endpoint or host, which the guest reaches at brig.internal: .*vz takes its network from vmnet' "$WORK/routes-run.out" \
    && ok "a run bound to a route on vz is refused with exit 7, naming why" \
    || bad "the route refusal on vz does not say why -- got $rc: $(cat "$WORK/routes-run.out")"
fi
[ -e "$BRIG_STATE_DIR/host/broker/broker.pid" ] \
  && bad "a refused run started the credential broker" \
  || ok "a refused run starts no credential broker"
grep -q '^argv: run' "$STUB_LOG" \
  && bad "the runtime was asked to boot a run bound to a route" \
  || ok "nothing reached the runtime for a run bound to a route"
"$WORK/brig" policy detach claude-only claude-code > /dev/null 2>&1
rm -f "$WORK/policies/claude-only.yaml"

# A route in a mode this build does not serve still parses, so a policy
# reads the same in every build. check refuses it with the reason, and a run
# is refused with exit 7 before the runtime or the broker is asked anything.
cat > "$WORK/policies/claude-relay.yaml" <<'YAML'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: claude-relay
spec:
  routes:
    - name: anthropic
      preset: claude-code
      mode: relay
      credential:
        secretRef: { name: claude-credentials }
YAML
"$WORK/brig" policy show --preset claude-code 2>&1 | grep -A1 '^modes:$' | grep -q '^- endpoint$' \
  && ok "policy show --preset prints the modes a preset supports" \
  || bad "policy show --preset prints the modes a preset supports"
"$WORK/brig" policy attach claude-relay claude-code > /dev/null 2>&1
if BRIG_HYPERVISOR=hvi "$WORK/brig" policy check claude-code > "$WORK/relay.out" 2> "$WORK/relay.err"; then
  bad "policy check passed a route in a mode this build does not serve"
elif [ "$(cat "$WORK/relay.out")" = "claude-relay" ] \
  && grep -q '^  route anthropic  preset claude-code  mode relay$' "$WORK/relay.err" \
  && grep -q 'declares a route in mode relay, and brig refuses the run before boot: .*route mode relay is not part of this build of brig' "$WORK/relay.err"; then
  ok "policy check refuses a route in a mode this build does not serve, with stdout one name per line"
else
  bad "policy check refuses a route in a mode this build does not serve -- got: $(cat "$WORK/relay.out" "$WORK/relay.err")"
fi
: > "$STUB_LOG"
env BRIG_HYPERVISOR=hvi "$WORK/brig" run claude -d > "$WORK/relay-run.out" 2>&1
rc=$?
if [ "$rc" = 7 ] && grep -q 'route mode relay is not part of this build of brig' "$WORK/relay-run.out"; then
  ok "a run bound to a route in a mode this build does not serve is refused with exit 7"
else
  bad "a run bound to a route in a mode this build does not serve is refused with exit 7 -- got $rc: $(cat "$WORK/relay-run.out")"
fi
[ -e "$BRIG_STATE_DIR/host/broker/broker.pid" ] \
  && bad "a run refused for its route mode started the credential broker" \
  || ok "a run refused for its route mode starts no credential broker"
grep -q '^argv: run' "$STUB_LOG" \
  && bad "the runtime was asked to boot a run refused for its route mode" \
  || ok "nothing reached the runtime for a run refused for its route mode"
"$WORK/brig" policy detach claude-relay claude-code > /dev/null 2>&1
rm -f "$WORK/policies/claude-relay.yaml"

export BRIG_POLICY_DIR="$WORK/no-policies"
"$WORK/brig" rm --all -y > /dev/null 2>&1

# And the other half of it: on a backend that can enforce a policy, the rules
# have to arrive. The case above proves brig refuses what it cannot enforce,
# which would still pass with the whole feature deleted -- an attach that
# writes a file and a boot that reads nothing would refuse on vz just the same.
# This one proves the rules travel. It and the default-network case below
# need a gateway, so they leave the vz fixture behind.
#
# The stub gateway is a python listener, so a runner without python3 would
# otherwise skip the only automated proof of #15 and stay green. In CI that is
# a failure; on a laptop it is a skip.
if ! command -v python3 > /dev/null 2>&1; then
  if [ -n "${CI:-}" ]; then
    bad "no python3, so the policy-reaches-the-gateway case could not run"
  else
    printf '  skip a policy reaches the gateway (no python3 for the stub gateway)\n'
  fi
else
# A fresh custom profile on hvi leaves network unset. Clear the fixture
# override: leaving it set would make every other assertion green while never
# testing the default. Hull still takes --net shared for an isolated sandbox,
# so the proof is the guest's own /30 and its exact gateway, not that flag alone.
: > "$STUB_LOG"
cat > "$BRIG_PROFILE_DIR/hvi-default.yaml" <<'YAML'
name: hvi-default
image: smoke/image:latest
binary: sh
guestHome: /root
mem: 256
cpus: 1
hypervisor: hvi
YAML
env -u BRIG_NETWORK BRIG_HYPERVISOR=hvi \
  "$WORK/brig" --verbose run hvi-default -d > "$WORK/default-net.out" 2>&1
defaultrc=$?
grep '^argv: network-gateway --socket' "$STUB_LOG" > "$WORK/gw-default.argv"
defaultsock="$(sed -n 's/.*--socket \([^ ]*\).*/\1/p' "$WORK/gw-default.argv")"
defaultrun="$(grep '^argv: run' "$STUB_LOG")"
if [ "$defaultrc" != 0 ]; then
  bad "the new default hvi run failed: $(cat "$WORK/default-net.out")"
elif [ -z "$defaultsock" ] || ! grep -q -- '--socket [^ ]*/sandbox-' "$WORK/gw-default.argv"; then
  bad "the new default started no gateway of its own: $(cat "$WORK/gw-default.argv")"
elif ! grep -qE -- '--subnet [0-9.]+/30' "$WORK/gw-default.argv"; then
  bad "the new default has no private subnet: $(cat "$WORK/gw-default.argv")"
elif ! printf '%s' "$defaultrun" | grep -qF -- "--gateway-sock $defaultsock" ||
     ! printf '%s' "$defaultrun" | grep -qE -- '--gateway-cidr [0-9.]+/30'; then
  bad "the new default guest was not attached to its own gateway: $defaultrun"
elif grep -q -- '--egress' "$WORK/gw-default.argv"; then
  bad "the new default applied an egress rule nobody attached: $(cat "$WORK/gw-default.argv")"
elif ! grep -q '^NETWORK .*isolated' "$WORK/default-net.out"; then
  bad "the new default envelope did not name isolation: $(cat "$WORK/default-net.out")"
else
  ok "a new default hvi run uses its own unfiltered gateway"
fi
"$WORK/brig" rm --all -y > /dev/null 2>&1
rm -f "$BRIG_PROFILE_DIR/hvi-default.yaml"

# Every rule of an attached policy, allow, cidr and deny, has to reach the
# gateway command line of the boot.
cat > "$WORK/policies/reachable.yaml" <<'YAML'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: reachable
spec:
  egress:
    default: deny
    allow:
      - host: api.anthropic.com
      - cidr: 140.82.112.0/20
    deny:
      - host: telemetry.example.com
YAML
export BRIG_POLICY_DIR="$WORK/policies"
"$WORK/brig" policy attach reachable claude-code > /dev/null 2>&1
: > "$STUB_LOG"
env BRIG_HYPERVISOR=hvi "$WORK/brig" run claude -d > "$WORK/pol-on.out" 2>&1
polrc=$?
grep '^argv: network-gateway --socket' "$STUB_LOG" > "$WORK/gw-on.argv"
if [ "$polrc" != 0 ]; then
  bad "the run carrying a policy failed: $(cat "$WORK/pol-on.out")"
else
  missing=""
  for want in "--egress-default deny" \
              "--egress-allow host=api.anthropic.com" \
              "--egress-allow cidr=140.82.112.0/20" \
              "--egress-deny host=telemetry.example.com"; do
    grep -q -- "$want" "$WORK/gw-on.argv" || missing="$missing [$want]"
  done
  [ -z "$missing" ] \
    && ok "every rule of an attached policy reaches the gateway" \
    || bad "rules missing from the gateway command line:$missing -- got: $(cat "$WORK/gw-on.argv")"
fi

# That run met a hull with no capability report, so it asked the gateway's
# help. A hull that has the report is asked that, and a run of the same
# policy starts no probe: the only gateway in the log is the sandbox's.
grep -q '^argv: network-gateway --help' "$STUB_LOG" \
  && ok "a hull with no capability report is asked through its gateway's help" \
  || bad "a hull with no capability report was not probed: $(grep '^argv: network-gateway\|^argv: version' "$STUB_LOG")"
"$WORK/brig" rm --all -y > /dev/null 2>&1
: > "$STUB_LOG"
env BRIG_HYPERVISOR=hvi STUB_HULL_REPORT=1 "$WORK/brig" run claude -d > "$WORK/pol-report.out" 2>&1
rc=$?
if [ "$rc" != 0 ]; then
  bad "the run carrying a policy on a hull with a capability report failed: $(cat "$WORK/pol-report.out")"
elif grep -q '^argv: network-gateway --help' "$STUB_LOG" || [ "$(grep -c '^argv: network-gateway' "$STUB_LOG")" != 1 ]; then
  bad "a run on a hull with a capability report probed the gateway: $(grep '^argv: network-gateway' "$STUB_LOG")"
elif ! grep -q '^argv: version --json' "$STUB_LOG"; then
  bad "a run on a hull with a capability report never asked for the report: $(cat "$STUB_LOG")"
elif ! grep -q '^argv: network-gateway --socket.*--egress-default deny' "$STUB_LOG"; then
  bad "the rules did not reach the gateway on a hull with a capability report: $(grep '^argv: network-gateway' "$STUB_LOG")"
else
  ok "a run on a hull with a capability report starts the sandbox's gateway and no probe"
fi
grep '^argv: network-gateway --socket' "$STUB_LOG" > "$WORK/gw-on.argv"

# A rule set is only enforceable if the guest is behind the gateway carrying
# it, so the boot has to name that gateway -- this exact socket, not merely
# some gateway. hull is passed --gateway-sock and --gateway-cidr for every
# networked run on this backend, shared or filtered, so asserting the flags
# are present asserts nothing: a boot that starts the filtered gateway and
# then attaches the guest to the shared one would satisfy it.
polsock="$(sed -n 's/.*--socket \([^ ]*\).*/\1/p' "$WORK/gw-on.argv")"
runline="$(grep '^argv: run' "$STUB_LOG")"
if [ -z "$polsock" ]; then
  bad "no policy gateway was started, so the sandbox could not be behind one"
elif ! printf '%s' "$runline" | grep -q -- "--gateway-sock $polsock"; then
  bad "the sandbox was not attached to the gateway carrying the rules ($polsock): $runline"
elif ! printf '%s' "$runline" | grep -qE -- '--gateway-cidr [0-9.]+/30'; then
  bad "the sandbox was not given an address on a network of its own: $runline"
else
  ok "and the sandbox is put on the network that gateway serves"
fi

# The explicit shared fixture stays open after a policy is detached. This
# also proves that shared remains available even though new runs isolate.
"$WORK/brig" rm --all -y > /dev/null 2>&1
"$WORK/brig" policy detach reachable claude-code > /dev/null 2>&1
: > "$STUB_LOG"
env BRIG_HYPERVISOR=hvi "$WORK/brig" run claude -d > "$WORK/pol-off.out" 2>&1
offrc=$?
grep '^argv: network-gateway --socket' "$STUB_LOG" > "$WORK/gw-off.argv"
# Four claims, because three of them pass on an empty file. A gateway has to
# have been started at all -- otherwise a reused one from the case above would
# let the rest pass while measuring nothing; it has to be a shared gateway
# rather than one raised for this sandbox alone, because the fixture asks
# for shared; and it must carry no rule. The shared one is named for its
# network and the per-sandbox
# one for its sandbox, and only the shared network is a /24 -- both read off
# the argv rather than compared against a literal subnet, which has moved once
# already.
if [ "$offrc" != 0 ]; then
  bad "the run with no policy failed: $(cat "$WORK/pol-off.out")"
elif [ ! -s "$WORK/gw-off.argv" ]; then
  bad "no gateway was started for a run with no policy, so nothing was measured"
elif ! grep -q -- '--socket [^ ]*/gateway-' "$WORK/gw-off.argv"; then
  bad "a run with nothing attached was given a gateway of its own: $(cat "$WORK/gw-off.argv")"
elif ! grep -qE -- '--subnet [0-9.]+/24' "$WORK/gw-off.argv"; then
  bad "a run with nothing attached was not put on the shared network: $(cat "$WORK/gw-off.argv")"
elif grep -q -- '--egress' "$WORK/gw-off.argv"; then
  bad "a run with nothing attached was filtered anyway: $(cat "$WORK/gw-off.argv")"
else
  ok "a run with no policy stays on the shared network and passes no egress rule"
fi

# rm --all stops the shared gateway too once no sandbox is on it. Before, it
# outlived every sandbox, and only a pkill stopped it. ps is read into a file
# first, so the grep does not find its own argv.
sharedsock="$(sed -n 's/.*--socket \([^ ]*\/gateway-[^ ]*\).*/\1/p' "$WORK/gw-off.argv" | head -n 1)"
"$WORK/brig" rm --all -y > /dev/null 2>&1
ps -A -ww -o pid=,command= > "$WORK/ps.out"
if [ -z "$sharedsock" ]; then
  bad "no shared gateway was started, so rm --all stopping it was not measured"
elif grep -qF -- "--socket $sharedsock " "$WORK/ps.out"; then
  bad "rm --all left the shared gateway running: $(grep -F -- "--socket $sharedsock " "$WORK/ps.out")"
else
  ok "rm --all stops the shared gateway once no sandbox is on it"
fi

# A shared gateway from an older brig has no --api, so it cannot publish a
# port. With no sandbox on it, the next boot replaces it with one that has
# --api. Started by hand here, with the argv such a gateway has.
if [ -n "$sharedsock" ]; then
  python3 -c "$STUB_GATEWAY" "$sharedsock.qemu" network-gateway --socket "$sharedsock" \
    --qemu-socket "$sharedsock.qemu" > /dev/null 2>&1 &
  oldpid=$!
  # The file appears at bind, a moment before listen.
  for _ in $(seq 50); do [ -S "$sharedsock.qemu" ] && break; sleep 0.1; done
  sleep 0.3
  : > "$STUB_LOG"
  env BRIG_HYPERVISOR=hvi "$WORK/brig" run claude -d > "$WORK/old-gw.out" 2>&1
  oldrc=$?
  newgw="$(grep "^argv: network-gateway --socket $sharedsock " "$STUB_LOG")"
  if [ "$oldrc" != 0 ]; then
    bad "a run behind a gateway from an older brig failed: $(cat "$WORK/old-gw.out")"
  elif ! printf '%s' "$newgw" | grep -q -- '--api '; then
    bad "the gateway from an older brig was not replaced with one that has --api: $newgw"
  elif ps -ww -o command= -p "$oldpid" 2>/dev/null | grep -q network-gateway; then
    bad "the gateway from an older brig (pid $oldpid) is still running beside its replacement"
  else
    ok "a boot replaces a shared gateway from an older brig that no sandbox is on"
  fi
  kill "$oldpid" > /dev/null 2>&1
  "$WORK/brig" rm --all -y > /dev/null 2>&1
fi
# The broker of the endpoint run below is a test binary of cmd/brig-broker
# that serves the broker's own code with a memory store
# (TestBrokerHelperProcess), so no keychain is read.
go test -c -o "$WORK/brig-broker-helper.test" ./cmd/brig-broker || { echo "build failed"; exit 1; }
printf '#!/bin/sh\nBRIG_TEST_BROKER_HELPER=1 BRIG_TEST_UPSTREAM_LOG=%q exec %q -test.run=%q -- "$@"\n' \
  "$WORK/helper-upstream.log" "$WORK/brig-broker-helper.test" '^TestBrokerHelperProcess$' > "$WORK/brig-broker-helper"
chmod +x "$WORK/brig-broker-helper"
# The same test binary, with an upstream that demands a client certificate.
# brig's broker environment forwards no BRIG_TEST_* variable, so the switch
# is baked into a second wrapper.
printf '#!/bin/sh\nBRIG_TEST_BROKER_HELPER=1 BRIG_TEST_UPSTREAM_LOG=%q BRIG_TEST_MTLS_HOST=inventory.internal.example.com exec %q -test.run=%q -- "$@"\n' \
  "$WORK/helper-upstream.log" "$WORK/brig-broker-helper.test" '^TestBrokerHelperProcess$' > "$WORK/brig-broker-helper-mtls"
chmod +x "$WORK/brig-broker-helper-mtls"
# brig refuses a routed run whose secret is not in its store, and the store of
# whoever runs this is not the test's to fill. A routed run goes through
# brig-stored instead: a test binary of internal/cli that is brig itself, with a
# store in memory that holds the secrets BRIG_TEST_SECRETS names, or no store
# under BRIG_TEST_NO_STORE=1 (brigHelper).
go test -c -o "$WORK/brig-stored.test" ./internal/cli || { echo "build failed"; exit 1; }
printf '#!/bin/sh\nBRIG_TEST_BRIG_HELPER=1 exec %q "$@"\n' "$WORK/brig-stored.test" > "$WORK/brig-stored"
chmod +x "$WORK/brig-stored"
export BRIG_POLICY_DIR="$WORK/policies"

# A route in mode endpoint on hvi. The gateway answers brig.internal with its
# own address and diverts port 443 of it to the broker's socket, the guest is
# pointed at https://brig.internal with the CA variables, and the CA the
# broker handed over reaches /brig/ca/brig.pem on stdin, with no key. A TLS
# client that trusts that CA reaches the broker through the socket as the
# gateway would hand it a connection: the guest's own token is served, and
# the upstream sees the helper store's credential and never the token. A
# token the broker never minted is refused with 401, and a client without the
# CA, or a connection to port 80, gets no TLS at all.
cat > "$WORK/policies/claude-only.yaml" <<'YAML'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: claude-only
spec:
  routes:
    - name: anthropic
      preset: claude-code
      credential:
        secretRef: { name: claude-credentials }
YAML
"$WORK/brig" policy attach claude-only claude-code > /dev/null 2>&1
ep_state="$(mktemp -d "${TMPDIR:-/tmp}/bs.XXXXXX")"
ep_env=(BRIG_STATE_DIR="$ep_state" BRIG_HYPERVISOR=hvi BRIG_BROKER_BIN="$WORK/brig-broker-helper"
  BRIG_TEST_SECRETS=claude-credentials)
# The route's secret is not in the store, and then there is no store: each
# run is refused before boot with exit 6, naming what to do, and neither the
# broker nor the runtime is asked. The plan says the same.
for missing in absent nostore; do
  : > "$STUB_LOG"
  if [ "$missing" = absent ]; then
    store=BRIG_TEST_SECRETS= want='missing secret "claude-credentials" .*brig secret import claude-code'
  else
    store=BRIG_TEST_NO_STORE=1 want='claude-credentials, which the broker reads .*not available.*Secret Service'
  fi
  env "${ep_env[@]}" "$store" "$WORK/brig-stored" run claude -d > "$WORK/ep-$missing.out" 2>&1
  rc=$?
  [ "$rc" = 6 ] && grep -q "$want" "$WORK/ep-$missing.out" \
    && ok "an endpoint run whose secret store answers $missing is refused before boot with exit 6, naming the fix" \
    || bad "an endpoint run whose secret store answers $missing is refused before boot with exit 6 -- got $rc: $(cat "$WORK/ep-$missing.out")"
  [ -e "$ep_state/host/broker/broker.pid" ] \
    && bad "a run refused for its route's secret ($missing) started the credential broker" \
    || ok "a run refused for its route's secret ($missing) starts no credential broker"
  grep -q '^argv: run\|^argv: network-gateway --socket' "$STUB_LOG" \
    && bad "the runtime was asked to boot a run refused for its route's secret ($missing)" \
    || ok "nothing reached the runtime for a run refused for its route's secret ($missing)"
  out="$(env "${ep_env[@]}" "$store" "$WORK/brig-stored" plan claude 2>&1)"
  printf '%s\n' "$out" | grep -q '^REFUSED .*claude-credentials' \
    && printf '%s\n' "$out" | grep -q '^BROKER  *transport brig.internal, routes anthropic; kept on the host: claude-credentials; .*so the run is refused' \
    && ok "brig plan refuses the run whose secret store answers $missing, and its BROKER row says why" \
    || bad "brig plan refuses the run whose secret store answers $missing, and its BROKER row says why -- got: $out"
done
out="$(env "${ep_env[@]}" "$WORK/brig-stored" plan claude 2>&1)"
printf '%s\n' "$out" | grep -q '^BROKER  *transport brig.internal, routes anthropic; kept on the host: claude-credentials; modes endpoint, host$' \
  && ! printf '%s\n' "$out" | grep -q '^REFUSED' \
  && ok "brig plan has a BROKER row for a run with a route" \
  || bad "brig plan has a BROKER row for a run with a route -- got: $out"
# A plan of a route asks whether the gateway can divert, before anything is
# approved or booted. A hull with a capability report is asked for the report
# and the gateway is not started; one without is asked through its help.
: > "$STUB_LOG"
out="$(env "${ep_env[@]}" STUB_HULL_REPORT=1 "$WORK/brig-stored" plan claude 2>&1)"; rc=$?
if [ "$rc" != 0 ] || printf '%s\n' "$out" | grep -q '^REFUSED'; then
  bad "plan of a route on a hull with a capability report -- got $rc: $out"
elif grep -q '^argv: network-gateway' "$STUB_LOG"; then
  bad "a plan on a hull with a capability report started the gateway: $(grep '^argv: network-gateway' "$STUB_LOG")"
elif ! grep -q '^argv: version --json' "$STUB_LOG"; then
  bad "a plan on a hull with a capability report never asked for the report: $(cat "$STUB_LOG")"
else
  ok "a plan on a hull with a capability report asks for the report and starts no gateway"
fi
: > "$STUB_LOG"
env "${ep_env[@]}" "$WORK/brig-stored" plan claude > /dev/null 2>&1
grep -q '^argv: network-gateway --help' "$STUB_LOG" \
  && ok "a plan on a hull with no capability report asks the gateway's help" \
  || bad "a plan on a hull with no capability report did not probe: $(cat "$STUB_LOG")"
: > "$STUB_LOG"
rm -f "$STUB_STATE".fed.*
env "${ep_env[@]}" "$WORK/brig-stored" run claude -d > "$WORK/ep-on.out" 2>&1
eprc=$?
epgw="$(grep '^argv: network-gateway --socket' "$STUB_LOG")"
epaddr="$(printf '%s' "$epgw" | sed -n 's/.*--host brig\.internal=\([0-9.]*\).*/\1/p')"
epsock="$(printf '%s' "$epgw" | sed -n "s/.*--divert ${epaddr}:443=\\([^ ]*\\).*/\\1/p")"
epca="$STUB_STATE.fed._brig_ca_brig.pem"
eptoken="$(sed -n 's/^env-token://p' "$STUB_LOG" | head -1)"
if [ "$eprc" != 0 ]; then
  bad "an endpoint run on hvi failed: $(cat "$WORK/ep-on.out")"
elif [ -z "$epaddr" ] || [ -z "$epsock" ] || [ ! -S "$epsock" ]; then
  bad "the gateway was not handed brig.internal and a divert socket the broker listens on: $epgw"
elif printf '%s' "$epgw" | grep -q -- "--divert ${epaddr}:80\\|--divert api.anthropic.com"; then
  bad "the gateway diverts more than port 443 of brig.internal: $epgw"
elif ! grep -q '^env-base-url:https://brig.internal/brig-claude-code/r/anthropic$' "$STUB_LOG"; then
  bad "the guest was not pointed at brig.internal: $(grep '^env-base-url' "$STUB_LOG")"
elif ! grep -q '^env-node-ca:/brig/ca/brig.pem$' "$STUB_LOG"; then
  bad "the guest was not pointed at the brig CA: $(grep '^env-node-ca' "$STUB_LOG")"
elif ! grep -q 'BEGIN CERTIFICATE' "$epca" 2>/dev/null || grep -q 'PRIVATE KEY' "$epca"; then
  bad "the guest did not get the CA certificate alone at /brig/ca/brig.pem: $(cat "$epca" 2>&1)"
else
  ok "an endpoint run on hvi routes brig.internal to the broker and hands the guest the CA alone"
fi
ep_tls='import socket, ssl, sys
sock, addr, port, ca, token = sys.argv[1:6]
s = socket.socket(socket.AF_UNIX); s.connect(sock)
s.sendall(("BRIG-DIVERT/1 %s %s 198.18.1.2 40000\n" % (addr, port)).encode())
ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
try:
    t = ctx.wrap_socket(s, server_hostname="brig.internal")
except (ssl.SSLError, OSError) as e:
    print("tls-failed", type(e).__name__); sys.exit(0)
t.sendall(("POST /brig-claude-code/r/anthropic/v1/messages HTTP/1.1\r\nHost: brig.internal\r\n"
           "Authorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: 2\r\n"
           "Connection: close\r\n\r\n{}" % token).encode())
print(t.recv(64).decode(errors="replace").split("\r\n")[0])'
if [ -S "$epsock" ]; then
  : > "$WORK/helper-upstream.log"
  own="$(python3 -c "$ep_tls" "$epsock" "$epaddr" 443 "$epca" "$eptoken" 2>&1)"
  forged="$(python3 -c "$ep_tls" "$epsock" "$epaddr" 443 "$epca" "not-a-minted-token" 2>&1)"
  noca="$(python3 -c "$ep_tls" "$epsock" "$epaddr" 443 "" "$eptoken" 2>&1)"
  other="$(python3 -c "$ep_tls" "$epsock" "$epaddr" 80 "$epca" "$eptoken" 2>&1)"
  case "$own|$forged|$noca|$other" in
    "HTTP/1.1 200 "*"|HTTP/1.1 401 "*"|tls-failed "*"|tls-failed "*)
      if [ -n "$eptoken" ] && grep -q '"/v1/messages"' "$WORK/helper-upstream.log" \
        && ! grep -qF "$eptoken" "$WORK/helper-upstream.log"; then
        ok "brig.internal answers TLS under the delivered CA: the guest's token is served and never sent upstream, another is 401, no CA or port 80 gets no TLS"
      else
        bad "the upstream of a brig.internal request saw the token, or nothing: $(cat "$WORK/helper-upstream.log")"
      fi ;;
    *) bad "brig.internal over the divert socket -- own: $own; forged: $forged; no CA: $noca; port 80: $other" ;;
  esac
fi
out="$(env "${ep_env[@]}" "$WORK/brig-stored" info claude 2>/dev/null)"
printf '%s\n' "$out" | grep -q '^BROKER  *transport brig.internal, routes anthropic; brig-broker pid [0-9]* on 127.0.0.1:[0-9]*;.* modes endpoint' \
  && ok "brig info names the brig.internal transport and the endpoint mode" \
  || bad "brig info names the brig.internal transport and the endpoint mode -- got: $out"
# A revocation scoped to a boot, as a tool that manages the host sends it on
# the control socket: the exec into that boot is refused before the guest
# gets a token, and a stop and a fresh run of the name lift it, so the next
# sandbox of the name gets a token. brig has no flag for the scope.
ep_ctl='import json, socket, sys
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
body = json.dumps({"by": "smoke", "reason": "smoke boot revoke", "scope": "boot"})
s.sendall(("POST /sandboxes/%s/revoke HTTP/1.1\r\nHost: broker\r\nContent-Type: application/json\r\n"
           "Content-Length: %d\r\nConnection: close\r\n\r\n%s" % (sys.argv[2], len(body), body)).encode())
out = b""
while True:
    chunk = s.recv(4096)
    if not chunk:
        break
    out += chunk
head, _, rest = out.decode(errors="replace").partition("\r\n\r\n")
print(head.split("\r\n")[0]); print(rest.strip())'
out="$(python3 -c "$ep_ctl" "$ep_state/host/broker/control.sock" brig-claude-code 2>&1)"
bootrevoked=1
if ! printf '%s\n' "$out" | grep -q '^HTTP/1.1 200 ' || ! printf '%s\n' "$out" | grep -q '"scope":"boot"'; then
  bootrevoked=0
  bad "a boot-scoped revoke on the control socket was not recorded: $out"
fi
: > "$STUB_LOG"
env "${ep_env[@]}" "$WORK/brig-stored" sh claude true > "$WORK/ep-bootrevoked.out" 2>&1
rc=$?
if [ "$rc" = 0 ]; then
  bad "an exec into a boot-revoked sandbox ran: $(cat "$WORK/ep-bootrevoked.out")"
elif ! grep -q 'revoked at .*(smoke boot revoke) for this boot of it' "$WORK/ep-bootrevoked.out"; then
  bad "the refusal of a boot-revoked sandbox does not name the revocation: $(cat "$WORK/ep-bootrevoked.out")"
elif grep -q '^env-token:[^<]' "$STUB_LOG"; then
  bad "a boot-revoked sandbox's exec reached the guest with a token: $(grep '^env-token' "$STUB_LOG")"
else
  ok "an exec into a boot-revoked sandbox is refused before the guest gets a token"
fi
env "${ep_env[@]}" "$WORK/brig" stop claude > /dev/null 2>&1
: > "$STUB_LOG"
env "${ep_env[@]}" "$WORK/brig-stored" run claude -d > "$WORK/ep-bootlifted.out" 2>&1
rc=$?
if [ "$bootrevoked" != 1 ]; then
  bad "no boot-scoped revocation was recorded, so a fresh run had nothing to lift"
elif [ "$rc" != 0 ] || ! grep -q '^env-token:[^<]' "$STUB_LOG"; then
  bad "a fresh run after a boot-scoped revoke got no token -- got $rc: $(cat "$WORK/ep-bootlifted.out")"
elif env "${ep_env[@]}" "$WORK/brig" broker revoked 2>&1 | grep -q '^brig-claude-code  '; then
  bad "a fresh run left the boot-scoped revocation in place: $(env "${ep_env[@]}" "$WORK/brig" broker revoked 2>&1)"
else
  ok "brig stop and a fresh brig run lift a boot-scoped revocation, and the new sandbox gets a token"
fi
# A revoked sandbox stays without its routes: the next exec of it is refused
# before the guest gets a token, and runs again once it is reinstated.
env "${ep_env[@]}" "$WORK/brig" broker revoke brig-claude-code --reason "smoke revoke" > "$WORK/ep-revoke.out" 2>&1 \
  || bad "brig broker revoke failed: $(cat "$WORK/ep-revoke.out")"
: > "$STUB_LOG"
env "${ep_env[@]}" "$WORK/brig-stored" sh claude true > "$WORK/ep-revoked.out" 2>&1
rc=$?
if [ "$rc" = 0 ]; then
  bad "an exec of a revoked sandbox ran: $(cat "$WORK/ep-revoked.out")"
elif ! grep -q 'revoked at .*(smoke revoke).*brig broker reinstate brig-claude-code' "$WORK/ep-revoked.out"; then
  bad "the refusal of a revoked sandbox does not name the revocation and the fix: $(cat "$WORK/ep-revoked.out")"
elif grep -q '^env-token:[^<]' "$STUB_LOG"; then
  bad "a revoked sandbox's exec reached the guest with a token: $(grep '^env-token' "$STUB_LOG")"
else
  ok "an exec of a revoked sandbox is refused before the guest gets a token, naming how to reinstate it"
fi
# A name that matches no sandbox is refused, and nothing is recorded for it.
env "${ep_env[@]}" "$WORK/brig" broker revoke claude-code > "$WORK/ep-typo.out" 2>&1
if [ $? = 0 ] || ! grep -q 'no sandbox named claude-code: nothing was revoked' "$WORK/ep-typo.out"; then
  bad "brig broker revoke of a name that matches no sandbox was not refused: $(cat "$WORK/ep-typo.out")"
elif env "${ep_env[@]}" "$WORK/brig" broker revoked 2>&1 | grep -q '^claude-code  '; then
  bad "a refused revoke was recorded anyway"
else
  ok "brig broker revoke refuses a name that matches no sandbox, and records nothing"
fi
env "${ep_env[@]}" "$WORK/brig" broker revoked 2>&1 | grep -q '^brig-claude-code  .*smoke revoke$' \
  && ok "brig broker revoked lists the revocation" \
  || bad "brig broker revoked lists the revocation -- got: $(env "${ep_env[@]}" "$WORK/brig" broker revoked 2>&1)"
env "${ep_env[@]}" "$WORK/brig" broker reinstate brig-claude-code > /dev/null 2>&1
: > "$STUB_LOG"
env "${ep_env[@]}" "$WORK/brig-stored" sh claude true > "$WORK/ep-reinstated.out" 2>&1 \
  && grep -q '^env-token:[^<]' "$STUB_LOG" \
  && ok "an exec of a reinstated sandbox gets a token again" \
  || bad "an exec of a reinstated sandbox gets a token again -- got: $(cat "$WORK/ep-reinstated.out")"
env "${ep_env[@]}" "$WORK/brig" rm --all -y > /dev/null 2>&1
for _ in 1 2 3 4 5 6 7 8 9 10; do
  [ -e "$ep_state/host/broker/broker.pid" ] || break
  sleep 0.3
done
[ -n "$epsock" ] && [ -e "$epsock" ] \
  && bad "rm --all left the divert socket of brig.internal ($epsock)" \
  || ok "rm --all removes the divert socket of brig.internal"
"$WORK/brig" policy detach claude-only claude-code > /dev/null 2>&1
rm -f "$WORK/policies/claude-only.yaml"
rm -rf "$ep_state"

# An MCP server on hvi, through the nofire preset. The plan names the server,
# its fixed upstream, the secret it reads and the tools it may call, and
# never the secret's value. The guest gets its MCP token in the environment
# and an MCP configuration at /brig/mcp/mcp.json that names the variable and
# holds neither the token nor the secret. A tools/call for a tool the policy
# does not name is answered by the broker with a JSON-RPC error: the upstream
# is mcp.nofire.ai, which the test never reaches, so a call that was
# forwarded would come back as a gateway error instead. The upstream is not
# stubbed because the preset fixes its address; the forwarding itself is
# covered by the Go tests against a stub server.
cat > "$WORK/policies/nofire-mcp.yaml" <<'YAML'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: nofire-mcp
spec:
  mcp:
    - name: nofire
      preset: nofire
      credential:
        secretRef: { name: nofire-mcp-secret }
      tools:
        allow: [nofire_search_entities]
YAML
"$WORK/brig" policy attach nofire-mcp claude-code > /dev/null 2>&1
mcp_state="$(mktemp -d "${TMPDIR:-/tmp}/bs.XXXXXX")"
mcp_env=(BRIG_STATE_DIR="$mcp_state" BRIG_HYPERVISOR=hvi BRIG_BROKER_BIN="$WORK/brig-broker-helper"
  BRIG_TEST_SECRETS="claude-credentials nofire-mcp-secret")
mcp_plan="$(env "${mcp_env[@]}" "$WORK/brig-stored" plan claude 2>&1)"
case "$mcp_plan" in
  *"mcp nofire to https://mcp.nofire.ai/mcp with your secret nofire-mcp-secret, tools nofire_search_entities, from nofire-mcp"*)
    ok "brig plan names the MCP server, its upstream, its secret and its tools" ;;
  *) bad "brig plan names the MCP server, its upstream, its secret and its tools -- got: $mcp_plan" ;;
esac
: > "$STUB_LOG"
rm -f "$STUB_STATE".fed.*
env "${mcp_env[@]}" "$WORK/brig-stored" run claude -d > "$WORK/mcp-on.out" 2>&1
mcprc=$?
mcpgw="$(grep '^argv: network-gateway --socket' "$STUB_LOG")"
mcpaddr="$(printf '%s' "$mcpgw" | sed -n 's/.*--host brig\.internal=\([0-9.]*\).*/\1/p')"
mcpsock="$(printf '%s' "$mcpgw" | sed -n "s/.*--divert ${mcpaddr}:443=\\([^ ]*\\).*/\\1/p")"
mcpcfg="$STUB_STATE.fed._brig_mcp_mcp.json"
mcptoken="$(sed -n 's/^env-mcp-token://p' "$STUB_LOG" | head -1)"
mcpwant='{"mcpServers":{"nofire":{"type":"http","url":"https://brig.internal/brig-claude-code/mcp/nofire","headers":{"Authorization":"Bearer ${BRIG_MCP_TOKEN}"}}}}'
if [ "$mcprc" != 0 ]; then
  bad "a run with an MCP server on hvi failed: $(cat "$WORK/mcp-on.out")"
elif [ -z "$mcptoken" ] || [ "$mcptoken" = "<unset>" ]; then
  bad "the guest of an MCP run got no BRIG_MCP_TOKEN: $(grep '^env-mcp' "$STUB_LOG")"
elif grep '^argv:' "$STUB_LOG" | grep -qF -- "$mcptoken" || grep -qF -- "$mcptoken" "$WORK/mcp-on.out"; then
  bad "the MCP token was on a command line or in the run's output"
elif [ "$(cat "$mcpcfg" 2>/dev/null)" != "$mcpwant" ]; then
  bad "the guest did not get an MCP configuration without a token at /brig/mcp/mcp.json: $(cat "$mcpcfg" 2>&1)"
elif grep -qF -- "$mcptoken" "$mcpcfg"; then
  bad "the MCP configuration holds the token: $(cat "$mcpcfg")"
else
  ok "an MCP run on hvi hands the guest its token in the environment and an MCP configuration without it"
fi
mcp_rpc='import socket, ssl, sys
sock, addr, ca, token = sys.argv[1:5]
s = socket.socket(socket.AF_UNIX); s.connect(sock)
s.sendall(("BRIG-DIVERT/1 %s 443 198.18.1.2 40000\n" % addr).encode())
t = ssl.create_default_context(cafile=ca).wrap_socket(s, server_hostname="brig.internal")
body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"nofire_delete_everything\",\"arguments\":{}}}"
t.sendall(("POST /brig-claude-code/mcp/nofire HTTP/1.1\r\nHost: brig.internal\r\nAuthorization: Bearer %s\r\n"
           "Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n"
           "Content-Length: %d\r\nConnection: close\r\n\r\n%s" % (token, len(body), body)).encode())
data = b""
while True:
    try:
        chunk = t.recv(4096)
    except ssl.SSLError:
        break
    if not chunk:
        break
    data += chunk
text = data.decode(errors="replace")
print(text.split("\r\n")[0] + " | " + text.split("\r\n\r\n", 1)[-1])'
if [ -S "$mcpsock" ] && [ -n "$mcptoken" ]; then
  denied="$(python3 -c "$mcp_rpc" "$mcpsock" "$mcpaddr" "$STUB_STATE.fed._brig_ca_brig.pem" "$mcptoken" 2>&1)"
  forged="$(python3 -c "$mcp_rpc" "$mcpsock" "$mcpaddr" "$STUB_STATE.fed._brig_ca_brig.pem" "not-a-minted-token" 2>&1)"
  case "$denied|$forged" in
    "HTTP/1.1 200 "*'"error"'*'|HTTP/1.1 401 '*) ok "brig.internal answers a call to a tool the policy does not name with a JSON-RPC error, and a token it never minted with 401" ;;
    *) bad "an MCP call over the divert socket -- denied tool: $denied; forged token: $forged" ;;
  esac
else
  # A run that succeeded handed the gateway a divert socket and the guest a
  # token, so neither being empty is a failure, not a skip.
  bad "an MCP run left no divert socket or no token to call with (socket '$mcpsock', token set: $([ -n "$mcptoken" ] && echo yes || echo no))"
fi
env "${mcp_env[@]}" "$WORK/brig" rm --all -y > /dev/null 2>&1
for _ in 1 2 3 4 5 6 7 8 9 10; do
  [ -e "$mcp_state/host/broker/broker.pid" ] || break
  sleep 0.3
done
if [ -z "$mcpsock" ]; then
  bad "rm --all of an MCP sandbox cannot be checked: the run named no divert socket"
elif [ -e "$mcpsock" ]; then
  bad "rm --all left the divert socket of an MCP run ($mcpsock)"
else
  ok "rm --all removes an MCP sandbox and its socket"
fi
# The server's secret is not in the store. The run is refused before boot
# with exit 6, naming the policy and the server, and neither the broker nor
# the runtime is asked. The plan says the same, on its BROKER row.
rm -rf "$mcp_state"; mcp_state="$(mktemp -d "${TMPDIR:-/tmp}/bs.XXXXXX")"
mcp_env=(BRIG_STATE_DIR="$mcp_state" BRIG_HYPERVISOR=hvi BRIG_BROKER_BIN="$WORK/brig-broker-helper"
  BRIG_TEST_SECRETS=claude-credentials)
: > "$STUB_LOG"
env "${mcp_env[@]}" "$WORK/brig-stored" run claude -d > "$WORK/mcp-nosecret.out" 2>&1
rc=$?
[ "$rc" = 6 ] && grep -q 'policy nofire-mcp (mcp nofire) .*missing secret "nofire-mcp-secret"' "$WORK/mcp-nosecret.out" \
  && ok "an MCP run whose secret is not in the store is refused before boot with exit 6, naming the policy and the server" \
  || bad "an MCP run whose secret is not in the store is refused before boot with exit 6 -- got $rc: $(cat "$WORK/mcp-nosecret.out")"
[ -e "$mcp_state/host/broker/broker.pid" ] \
  && bad "an MCP run refused for its secret started the credential broker" \
  || ok "an MCP run refused for its secret starts no credential broker"
grep -q '^argv: run\|^argv: network-gateway --socket' "$STUB_LOG" \
  && bad "the runtime was asked to boot an MCP run refused for its secret" \
  || ok "nothing reached the runtime for an MCP run refused for its secret"
out="$(env "${mcp_env[@]}" "$WORK/brig-stored" plan claude 2>&1)"
printf '%s\n' "$out" | grep -q '^REFUSED .*policy nofire-mcp (mcp nofire)' \
  && printf '%s\n' "$out" | grep -q '^BROKER .*kept on the host: nofire-mcp-secret; not in brig.s secret store: nofire-mcp-secret, so the run is refused' \
  && ok "brig plan refuses an MCP run whose secret is not in the store, and its BROKER row says why" \
  || bad "brig plan refuses an MCP run whose secret is not in the store, and its BROKER row says why -- got: $out"
"$WORK/brig" policy detach nofire-mcp claude-code > /dev/null 2>&1
rm -f "$WORK/policies/nofire-mcp.yaml"
rm -rf "$mcp_state"

# A profile with an agent plugin. The run has the guest install it, with the
# plugin, its repository and its ref as arguments of their own, and the plan
# names all three. A policy that keeps the guest from github.com is refused
# before boot.
mkdir -p "$BRIG_PROFILE_DIR"
cat > "$BRIG_PROFILE_DIR/plugged.yaml" <<'YAML'
name: plugged
binary: x
image: example.com/plugged:1
guestHome: /root
mem: 1024
cpus: 1
plugins:
  - { name: nofire, repo: NOFireAI/skills, ref: v1 }
pluginInstall: "true"
YAML
cat > "$WORK/policies/no-github.yaml" <<'YAML'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: no-github
spec:
  egress:
    default: deny
YAML
plug_state="$(mktemp -d "${TMPDIR:-/tmp}/bs.XXXXXX")"
out="$(BRIG_STATE_DIR="$plug_state" "$WORK/brig" plan plugged 2>&1)"
case "$out" in
  *"nofire from github.com/NOFireAI/skills@v1"*) ok "brig plan names a plugin, its repository and its ref" ;;
  *) bad "brig plan names a plugin, its repository and its ref -- got: $out" ;;
esac
: > "$STUB_LOG"
out="$(BRIG_STATE_DIR="$plug_state" "$WORK/brig" run plugged -d 2>&1)"; rc=$?
if [ "$rc" = 0 ] && grep -qx 'env-plugin:nofire|NOFireAI/skills|v1' "$STUB_LOG"; then
  ok "a run installs the plugins of its profile in the guest"
else
  bad "a run installs the plugins of its profile in the guest (exit $rc) -- got: $out"
fi
BRIG_STATE_DIR="$plug_state" "$WORK/brig" rm --all -y > /dev/null 2>&1
"$WORK/brig" policy attach no-github plugged > /dev/null 2>&1
: > "$STUB_LOG"
out="$(BRIG_STATE_DIR="$plug_state" "$WORK/brig" run plugged -d 2>&1)"; rc=$?
if [ "$rc" != 0 ] && printf '%s' "$out" | grep -qF 'plugin "nofire" needs github.com. Allow it in policy "no-github"' \
  && ! grep -q '^argv: run ' "$STUB_LOG"; then
  ok "a plugin the egress rules keep out is refused before boot"
else
  bad "a plugin the egress rules keep out is refused before boot (exit $rc) -- got: $out"
fi
"$WORK/brig" policy detach no-github plugged > /dev/null 2>&1
rm -f "$WORK/policies/no-github.yaml" "$BRIG_PROFILE_DIR/plugged.yaml"
rm -rf "$plug_state"

# The nofire preset with no credential. A build may supply it, and this one
# supplies none, so the run is refused before boot, naming the secret it
# needs, and nothing reaches the runtime. The plan says the same.
cat > "$WORK/policies/preset-nocred.yaml" <<'YAML'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: preset-nocred
spec:
  mcp:
    - name: nofire
      preset: nofire
      tools:
        allow: [nofire_search_entities]
YAML
"$WORK/brig" policy attach preset-nocred claude-code > /dev/null 2>&1
mcp_state="$(mktemp -d "${TMPDIR:-/tmp}/bs.XXXXXX")"
mcp_env=(BRIG_STATE_DIR="$mcp_state" BRIG_HYPERVISOR=hvi BRIG_BROKER_BIN="$WORK/brig-broker-helper"
  BRIG_TEST_SECRETS=claude-credentials)
preset_refusal='mcp server nofire names no credential, and none was supplied for it; name credential.secretRef'
: > "$STUB_LOG"
env "${mcp_env[@]}" "$WORK/brig-stored" run claude -d > "$WORK/mcp-nocredential.out" 2>&1
rc=$?
[ "$rc" != 0 ] && grep -qF -- "$preset_refusal" "$WORK/mcp-nocredential.out" \
  && ok "brig refuses a preset MCP server with no credential when the build supplies none" \
  || bad "brig refuses a preset MCP server with no credential when the build supplies none -- got $rc: $(cat "$WORK/mcp-nocredential.out")"
grep -q '^argv: run\|^argv: network-gateway --socket' "$STUB_LOG" \
  && bad "the runtime was asked to boot a preset MCP run with no credential" \
  || ok "nothing reached the runtime for a preset MCP run with no credential"
out="$(env "${mcp_env[@]}" "$WORK/brig-stored" plan claude 2>&1)"
printf '%s\n' "$out" | grep -qF -- "$preset_refusal" \
  && ok "brig plan refuses a preset MCP server with no credential in the same words" \
  || bad "brig plan refuses a preset MCP server with no credential in the same words -- got: $out"
"$WORK/brig" policy detach preset-nocred claude-code > /dev/null 2>&1
rm -f "$WORK/policies/preset-nocred.yaml"
rm -rf "$mcp_state"

# A server that allows every tool: check names it and warns, since "*"
# admits tools the author never read. show prints the server as written,
# without the url and inject the preset fills in, so its output loads back
# as the same policy: printed in full, brig would refuse to load it.
cat > "$WORK/policies/nofire-all.yaml" <<'YAML'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: nofire-all
spec:
  mcp:
    - name: nofire
      preset: nofire
      credential:
        secretRef: { name: nofire-mcp-secret }
      tools:
        allow: ["*"]
YAML
"$WORK/brig" policy attach nofire-all claude-code > /dev/null 2>&1
out="$(BRIG_HYPERVISOR=hvi "$WORK/brig" policy check claude-code 2>&1)"; rc=$?
case "$rc:$out" in
  "0:"*"mcp nofire  https://mcp.nofire.ai/mcp  secret nofire-mcp-secret  tools: all (*)"*"warning: mcp nofire allows every tool"*)
    ok "policy check names an MCP server that allows every tool and warns about it" ;;
  *) bad "policy check names an MCP server that allows every tool and warns about it -- got $rc: $out" ;;
esac
"$WORK/brig" policy detach nofire-all claude-code > /dev/null 2>&1
shown="$(mktemp -d "${TMPDIR:-/tmp}/bs.XXXXXX")"
"$WORK/brig" policy show nofire-all > "$shown/nofire-all.yaml" 2>"$WORK/mcp-show.err"; rc=$?
back="$(BRIG_POLICY_DIR="$shown" "$WORK/brig" policy show nofire-all 2>&1)"; backrc=$?
if [ "$rc" != 0 ] || [ "$backrc" != 0 ]; then
  bad "policy show of a preset MCP server loads back -- got $rc then $backrc: $(cat "$WORK/mcp-show.err") $back"
elif grep -q 'url:\|inject:' "$shown/nofire-all.yaml"; then
  bad "policy show printed the url or inject a preset fills in: $(cat "$shown/nofire-all.yaml")"
elif [ "$back" != "$(cat "$shown/nofire-all.yaml")" ]; then
  bad "policy show of a preset MCP server loads back as another policy: $back"
else
  ok "policy show of a preset MCP server loads back as the same policy"
fi
rm -rf "$shown"
rm -f "$WORK/policies/nofire-all.yaml"

# A route with a client certificate. The broker presents inventory-client to
# an upstream that requires one, and the upstream logs its subject. A route
# with the same upstream and no client certificate is refused by that
# upstream, and the broker answers 502. The key stays in the broker's store:
# neither its audit log nor its log holds a PRIVATE KEY block.
cat > "$WORK/policies/inventory-mtls.yaml" <<'YAML'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: inventory-mtls
spec:
  routes:
    - name: inventory
      upstream: https://inventory.internal.example.com
      inject:
        tls:
          clientCertificate: { secretRef: { name: inventory-client } }
          ca: { secretRef: { name: example-root-ca } }
      guest:
        env:
          INVENTORY_URL: "{route.url}"
          INVENTORY_TOKEN: "{session.token}"
      request:
        allow:
          methods: [GET]
          paths: ["/v1/items", "/v1/items/*"]
    - name: inventory-nocert
      upstream: https://inventory.internal.example.com
      credential:
        secretRef: { name: claude-credentials }
        field: claudeAiOauth.accessToken
      inject:
        headers:
          set:
            - { name: Authorization, value: "Bearer {value}" }
        tls:
          ca: { secretRef: { name: example-root-ca } }
      guest:
        env:
          NOCERT_URL: "{route.url}"
          NOCERT_TOKEN: "{session.token}"
      request:
        allow:
          methods: [GET]
          paths: ["/v1/items", "/v1/items/*"]
YAML
"$WORK/brig" policy attach inventory-mtls claude-code > /dev/null 2>&1
mtls_state="$(mktemp -d "${TMPDIR:-/tmp}/bs.XXXXXX")"
mtls_env=(BRIG_STATE_DIR="$mtls_state" BRIG_HYPERVISOR=hvi BRIG_BROKER_BIN="$WORK/brig-broker-helper-mtls"
  BRIG_TEST_SECRETS='claude-credentials inventory-client example-root-ca')
: > "$STUB_LOG"
rm -f "$STUB_STATE".fed.*
env "${mtls_env[@]}" "$WORK/brig-stored" run claude -d > "$WORK/mtls-on.out" 2>&1
mtlsrc=$?
mtlsgw="$(grep '^argv: network-gateway --socket' "$STUB_LOG")"
mtlsaddr="$(printf '%s' "$mtlsgw" | sed -n 's/.*--host brig\.internal=\([0-9.]*\).*/\1/p')"
mtlssock="$(printf '%s' "$mtlsgw" | sed -n "s/.*--divert ${mtlsaddr}:443=\\([^ ]*\\).*/\\1/p")"
mtlsca="$STUB_STATE.fed._brig_ca_brig.pem"
mtlstoken="$(sed -n 's/^env-inventory-token://p' "$STUB_LOG" | head -1)"
mtlsnotoken="$(sed -n 's/^env-nocert-token://p' "$STUB_LOG" | head -1)"
ep_mtls='import socket, ssl, sys
sock, addr, port, ca, token, method, path = sys.argv[1:8]
s = socket.socket(socket.AF_UNIX); s.connect(sock)
s.sendall(("BRIG-DIVERT/1 %s %s 198.18.1.2 40000\n" % (addr, port)).encode())
ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
try:
    t = ctx.wrap_socket(s, server_hostname="brig.internal")
except (ssl.SSLError, OSError) as e:
    print("tls-failed", type(e).__name__); sys.exit(0)
t.sendall(("%s %s HTTP/1.1\r\nHost: brig.internal\r\nAuthorization: Bearer %s\r\n"
           "Connection: close\r\n\r\n" % (method, path, token)).encode())
print(t.recv(64).decode(errors="replace").split("\r\n")[0])'
if [ "$mtlsrc" != 0 ] || [ -z "$mtlssock" ] || [ ! -S "$mtlssock" ] || [ -z "$mtlstoken" ] || [ -z "$mtlsnotoken" ]; then
  bad "a run with a client certificate route did not start: rc $mtlsrc: $(cat "$WORK/mtls-on.out"); gateway: $mtlsgw"
else
  : > "$WORK/helper-upstream.log"
  mtlsown="$(python3 -c "$ep_mtls" "$mtlssock" "$mtlsaddr" 443 "$mtlsca" "$mtlstoken" GET /brig-claude-code/r/inventory/v1/items 2>&1)"
  mtlsown_log="$(cat "$WORK/helper-upstream.log")"
  : > "$WORK/helper-upstream.log"
  mtlsno="$(python3 -c "$ep_mtls" "$mtlssock" "$mtlsaddr" 443 "$mtlsca" "$mtlsnotoken" GET /brig-claude-code/r/inventory-nocert/v1/items 2>&1)"
  mtlsno_log="$(cat "$WORK/helper-upstream.log")"
  case "$mtlsown" in
    "HTTP/1.1 200 "*)
      if printf '%s\n' "$mtlsown_log" | grep '"peer":"inventory-client"' | grep -q '/v1/items'; then
        ok "an endpoint run presents the route's client certificate, and the mTLS upstream sees its subject"
      else
        bad "the mTLS upstream did not log the subject inventory-client: $mtlsown_log"
      fi
      # The route has a certificate and no credential, so the broker sets no
      # header, and the guest's Authorization, which carries the session
      # token, has to be dropped. The log holds each request's headers.
      if [ -z "$mtlstoken" ] || [ -z "$mtlsown_log" ]; then
        bad "no session token or no upstream log for the certificate-only route, so nothing shows the token stayed away"
      elif printf '%s\n' "$mtlsown_log" | grep -qF -e '"Authorization"' -e "$mtlstoken"; then
        bad "the upstream of a certificate-only route got an Authorization or the session token: $mtlsown_log"
      else
        ok "the upstream of a certificate-only route gets no Authorization and no session token"
      fi ;;
    *) bad "an endpoint run presents the route's client certificate, and the mTLS upstream sees its subject -- got: $mtlsown: $mtlsown_log" ;;
  esac
  mtlsaudit="$mtls_state/host/broker/audit.log"
  mtlsblog="$mtls_state/host/broker/broker.log"
  # The audit line of a request is written after its response is sent.
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    grep -s 'route=inventory-nocert' "$mtlsaudit" | grep -q 'status=502' && break
    sleep 0.2
  done
  case "$mtlsno" in
    "HTTP/1.1 502 "*)
      if printf '%s' "$mtlsno_log" | grep -q '/v1/items'; then
        bad "the mTLS upstream logged a request from a route with no client certificate: $mtlsno_log"
      elif ! grep -s 'route=inventory-nocert' "$mtlsaudit" | grep -q 'check=tls\.handshake'; then
        bad "the audit line of the route with no client certificate does not carry check=tls.handshake -- $(grep -s 'route=inventory-nocert' "$mtlsaudit")"
      else
        ok "a route with no client certificate is refused by the mTLS upstream with 502 and check=tls.handshake"
      fi ;;
    *) bad "a route with no client certificate is refused by the mTLS upstream with 502 -- got: $mtlsno: $mtlsno_log" ;;
  esac
  # What the runtime was fed holds nothing of the client certificate secret:
  # no private key, and no mention of the secret. The CA the guest is handed
  # is fed, so an empty listing would mean the capture is broken, and not
  # that the key stayed on the host.
  mtlsfed_bad=""
  mtlsfed_n=0
  for mtlsfed in "$STUB_STATE".fed.*; do
    [ -e "$mtlsfed" ] || continue
    mtlsfed_n=$((mtlsfed_n + 1))
    if grep -qs -e 'PRIVATE KEY' -e 'inventory-client' -e 'example-root-ca' "$mtlsfed"; then
      mtlsfed_bad="$mtlsfed_bad ${mtlsfed##*/}"
    fi
  done
  if [ ! -s "$mtlsca" ] || [ "$mtlsfed_n" = 0 ]; then
    bad "the runtime was fed no files in the client certificate run, so nothing shows the key stayed on the host"
  elif [ -n "$mtlsfed_bad" ]; then
    bad "the runtime was fed the client certificate secret:$mtlsfed_bad"
  else
    ok "the runtime is fed nothing of the client certificate secret"
  fi
  if grep -qs 'PRIVATE KEY' "$mtlsaudit" "$mtlsblog"; then
    bad "the client key reached the broker's audit or log"
  elif ! grep 'inventory' "$mtlsaudit" 2>/dev/null | grep -q 'cert=sha256:'; then
    bad "the broker's audit has no line for route inventory carrying cert=sha256: -- $(cat "$mtlsaudit" 2>&1)"
  else
    ok "the client key never reaches the broker's audit or log"
  fi
fi
env "${mtls_env[@]}" "$WORK/brig" rm --all -y > /dev/null 2>&1
for _ in 1 2 3 4 5 6 7 8 9 10; do
  [ -e "$mtls_state/host/broker/broker.pid" ] || break
  sleep 0.3
done
"$WORK/brig" policy detach inventory-mtls claude-code > /dev/null 2>&1
rm -f "$WORK/policies/inventory-mtls.yaml"
rm -rf "$mtls_state"

# Whatever a failed case above left behind outlives this script otherwise.
pkill -f "$BRIG_GATEWAY_DIR/" > /dev/null 2>&1
export BRIG_POLICY_DIR="$WORK/no-policies"
fi

# A posture brig does not know must stop the run rather than pick one.
out="$(BRIG_NETWORK=airgapped "$WORK/brig" info claude 2>&1)"; rc=$?
[ "$rc" != 0 ] && ok "an unknown BRIG_NETWORK refuses the run" \
  || bad "an unknown BRIG_NETWORK started anyway: $out"
"$WORK/brig" rm --all -y > /dev/null 2>&1

echo "== denylist =="
: > "$STUB_LOG"
out="$(ANTHROPIC_API_KEY=sk-metered BRIG_FORWARD_ENV='ANTHROPIC_API_KEY GH_TOKEN' \
  GH_TOKEN=gh-secret "$WORK/brig" info claude 2>&1)"
case "$out" in
  *ANTHROPIC_API_KEY*denylist*) ok "the metered key is refused, and says why" ;;
  *) bad "the metered key is refused -- got: $out" ;;
esac
case "$out" in
  *"forwarding to guest:"*GH_TOKEN*) ok "env reports forwarded names" ;;
  *) bad "env reports forwarded names -- got: $out" ;;
esac
case "$out" in
  *sk-metered*|*gh-secret*) bad "env printed a credential VALUE" ;;
  *) ok "env prints names, never values" ;;
esac

echo "== only declared names reach the guest =="
# The case above reads what info reports. These read what a real run hands
# the runtime. hull puts into the guest exactly the names given to it as
# `--env`, so the run and exec lines are the guest's environment. The stub
# itself inherits brig's whole environment, so no case asks the stub for these
# variables: a value the stub can see proves nothing about the guest.
#
# SNEAKY_SECRET stands for any ambient variable no profile declared. GH_TOKEN
# is the name claude-code declares. The first run is a plain `brig run`, with
# no BRIG_FORWARD_ENV and no hatch, because that is the path every run takes.
# env -u keeps a developer's own shell from turning either run into a
# different case. The per-agent spelling outranks the global one, so a
# BRIG_CLAUDE_CODE_FORWARD_ENV left in the shell replaces the list the second
# run sets, and the denylist is never asked about the key. BRIG_ENV_ARGV has
# only the global spelling.
unset_knobs=(-u BRIG_FORWARD_ENV -u BRIG_CLAUDE_CODE_FORWARD_ENV -u BRIG_ENV_ARGV
  -u BRIG_ALLOW_DENIED -u BRIG_CLAUDE_CODE_ALLOW_DENIED)
"$WORK/brig" rm --all -y > /dev/null 2>&1
: > "$STUB_LOG"
env "${unset_knobs[@]}" SNEAKY_SECRET=sk-ambient \
  GH_TOKEN=gh-secret CLAUDE_CODE_OAUTH_TOKEN=env-token-secret \
  "$WORK/brig" run claude -p hi > "$WORK/declared.out" 2> "$WORK/declared.err"
rc=$?
runline="$(grep '^argv: run ' "$STUB_LOG")"
execline="$(grep '^argv: exec ' "$STUB_LOG" | grep -- '-- claude -p hi')"
# Every negative below passes on an empty log, so first prove the run reached
# the runtime and the agent.
if [ "$rc" = 0 ] && [ -n "$runline" ] && [ -n "$execline" ]; then
  ok "a plain run with an ambient variable boots and execs the agent"
else
  bad "a plain run with an ambient variable boots -- got $rc: $(cat "$WORK/declared.err")"
fi
grep -q 'SNEAKY_SECRET\|sk-ambient' "$STUB_LOG" \
  && bad "an undeclared ambient variable reached the runtime: $(grep 'SNEAKY_SECRET\|sk-ambient' "$STUB_LOG")" \
  || ok "an undeclared ambient variable and its value reach no runtime argv or env line"
case "$runline" in
  *"--env GH_TOKEN"*) ok "the declared credential name reaches the guest" ;;
  *) bad "the declared credential name reaches the guest -- got: $runline" ;;
esac

# ANTHROPIC_API_KEY is on claude-code's denylist, and naming it in
# BRIG_FORWARD_ENV is the accident the denylist is for: a metered key swept in
# from the shell, outranking the subscription credential. BRIG_ENV_ARGV=1 is
# what gives the value check its teeth. With the hatch off no credential value
# goes on argv at all, so a denylist that let the key through still left
# sk-metered off the command line. With it on, a key that got past the
# denylist lands in argv as NAME=value.
"$WORK/brig" rm --all -y > /dev/null 2>&1
: > "$STUB_LOG"
env "${unset_knobs[@]}" SNEAKY_SECRET=sk-ambient ANTHROPIC_API_KEY=sk-metered \
  BRIG_FORWARD_ENV=ANTHROPIC_API_KEY BRIG_ENV_ARGV=1 GH_TOKEN=gh-secret \
  CLAUDE_CODE_OAUTH_TOKEN=env-token-secret \
  "$WORK/brig" run claude -p hi > "$WORK/declared.out" 2> "$WORK/declared.err"
rc=$?
runline="$(grep '^argv: run ' "$STUB_LOG")"
execline="$(grep '^argv: exec ' "$STUB_LOG" | grep -- '-- claude -p hi')"
if [ "$rc" = 0 ] && [ -n "$runline" ] && [ -n "$execline" ]; then
  ok "a run with a denied key in BRIG_FORWARD_ENV boots and execs the agent"
else
  bad "a run with a denied key in BRIG_FORWARD_ENV boots -- got $rc: $(cat "$WORK/declared.err")"
fi
# The two negatives after these pass on a run that never asked for the key or
# never had the hatch on, so prove the denylist refused the key and the hatch
# put a value on argv.
grep -q 'not forwarding ANTHROPIC_API_KEY: it is on the' "$WORK/declared.err" \
  && ok "the denylist refused the key this run asked for" \
  || bad "the denylist refused the key this run asked for -- got: $(cat "$WORK/declared.err")"
grep '^argv:' "$STUB_LOG" | grep -q 'GH_TOKEN=gh-secret' \
  && ok "the hatch put the declared value on argv, so the value check has teeth" \
  || bad "the hatch put the declared value on argv -- got: run=$runline exec=$execline"
grep -q 'SNEAKY_SECRET\|sk-ambient' "$STUB_LOG" \
  && bad "an undeclared ambient variable reached the runtime under an override: $(grep 'SNEAKY_SECRET\|sk-ambient' "$STUB_LOG")" \
  || ok "an undeclared ambient variable stays out under an override too"
case "$runline $execline" in
  *"--env ANTHROPIC_API_KEY"*) bad "a denied key reached the guest env line -- got: run=$runline exec=$execline" ;;
  *) ok "a denied key never reaches the guest env line of a run" ;;
esac
grep '^argv:' "$STUB_LOG" | grep -q 'sk-metered' \
  && bad "a denied key's value reached argv under BRIG_ENV_ARGV=1" \
  || ok "a denied key's value never reaches argv, even under BRIG_ENV_ARGV=1"
# The hatch put gh-secret on this run's argv. Emptying the log keeps a later
# case that greps it for credential values from tripping on that.
: > "$STUB_LOG"
"$WORK/brig" rm --all -y > /dev/null 2>&1

echo "== unresolved reference =="
out="$(GH_TOKEN='op://vault/item/field' "$WORK/brig" info claude 2>&1)"
case "$out" in
  *"unresolved secret reference"*) ok "a secret-manager reference is not forwarded" ;;
  *) bad "a secret-manager reference is not forwarded -- got: $out" ;;
esac

echo "== removed settings =="
# BRIG_CREDENTIALS_CMD named a command brig ran on every boot to read the host
# credential. It is removed, and a run that still sets it fails here rather
# than booting a sandbox without the login its user believes they configured --
# a failure that would otherwise surface as the guest asking them to log in.
out="$(BRIG_CREDENTIALS_CMD='printf {}' "$WORK/brig" info claude 2>&1)"; rc=$?
[ "$rc" != 0 ] && ok "a run still setting BRIG_CREDENTIALS_CMD fails" \
  || bad "a run still setting BRIG_CREDENTIALS_CMD started anyway"
case "$out" in
  *"brig secret import claude-code <name> --from-command"*)
    ok "the failure names the import that replaces it" ;;
  *) bad "the failure names the import that replaces it -- got: $out" ;;
esac

echo "== info =="
# The full report: the envelope, then everything env used to print.
"$WORK/brig" info claude > "$WORK/info.out" 2> "$WORK/info.err"
grep -q '^SANDBOX .*brig-claude-code' "$WORK/info.out" \
  && ok "info prints the envelope" || bad "info prints the envelope: $(cat "$WORK/info.out")"
grep -q 'forwarding' "$WORK/info.out" \
  && ok "info prints the full report too" || bad "info prints the full report: $(cat "$WORK/info.out")"
grep -q 'is now `brig info`' "$WORK/info.err" \
  && bad "info printed a deprecation line about itself" || ok "info is not deprecated"

# info is the preview of what a run is about to trust, so the envelope it shows
# has to be the envelope the run prints. Compare the rows themselves rather than
# one grep each: a row that drifts between the preview and the run makes the
# preview a claim about a boundary nobody is going to use.
"$WORK/brig" --verbose run claude -d > "$WORK/runenv.out" 2>&1
"$WORK/brig" rm --all -y > /dev/null 2>&1
envelope_rows() { grep -E '^(SESSION|PROFILE|SANDBOX|ISOLATION|WORKSPACE|IMAGE|VERIFY|CREDENTIALS) ' "$1"; }
envelope_rows "$WORK/info.out" > "$WORK/rows.info"
envelope_rows "$WORK/runenv.out" > "$WORK/rows.run"
[ -s "$WORK/rows.info" ] \
  && ok "the info envelope has rows to compare" \
  || bad "the info envelope has rows to compare: $(cat "$WORK/info.out")"
if diff -q "$WORK/rows.info" "$WORK/rows.run" > /dev/null 2>&1; then
  ok "info shows the same envelope the run prints"
else
  bad "info and run disagree about the envelope:
$(diff "$WORK/rows.info" "$WORK/rows.run")"
fi

echo "== plan =="
# The permission view, read without opening a secret. It boots nothing, so the
# stub sees no run and no exec, and the values in the shell appear nowhere.
: > "$STUB_LOG"
out="$(CLAUDE_CODE_OAUTH_TOKEN=env-token-secret GH_TOKEN=gh-secret \
  "$WORK/brig" plan claude 2>&1)"; rc=$?
[ "$rc" = 0 ] && ok "plan exits 0" || bad "plan exits 0 -- got $rc: $out"
case "$out" in
  *"GH_TOKEN (env) from the environment"*) ok "plan names a credential and its delivery" ;;
  *) bad "plan names a credential and its delivery -- got: $out" ;;
esac
case "$out" in
  *env-token-secret*|*gh-secret*) bad "plan printed a credential VALUE" ;;
  *) ok "plan prints names, never values" ;;
esac
grep -Eq '^argv: (run|exec) ' "$STUB_LOG" \
  && bad "plan booted or entered a sandbox: $(cat "$STUB_LOG")" \
  || ok "plan boots nothing"
d1="$("$WORK/brig" --json plan claude 2>/dev/null | grep '"digest"')"
d2="$("$WORK/brig" plan claude --json 2>/dev/null | grep '"digest"')"
[ -n "$d1" ] && [ "$d1" = "$d2" ] \
  && ok "the plan digest is stable" || bad "the plan digest is stable -- got '$d1' and '$d2'"
d3="$("$WORK/brig" --json plan claude --mem 1234 2>/dev/null | grep '"digest"')"
[ -n "$d3" ] && [ "$d3" != "$d1" ] \
  && ok "the plan digest moves with the limits" || bad "the plan digest moves with the limits -- got '$d3'"
# A run brig refuses: the ubuntu profile asks for a network of its own, and vz
# cannot give one. BRIG_NETWORK is unset for these two, because this script
# exports shared, and shared is the way past the refusal. The plan says the
# run is refused and still exits 0, and the run then refuses with the same
# sentence and boots nothing.
: > "$STUB_LOG"
out="$(env -u BRIG_NETWORK BRIG_HYPERVISOR=vz "$WORK/brig" --json plan ubuntu 2>&1)"; rc=$?
[ "$rc" = 0 ] && ok "plan of a refused run exits 0" || bad "plan of a refused run exits 0 -- got $rc: $out"
case "$out" in
  *'"refused"'*'"reason": "the ubuntu profile sets network: isolated, and the vz backend cannot'*)
    ok "plan says the run is refused" ;;
  *) bad "plan says the run is refused -- got: $out" ;;
esac
out="$(env -u BRIG_NETWORK BRIG_HYPERVISOR=vz "$WORK/brig" run ubuntu -d 2>&1)"; rc=$?
case "$rc:$out" in
  0:*) bad "the run the plan called refused was not refused -- got: $out" ;;
  *"the ubuntu profile sets network: isolated, and the vz backend cannot"*)
    ok "the run refuses what the plan said it would" ;;
  *) bad "the run refuses what the plan said it would -- got $rc: $out" ;;
esac
grep -Eq '^argv: run ' "$STUB_LOG" \
  && bad "a refused run booted: $(cat "$STUB_LOG")" || ok "the refused run boots nothing"

echo "== host name =="
# The stub hull reports no run.hostname unless STUB_HULL_HOSTNAME is set, as an
# older hull does, and such a hull refuses --hostname as an unknown flag.
: > "$STUB_LOG"
"$WORK/brig" run claude@no-report -d < /dev/null > /dev/null 2>&1
grep -q '^argv: run .*--name brig-claude-code-no-report' "$STUB_LOG" \
  || bad "the run against a hull with no run.hostname report did not reach the stub"
grep '^argv: run ' "$STUB_LOG" | grep -q -- '--hostname' \
  && bad "a hull with no run.hostname report was handed --hostname" \
  || ok "a hull with no run.hostname report is not handed --hostname"
"$WORK/brig" rm claude@no-report < /dev/null > /dev/null 2>&1

echo "== named session =="
: > "$STUB_LOG"
STUB_HULL_HOSTNAME=1 "$WORK/brig" run claude@my-big-refactor -p hi > /dev/null 2>&1
grep -q -- "--shared-dir $WS-my-big-refactor:$GUEST_HOME" "$STUB_LOG" \
  && ok "a named session gets its own workspace" || bad "named session gets its own workspace"
grep -q -- '--name brig-claude-code-my-big-refactor' "$STUB_LOG" \
  && ok "a named session gets its own sandbox" || bad "named session gets its own sandbox"
grep -Eq -- '--hostname claude-code-my-big-refactor-[0-9a-f]{8}( |$)' "$STUB_LOG" \
  && ok "a named session gets its own host name" || bad "named session gets its own host name"
grep -q -- "-- claude --name my-big-refactor -p hi" "$STUB_LOG" \
  && ok "the label reaches the agent" || bad "the label reaches the agent"

echo "== session collision =="
# Two names whose slugs land on one sandbox must not share it: brig used to drop
# the second into the first's home with its own credentials and only warn. Now
# the second is refused. See issue #26.
#
# A label is already its own slug, so since v0.5.0 removed --name no line
# typed today can collide. A claim an older release wrote under a raw name
# still can, and it is refused the same way.
"$WORK/brig" rm --all -y > /dev/null 2>&1
rm -f "$BRIG_STATE_DIR/slug-claims.json" "$BRIG_STATE_DIR/sessions.json"
printf '{"brig-claude-code-acme-corp-prod": "Acme Corp Prod"}' > "$BRIG_STATE_DIR/slug-claims.json"
out="$("$WORK/brig" run claude@acme-corp-prod -d 2>&1)"; rc=$?
[ "$rc" != 0 ] && ok "a session colliding with an older claim is refused" \
  || bad "a session colliding with an older claim started anyway -- got rc $rc"
case "$out" in
  *"Acme Corp Prod"*) ok "the refusal names the session already holding the sandbox" ;;
  *) bad "the refusal names the other session -- got: $out" ;;
esac
# A label with no older claim against it is the ordinary run, and running it
# again is the repeat run, not a collision.
"$WORK/brig" run claude@acme-corp-dev -d > /dev/null 2>&1 \
  && "$WORK/brig" run claude@acme-corp-dev -d > /dev/null 2>&1 \
  && ok "the owning name runs again without complaint" \
  || bad "the owning name was refused its own sandbox"

# The claims an older release wrote under sessions.json are carried across to
# slug-claims.json rather than dropped: the two files have the same shape, so
# there is nothing to guess, and dropping them would leave the refusal off
# until every session had run again. Unlike the session index, whose keys
# cannot be read back into a ref at all.
"$WORK/brig" rm --all -y > /dev/null 2>&1
rm -f "$BRIG_STATE_DIR/slug-claims.json" "$BRIG_STATE_DIR/sessions.json"
printf '{"brig-claude-code-acme-corp-prod": "Acme Corp Prod"}' > "$BRIG_STATE_DIR/sessions.json"
out="$("$WORK/brig" run claude@acme-corp-prod -d 2>&1)"
case "$out" in
  *"Acme Corp Prod"*) ok "a claim written under the old file name still refuses" ;;
  *) bad "the old claim was dropped -- got: $out" ;;
esac
grep -q 'acme-corp-prod' "$BRIG_STATE_DIR/slug-claims.json" \
  && ok "the old claims are carried over to slug-claims.json" \
  || bad "the old claims are not in slug-claims.json"

# An unnamed run carries them across too. It claims nothing itself, so it could
# have skipped the claim index entirely -- and then the rememberSession later in
# that same boot would have replaced the file the claims were still sitting in,
# which makes a plain `brig run claude` the one command that silently destroys
# them.
"$WORK/brig" rm --all -y > /dev/null 2>&1
rm -f "$BRIG_STATE_DIR/slug-claims.json" "$BRIG_STATE_DIR/sessions.json"
printf '{"brig-claude-code-acme-corp-prod": "Acme Corp Prod"}' > "$BRIG_STATE_DIR/sessions.json"
"$WORK/brig" run claude -d > /dev/null 2>&1
grep -q 'acme-corp-prod' "$BRIG_STATE_DIR/slug-claims.json" \
  && ok "an unnamed run carries the old claims across" \
  || bad "an unnamed run dropped the old claims"

# And claims nothing of its own, which is the other half of that pair: every
# unnamed run of a profile is meant to be the one session, so there is no name
# for a later one to collide with and nothing to write down.
"$WORK/brig" rm --all -y > /dev/null 2>&1
rm -f "$BRIG_STATE_DIR/slug-claims.json" "$BRIG_STATE_DIR/sessions.json"
"$WORK/brig" run claude -d > /dev/null 2>&1
[ -e "$BRIG_STATE_DIR/slug-claims.json" ] \
  && bad "an unnamed run claimed a sandbox -- got: $(cat "$BRIG_STATE_DIR/slug-claims.json")" \
  || ok "an unnamed run claims nothing"

# The guard on all of that: a current sessions.json holds session entries,
# whose values are objects rather than the claims' strings, so it cannot be
# read as claims. Mistaking one for the other deletes the file, and every
# session in it loses its home.
"$WORK/brig" rm --all -y > /dev/null 2>&1
rm -f "$BRIG_STATE_DIR/slug-claims.json" "$BRIG_STATE_DIR/sessions.json"
"$WORK/brig" run claude@rc23guard -d > /dev/null 2>&1
if [ -s "$BRIG_STATE_DIR/sessions.json" ]; then
  cp "$BRIG_STATE_DIR/sessions.json" "$WORK/sessions.before"
  # Cleared after the session exists, not before: a named run claims its own
  # slug, so the file it writes is the very thing that would stop the migration
  # from being attempted. Absent is the condition the migration waits for.
  rm -f "$BRIG_STATE_DIR/slug-claims.json"
  # rm of some other session is the instrument: it reads the claim index, which
  # is where the migration lives, and writes neither index -- so anything that
  # changes below changed because the migration fired.
  "$WORK/brig" rm claude@rc23other > /dev/null 2>&1
  cmp -s "$WORK/sessions.before" "$BRIG_STATE_DIR/sessions.json" \
    && ok "a current session index is not mistaken for claims" \
    || bad "the session index was rewritten by a migration that must not fire"
  [ -e "$BRIG_STATE_DIR/slug-claims.json" ] \
    && bad "claims were invented out of session entries -- got: $(tr -d '\n' < "$BRIG_STATE_DIR/slug-claims.json")" \
    || ok "no claims are invented out of session entries"
else
  bad "no session index to guard: $(cat "$BRIG_STATE_DIR/sessions.json" 2>&1)"
fi
"$WORK/brig" rm --all -y > /dev/null 2>&1

echo "== the slug migration =="
# A session name longer than ten characters used to be cut to that, so it had a
# shorter sandbox and a shorter home than it gets now. Both come off the slug on
# every run, so such a session boots a new pair and the old one is orphaned: the
# work in the old workspace is on the host and is still there, state inside the
# old guest is not. Say so, and name both directories so the old one can be
# moved or deleted.
"$WORK/brig" rm --all -y > /dev/null 2>&1
mkdir -p "$WS-refactorin"
"$WORK/brig" run claude@refactoring -d > /dev/null 2> "$WORK/moved.err"
grep -q -- "nothing reads the old ones now: $WS-refactorin (brig-claude-code-refactorin)" "$WORK/moved.err" \
  && ok "the migration notice names the home that was left behind" \
  || bad "the notice does not name the old home -- got: $(cat "$WORK/moved.err")"
grep -q -- "its new home and sandbox: $WS-refactoring (brig-claude-code-refactoring)" "$WORK/moved.err" \
  && ok "the migration notice names the home in use now" \
  || bad "the notice does not name the new home -- got: $(cat "$WORK/moved.err")"

# Nothing orphaned, nothing said. This name slugs differently than it used to,
# but no directory was ever created under the old slug, so there is nothing for
# the reader to move -- and a notice that reaches people it does not apply to is
# one they learn to skip.
"$WORK/brig" rm --all -y > /dev/null 2>&1
rm -rf "$WS-benchmarkin"
"$WORK/brig" run claude@benchmarking -d > /dev/null 2> "$WORK/fresh.err"
grep -q 'used to be shortened' "$WORK/fresh.err" \
  && bad "a session with nothing orphaned was warned -- got: $(cat "$WORK/fresh.err")" \
  || ok "a session with nothing orphaned is not warned"

# And a name the old budget left alone slugs exactly as it always did, so its
# directory being there means nothing. Ten characters is the boundary, and this
# is on the silent side of it.
"$WORK/brig" rm --all -y > /dev/null 2>&1
mkdir -p "$WS-exactlyten"
"$WORK/brig" run claude@exactlyten -d > /dev/null 2> "$WORK/short.err"
grep -q 'used to be shortened' "$WORK/short.err" \
  && bad "a name that was never cut was warned -- got: $(cat "$WORK/short.err")" \
  || ok "a name the old budget left alone is not warned"

# The ref form refused any label over ten characters. A long one is a sandbox
# and a directory of its own now, and is refused only for what is in it.
"$WORK/brig" rm --all -y > /dev/null 2>&1
: > "$STUB_LOG"
"$WORK/brig" run 'claude@a-long-refactor-label' -d > /dev/null 2>&1
grep -q -- '--name brig-claude-code-a-long-refactor-label' "$STUB_LOG" \
  && ok "a long label gets a sandbox of its own" \
  || bad "a long label did not reach the sandbox name"
out="$("$WORK/brig" run 'claude@A-Long-Refactor-Label' -d 2>&1)"
case "$out" in
  *a-long-refactor-label*) ok "a long label brig would rewrite is still refused" ;;
  *) bad "a long label brig would rewrite was not refused -- got: $out" ;;
esac
"$WORK/brig" rm --all -y > /dev/null 2>&1

echo "== stop =="
: > "$STUB_LOG"
"$WORK/brig" stop claude > /dev/null 2>&1
grep -q '^argv: stop brig-claude-code' "$STUB_LOG" \
  && ok "stop stops the sandbox" || bad "stop stops the sandbox"
# Stopping must not resolve credentials: on a real host that raises a
# keychain prompt for a command that needs none.
grep -q 'CLAUDE_CODE_OAUTH_TOKEN' "$STUB_LOG" \
  && bad "stop resolved credentials" || ok "stop resolves no credentials"

echo "== logs =="
# brig hands the runtime the log request built from the ref: the sandbox name
# the ref resolves to, and the flags the line carried. The stub logs its argv
# like every other verb, so this asserts what reached the runtime. --tail -1 is
# the default brig passes, which both runtimes read as "all".
#
# A sandbox has to exist for there to be a log to read: logs asks the runtime's
# list first and is a not-found otherwise, which the case below the lifecycle
# section pins. The stop above left none, so boot one here.
"$WORK/brig" run claude -d > /dev/null 2>&1
: > "$STUB_LOG"
"$WORK/brig" logs claude > /dev/null 2>&1
grep -q '^argv: logs --tail -1 brig-claude-code' "$STUB_LOG" \
  && ok "logs streams the sandbox log through the runtime" \
  || bad "logs streams the sandbox log -- got: $(grep '^argv:' "$STUB_LOG")"
: > "$STUB_LOG"
"$WORK/brig" logs claude --follow > /dev/null 2>&1
grep -q '^argv: logs --follow --tail -1 brig-claude-code' "$STUB_LOG" \
  && ok "logs --follow passes --follow to the runtime" \
  || bad "logs --follow passes --follow -- got: $(grep '^argv:' "$STUB_LOG")"

echo "== report =="
# brig report writes one file, says where, and ends by telling the reader to
# check it before posting. It goes on public issues, so a credential planted in
# the console must not reach it. It only observes: the sandbox the logs case
# booted is neither run, stopped nor removed.
: > "$STUB_LOG"
out="$(STUB_CONSOLE='export KEY=sk-ant-api03-SMOKEPLANTED0123456789' \
  "$WORK/brig" report claude -o "$WORK/report.txt" 2>/dev/null)"; rc=$?
[ "$rc" = 0 ] && ok "report exits 0 once the file is written" \
  || bad "report exited $rc: $out"
grep -q '^## Verdict' "$WORK/report.txt" 2>/dev/null \
  && ok "the report opens with its verdict" || bad "the report has no verdict section"
grep -q 'SMOKEPLANTED' "$WORK/report.txt" 2>/dev/null \
  && bad "a planted credential reached the report" \
  || ok "a planted credential does not reach the report"
grep -q 'masked: ' "$WORK/report.txt" 2>/dev/null \
  && ok "the planted credential is shown masked" || bad "the report shows no mask"
case "$out" in
  *"Read the file before you post it."*) ok "report ends by asking the reader to check the file" ;;
  *) bad "report does not ask the reader to check the file -- got: $out" ;;
esac
grep -Eq '^argv: (run|stop|rm) ' "$STUB_LOG" \
  && bad "report changed the sandbox: $(grep -E '^argv: (run|stop|rm) ' "$STUB_LOG")" \
  || ok "report only observes the sandbox"
# The report never writes over a file: a second run to the same -o fails and
# leaves the first report as it was.
sum_before="$(cksum < "$WORK/report.txt")"
"$WORK/brig" report claude -o "$WORK/report.txt" >/dev/null 2>&1 \
  && bad "report wrote over an existing file" \
  || ok "report refuses a file that is already there"
[ "$(cksum < "$WORK/report.txt")" = "$sum_before" ] \
  && ok "the existing report is unchanged" || bad "the existing report changed"

echo "== lifecycle verbs =="
: > "$STUB_LOG"
out="$("$WORK/brig" --verbose run claude -d 2>"$WORK/detach.err")"
[ "$out" = brig-claude-code ] && ok "run -d prints the sandbox name" \
  || bad "run -d prints the sandbox name -- got '$out'"
# The envelope is on stderr, so the scriptable name on stdout stays clean.
grep -q '^SANDBOX .*brig-claude-code' "$WORK/detach.err" \
  && ok "run -d prints the execution envelope" \
  || bad "run -d prints the execution envelope: $(cat "$WORK/detach.err")"
grep -q -- '-- claude' "$STUB_LOG" \
  && bad "run -d started the agent" || ok "run -d starts the sandbox, not the agent"

# sh attaches to a sandbox whose envelope the user already saw, so it does not
# repeat it. The sandbox started just above is still running.
"$WORK/brig" sh claude -- true > /dev/null 2>"$WORK/sh.err"
grep -q '^SANDBOX ' "$WORK/sh.err" \
  && bad "sh printed the envelope" || ok "sh does not print the envelope"

listing="$("$WORK/brig" ls 2>/dev/null)"
case "$listing" in
  *brig-claude-code*running*) ok "ls shows a running sandbox" ;;
  *) bad "ls shows a running sandbox -- got: $listing" ;;
esac
case "$listing" in
  *"$WS"*) ok "ls names the workspace" ;;
  *) bad "ls names the workspace -- got: $listing" ;;
esac

# The listing leads with the ref, which is the identifier every other verb
# takes. The sandbox's own name is not one, and printing only that is the fault
# this was filed as: a reader who copied what they saw got "unknown profile".
case "$listing" in
  REF*SANDBOX*STATE*WORKSPACE*) ok "ls heads the listing with the ref" ;;
  *) bad "ls heads the listing with the ref -- got: $listing" ;;
esac
"$WORK/brig" ls -q > "$WORK/refs.out" 2>&1
[ "$(cat "$WORK/refs.out")" = claude-code ] \
  && ok "ls -q prints the ref and nothing else" \
  || bad "ls -q prints the ref and nothing else -- got: $(cat "$WORK/refs.out")"

# `brig --json ls` is the machine-readable listing: it parses, and it carries
# the SandboxList kind of the shared JSON envelope. The global position is the
# one the help text teaches, so it is the one the smoke asserts.
"$WORK/brig" --json ls > "$WORK/ls.json" 2>/dev/null
if command -v python3 >/dev/null 2>&1; then
  python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$WORK/ls.json" 2>/dev/null \
    && ok "brig --json ls is valid JSON" \
    || bad "brig --json ls is not valid JSON -- got: $(cat "$WORK/ls.json")"
fi
case "$(cat "$WORK/ls.json")" in
  *'"kind": "SandboxList"'*) ok "brig --json ls carries kind SandboxList" ;;
  *) bad "brig --json ls carries kind SandboxList -- got: $(cat "$WORK/ls.json")" ;;
esac

# The round trip, against the real binary: every ref the listing prints is a
# word every verb takes.
#
# "Takes" is the absence of a refusal rather than a successful run, and the exit
# codes are what say which: 2 is a usage error and 3 is a name that resolves to
# nothing, so those two are brig declining the operand. Anything else is the verb
# having gone on to do its work, which the cases around this one assert. Read
# that way the loop does not depend on the host's credentials, which is what
# makes it a check about the grammar.
takes_ref() {
  local what="$1"; shift
  "$WORK/brig" "$@" > "$WORK/rt.out" 2>&1
  local rc=$?
  case "$rc" in
    2|3) bad "$what refused a ref that ls -q printed -- rc $rc: $(cat "$WORK/rt.out")" ;;
    *)   ok "$what takes a ref that ls -q printed" ;;
  esac
}
while read -r ref; do
  takes_ref "brig run"   run "$ref" -d
  takes_ref "brig sh"    sh "$ref" -- true
  takes_ref "brig info"  info "$ref"
  takes_ref "brig logs"  logs "$ref"
  takes_ref "brig stop"  stop "$ref"
  takes_ref "brig rm"    rm "$ref"
  # And the verbless form, which is taught nowhere and accepted anyway. Last,
  # because it is what puts the sandbox back for the cases below.
  takes_ref "brig <ref>" "$ref" -d
done < "$WORK/refs.out"

# A stopped sandbox still holds its name, which is the thing worth seeing.
"$WORK/brig" stop claude > /dev/null 2>&1
listing="$("$WORK/brig" ls 2>/dev/null)"
case "$listing" in
  *brig-claude-code*stopped*) ok "ls shows a stopped sandbox too" ;;
  *) bad "ls shows a stopped sandbox too -- got: $listing" ;;
esac

: > "$STUB_LOG"
out="$("$WORK/brig" rm claude 2>&1)"
grep -q '^argv: rm brig-claude-code' "$STUB_LOG" \
  && ok "rm removes the sandbox" || bad "rm removes the sandbox"
[ -d "$WS" ] && ok "rm leaves the workspace alone" || bad "rm deleted the workspace"
case "$out" in
  *"guest home $WS stays on the host"*) ok "rm says where the workspace still is" ;;
  *) bad "rm says where the workspace still is -- got: $out" ;;
esac

# A sandbox for `rm --all` to remove.
"$WORK/brig" run claude -d > /dev/null 2>&1

: > "$STUB_LOG"
"$WORK/brig" rm --all -y > /dev/null 2>&1
grep -q '^argv: rm brig-claude-code' "$STUB_LOG" \
  && ok "rm --all removes brig sandboxes" || bad "rm --all removes brig sandboxes"

echo "== ephemeral guest home =="
# Every other case runs with BRIG_WORKSPACE set. With it unset, brig creates the
# guest home under its state directory, says so once, and rm deletes it. HOME
# is scratch too: an older release's ~/brig/claude-code on the machine running
# this would otherwise be picked up as the session's home.
EPH="$BRIG_STATE_DIR/homes/brig-claude-code"
mkdir -p "$WORK/home"
out="$(env -u BRIG_WORKSPACE HOME="$WORK/home" "$WORK/brig" run claude -d 2>&1)"
case "$out" in
  *"the guest home of claude-code is temporary"*) ok "a run with no --home says its home is ephemeral" ;;
  *) bad "a run with no --home says its home is ephemeral -- got: $out" ;;
esac
[ -d "$EPH" ] && ok "a run with no --home creates its home under the state dir" \
  || bad "a run with no --home creates its home under the state dir"
out="$(env -u BRIG_WORKSPACE HOME="$WORK/home" "$WORK/brig" rm claude 2>&1)"
case "$out" in
  *"removed claude and its guest home $EPH"*) ok "rm names the ephemeral home it deleted" ;;
  *) bad "rm names the ephemeral home it deleted -- got: $out" ;;
esac
[ ! -e "$EPH" ] && ok "rm deletes the ephemeral home" || bad "rm left the ephemeral home at $EPH"
[ -d "$WS" ] && ok "rm leaves a named workspace alone" || bad "rm deleted the named workspace"

# A first boot that fails records no session, so rm finds nothing to remove.
# The home brig created for it goes with the failure. A --home it created stays.
env -u BRIG_WORKSPACE HOME="$WORK/home" STUB_RUN_FAIL=1 \
  "$WORK/brig" run claude -d > "$WORK/failboot.out" 2>&1 \
  && bad "a boot the runtime refused exited 0"
[ ! -e "$EPH" ] && ok "a failed first boot deletes the home it created" \
  || bad "a failed first boot left its home at $EPH: $(cat "$WORK/failboot.out")"
env -u BRIG_WORKSPACE HOME="$WORK/home" STUB_RUN_FAIL=1 \
  "$WORK/brig" run claude --home "$WORK/failhome" -d > /dev/null 2>&1
[ -f "$WORK/failhome/.brig-workspace" ] && ok "a failed boot keeps a --home it created" \
  || bad "a failed boot deleted the --home $WORK/failhome"

echo "== rm and logs with no sandbox =="
# Nothing holds the name now, so rm and logs name a sandbox that resolves to
# nothing: exit 3, the code the table gives a name that is not there, and a
# message naming the ref rather than the runtime's own "instance not found".
# They used to hand that error back and exit 1.
out="$("$WORK/brig" rm claude 2>&1)"; rc=$?
[ "$rc" = 3 ] && ok "rm of a missing sandbox exits 3" \
  || bad "rm of a missing sandbox exits 3 -- got $rc: $out"
case "$out" in
  *"no sandbox for claude"*) ok "rm names the ref, not the sandbox" ;;
  *) bad "rm names the ref -- got: $out" ;;
esac
out="$("$WORK/brig" logs claude 2>&1)"; rc=$?
[ "$rc" = 3 ] && ok "logs of a missing sandbox exits 3" \
  || bad "logs of a missing sandbox exits 3 -- got $rc: $out"
case "$out" in
  *"no sandbox for claude"*) ok "logs names the ref, not the sandbox" ;;
  *) bad "logs names the ref -- got: $out" ;;
esac

echo "== rm of a sandbox the runtime lost =="
# A sandbox removed behind brig's back still has its session. rm finds no
# sandbox, exits 3, and forgets the session the way ls would. The next run is
# a new sandbox on the default network, not the old posture, and is not
# refused for want of a network record.
mkdir -p "$BRIG_PROFILE_DIR"
cat > "$BRIG_PROFILE_DIR/vz-lost.yaml" <<'YAML'
name: vz-lost
image: smoke/image:latest
binary: sh
guestHome: /root
mem: 256
cpus: 1
hypervisor: vz
YAML
env -u BRIG_NETWORK "$WORK/brig" run vz-lost --network offline -d > "$WORK/lost.out" 2>&1 \
  || bad "the sandbox to lose did not boot: $(cat "$WORK/lost.out")"
rm -f "$STUB_STATE" "$STUB_STATE.stopped"
out="$("$WORK/brig" rm vz-lost 2>&1)"; rc=$?
[ "$rc" = 3 ] && ok "rm of a lost sandbox exits 3" \
  || bad "rm of a lost sandbox exits 3 -- got $rc: $out"
case "$out" in
  *"the runtime reported none, so brig forgot its session"*) ok "rm says it forgot the lost sandbox's session" ;;
  *) bad "rm says it forgot the lost sandbox's session -- got: $out" ;;
esac
: > "$STUB_LOG"
if env -u BRIG_NETWORK "$WORK/brig" --verbose run vz-lost -d > "$WORK/lost.out" 2>&1; then
  ok "a flagless run after rm of a lost sandbox boots"
else
  bad "a flagless run after rm of a lost sandbox was refused: $(cat "$WORK/lost.out")"
fi
grep -q '^NETWORK .*shared' "$WORK/lost.out" && grep -q -- '--net shared' "$STUB_LOG" \
  && ok "and it takes the default network, not the lost sandbox's offline" \
  || bad "the run after rm kept the lost sandbox's posture: $(grep '^NETWORK' "$WORK/lost.out")"
"$WORK/brig" rm vz-lost > /dev/null 2>&1
rm -f "$BRIG_PROFILE_DIR/vz-lost.yaml"

echo "== remembered workspace =="
# A session created with --home used to be restarted by the next verb that left the
# flag off: the workspace resolved back to the default, the running sandbox was
# mounting something else, and that read as a stale share. The workspace
# survives a restart because it is on the host; the guest's memory-only state
# does not, an in-sandbox login included.
#
# BRIG_WORKSPACE is removed from the environment for these, because it is a
# setting that names a directory and this is about the case where nothing does.
RC="$WORK/ws-rc23"
brig_bare() { env -u BRIG_WORKSPACE "$WORK/brig" "$@"; }
brig_bare run claude@rc23 --home "$RC" -d > /dev/null 2>&1
: > "$STUB_LOG"
brig_bare sh claude@rc23 -- uname -a > /dev/null 2>&1
grep -q '^argv: run ' "$STUB_LOG" \
  && bad "sh without --home restarted the session" \
  || ok "sh without --home finds the workspace the session was created with"

# The listing says what the sandbox is mounting, so the remembered directory
# wins there over the one the sandbox name would derive -- and over the
# BRIG_WORKSPACE this shell is carrying, which names neither.
listing="$("$WORK/brig" ls 2>/dev/null)"
case "$listing" in
  *"$RC-rc23"*) ok "ls names the workspace the session was created with" ;;
  *) bad "ls names the workspace the session was created with -- got: $listing" ;;
esac

# An explicit directory is a request rather than a guess, so it still wins and
# still restarts: a share cannot be moved on a live guest.
: > "$STUB_LOG"
brig_bare sh claude@rc23 --home "$WORK/ws-other" -- uname -a > /dev/null 2>&1
grep -q '^argv: run ' "$STUB_LOG" \
  && ok "a --home naming a different directory still restarts the sandbox" \
  || bad "a --home naming a different directory still restarts the sandbox"

# The index is keyed by the ref, so a session started under one spelling of the
# profile is the entry the other spelling reads -- claude and claude-code are
# one profile through an alias, and two entries would be two homes drifting
# apart.
grep -q '"claude-code@rc23"' "$BRIG_STATE_DIR/sessions.json" \
  && ok "the session is filed under its ref" \
  || bad "the session is not filed under claude-code@rc23 -- got: $(cat "$BRIG_STATE_DIR/sessions.json" 2>&1)"
: > "$STUB_LOG"
brig_bare sh claude-code@rc23 -- uname -a > /dev/null 2>&1
grep -q '^argv: run ' "$STUB_LOG" \
  && bad "the alias did not find the session's workspace" \
  || ok "the alias finds the workspace the session was created with"

brig_bare rm claude@rc23 > /dev/null 2>&1
grep -q 'brig-claude-code-rc23' "$BRIG_STATE_DIR/sessions.json" \
  && bad "rm left the sandbox in the session index" \
  || ok "rm drops the remembered workspace"

brig_bare run claude@rc23 --home "$RC" -d > /dev/null 2>&1
"$WORK/brig" rm --all -y > /dev/null 2>&1
grep -q 'brig-claude-code-rc23' "$BRIG_STATE_DIR/sessions.json" \
  && bad "rm --all left a sandbox in the session index" \
  || ok "rm --all drops the remembered workspaces"

# A session with no label is filed under the bare agent name -- the ref's own
# spelling for a session that has no label, rather than a trailing '@' or an
# invented default one, either of which would be a key no ref types.
rm -f "$BRIG_STATE_DIR/sessions.json"
brig_bare run claude --home "$WORK/ws-bare" -d > /dev/null 2>&1
grep -q '"claude-code":' "$BRIG_STATE_DIR/sessions.json" \
  && ok "an unlabelled session is filed under the bare agent name" \
  || bad "the unlabelled session is not keyed claude-code -- got: $(cat "$BRIG_STATE_DIR/sessions.json" 2>&1)"
grep -q 'claude-code@' "$BRIG_STATE_DIR/sessions.json" \
  && bad "the unlabelled session was given a label -- got: $(cat "$BRIG_STATE_DIR/sessions.json")" \
  || ok "the unlabelled session is given no label"
"$WORK/brig" rm --all -y > /dev/null 2>&1

# And the '@' form on the command line reaches the file: a session created as
# claude@label is filed under that ref, key and value both.
rm -f "$BRIG_STATE_DIR/sessions.json"
brig_bare run claude@rc23ref --home "$WORK/ws-ref" -d > /dev/null 2>&1
grep -q '"claude-code@rc23ref":' "$BRIG_STATE_DIR/sessions.json" \
  && ok "a session created as a ref is filed under that ref" \
  || bad "the ref form is not keyed claude-code@rc23ref -- got: $(cat "$BRIG_STATE_DIR/sessions.json" 2>&1)"
grep -q '"sandbox": "brig-claude-code-rc23ref"' "$BRIG_STATE_DIR/sessions.json" \
  && ok "the ref form records the sandbox its label names" \
  || bad "the ref form's sandbox is not brig-claude-code-rc23ref -- got: $(cat "$BRIG_STATE_DIR/sessions.json")"
"$WORK/brig" rm --all -y > /dev/null 2>&1

# The sandbox-keyed file the session index replaces is deleted rather than
# migrated: its keys cannot be read back into a ref without guessing which dash
# separated the agent from its label. One restart per session in it, which is
# what an absent entry has always cost.
printf '{"brig-claude-code-rc23": "%s"}' "$WORK/ws-legacy" > "$BRIG_STATE_DIR/workspaces.json"
brig_bare run claude@rc23 --home "$RC" -d > /dev/null 2>&1
[ -e "$BRIG_STATE_DIR/workspaces.json" ] \
  && bad "the old sandbox-keyed index was left behind" \
  || ok "the old sandbox-keyed index is deleted on sight"
"$WORK/brig" rm --all -y > /dev/null 2>&1

# The index is bookkeeping, so an unusable one costs a restart and nothing
# more: every command still works, and the workspace resolves as it did before
# the file existed.
printf '{not json at all' > "$BRIG_STATE_DIR/sessions.json"
brig_bare run claude -d > "$WORK/corrupt.out" 2>&1
rc=$?
[ "$rc" = 0 ] && ok "a corrupt index is ignored rather than fatal" \
  || bad "a corrupt index failed the run -- got: $(cat "$WORK/corrupt.out")"
"$WORK/brig" rm --all -y > /dev/null 2>&1

echo "== argument hygiene =="
# `rm --all` removes every brig sandbox, so it says what it is about to remove
# and asks. stdin is /dev/null here: with nobody to answer it refuses (exit 1),
# names -y, and removes nothing, rather than assuming yes.
"$WORK/brig" run claude -d > /dev/null 2>&1
: > "$STUB_LOG"
out="$("$WORK/brig" rm --all 2>&1)"; rc=$?
[ "$rc" = 1 ] && ok "rm --all with no terminal exits 1" || bad "rm --all with no terminal exits 1 -- got $rc: $out"
case "$out" in
  *-y*) ok "rm --all with no terminal names -y" ;;
  *) bad "rm --all with no terminal names -y -- got: $out" ;;
esac
grep -q '^argv: rm ' "$STUB_LOG" \
  && bad "rm --all removed a sandbox without an answer" || ok "rm --all removes nothing without an answer"
# --dry-run is the list it would ask about, on stdout, as refs, and exit 0.
"$WORK/brig" rm --all --dry-run > "$WORK/dry.out" 2> "$WORK/dry.err"; rc=$?
[ "$rc" = 0 ] && ok "rm --all --dry-run exits 0" || bad "rm --all --dry-run exits 0 -- got $rc"
grep -q '^claude-code ' "$WORK/dry.out" \
  && ok "rm --all --dry-run lists the ref" || bad "rm --all --dry-run lists the ref -- got: $(cat "$WORK/dry.out")"
grep -q 'named with --home and projects stay on the host' "$WORK/dry.err" \
  && ok "rm --all --dry-run says workspaces stay" || bad "rm --all --dry-run says workspaces stay -- got: $(cat "$WORK/dry.err")"
grep -q '^argv: rm ' "$STUB_LOG" \
  && bad "rm --all --dry-run removed a sandbox" || ok "rm --all --dry-run removes nothing"
# The same preview for one sandbox.
out="$("$WORK/brig" rm claude --dry-run 2>&1)"; rc=$?
[ "$rc" = 0 ] && ok "rm claude --dry-run exits 0" || bad "rm claude --dry-run exits 0 -- got $rc: $out"
case "$out" in
  *"would remove claude"*"$WS"*) ok "rm claude --dry-run names the ref and the workspace" ;;
  *) bad "rm claude --dry-run names the ref and the workspace -- got: $out" ;;
esac
grep -q '^argv: rm ' "$STUB_LOG" \
  && bad "rm claude --dry-run removed the sandbox" || ok "rm claude --dry-run removes nothing"
# -y answers a question `rm <ref>` does not ask, so it is refused by name.
out="$("$WORK/brig" rm claude -y 2>&1)"; rc=$?
[ "$rc" = 2 ] && ok "rm claude -y exits 2" || bad "rm claude -y exits 2 -- got $rc: $out"
# A flag brig does not know must not be read past and ignored on the command
# that removes everything: refused (exit 2), named, and nothing removed.
out="$("$WORK/brig" rm --all --nope 2>&1)"; rc=$?
[ "$rc" = 2 ] && ok "rm --all --nope exits 2" || bad "rm --all --nope exits 2 -- got $rc: $out"
case "$out" in
  *--nope*) ok "rm --all --nope names the token" ;;
  *) bad "rm --all --nope names the token -- got: $out" ;;
esac
grep -q '^argv: rm ' "$STUB_LOG" \
  && bad "rm --all --nope removed a sandbox" || ok "rm --all --nope removes nothing"
# A ref beside --all is two requests on one line, so it is refused rather than
# resolved to either of them.
out="$("$WORK/brig" rm claude --all 2>&1)"; rc=$?
[ "$rc" = 2 ] && ok "rm claude --all exits 2" || bad "rm claude --all exits 2 -- got $rc: $out"
case "$out" in
  *claude*) ok "rm claude --all names the ref it will not take" ;;
  *) bad "rm claude --all names the ref -- got: $out" ;;
esac
"$WORK/brig" rm --all -y > /dev/null 2>&1

# An unknown flag to the left of the profile is refused and named, rather than
# consuming the profile and blaming it for being absent.
out="$("$WORK/brig" run --nope claude 2>&1)"; rc=$?
[ "$rc" = 2 ] && ok "run --nope claude exits 2" || bad "run --nope claude exits 2 -- got $rc"
case "$out" in
  *--nope*) ok "run --nope claude names the flag" ;;
  *) bad "run --nope claude names the flag -- got: $out" ;;
esac

# A verb that takes a profile and nothing more refuses a stray argument.
out="$("$WORK/brig" ls claude 2>&1)"; rc=$?
[ "$rc" = 2 ] && ok "ls refuses an argument" || bad "ls refuses an argument -- got $rc: $out"
out="$("$WORK/brig" stop claude extra 2>&1)"; rc=$?
[ "$rc" = 2 ] && ok "stop refuses a stray argument" || bad "stop refuses a stray argument -- got $rc: $out"

echo "== BRIG_NAME =="
"$WORK/brig" rm --all -y > /dev/null 2>&1
# A name set through BRIG_NAME still carries the prefix, so ls lists it and
# `rm --all` removes it the way they do any brig sandbox.
BRIG_NAME=brig-custom "$WORK/brig" run claude -d > /dev/null 2>&1
listing="$("$WORK/brig" ls 2>/dev/null)"
case "$listing" in
  *brig-custom*) ok "a BRIG_NAME sandbox appears in ls" ;;
  *) bad "a BRIG_NAME sandbox appears in ls -- got: $listing" ;;
esac
: > "$STUB_LOG"
"$WORK/brig" rm --all -y > /dev/null 2>&1
grep -q '^argv: rm brig-custom' "$STUB_LOG" \
  && ok "rm --all removes a BRIG_NAME sandbox" || bad "rm --all removes a BRIG_NAME sandbox"
# A BRIG_NAME without the prefix would be invisible to both, so it is refused at
# creation with a message naming the constraint.
out="$(BRIG_NAME=custom "$WORK/brig" run claude -d 2>&1)"; rc=$?
[ "$rc" != 0 ] && ok "a BRIG_NAME without the prefix is refused" \
  || bad "a BRIG_NAME without the prefix is refused -- got $rc"
case "$out" in
  *brig-*) ok "the refusal names the required prefix" ;;
  *) bad "the refusal names the required prefix -- got: $out" ;;
esac

# A sandbox brig cannot name a session for: BRIG_NAME took it off the
# <prefix><agent>-<slug> shape the name would otherwise decompose along, and the
# index entry that knew which session it was carrying is gone. The listing says
# so with a dash rather than guessing, and `ls -q` leaves the row out entirely --
# every line of that output has to be a word a verb takes.
BRIG_NAME=brig-mystery "$WORK/brig" run claude -d > /dev/null 2>&1
rm -f "$BRIG_STATE_DIR/sessions.json"
"$WORK/brig" ls > "$WORK/mystery.out" 2>/dev/null
grep -q '^-  *brig-mystery ' "$WORK/mystery.out" \
  && ok "a sandbox with no ref is listed with a dash" \
  || bad "a sandbox with no ref is listed with a dash -- got: $(cat "$WORK/mystery.out")"
"$WORK/brig" ls -q > "$WORK/mystery-refs.out" 2>/dev/null
[ -s "$WORK/mystery-refs.out" ] \
  && bad "ls -q printed a line for a sandbox with no ref: $(cat "$WORK/mystery-refs.out")" \
  || ok "ls -q leaves out a sandbox with no ref"
"$WORK/brig" rm --all -y > /dev/null 2>&1

echo "== no runtime =="
# With no runtime on PATH, info still reports what is knowable and marks only
# the runtime line unavailable, and ls answers that there is nothing to list.
# Both exit 0: the person most likely to run them is the one whose runtime is
# broken.
out="$(PATH="" BRIG_RUNTIME_BIN= "$WORK/brig" info claude 2>&1)"; rc=$?
[ "$rc" = 0 ] && ok "info with no runtime exits 0" || bad "info with no runtime exits 0 -- got $rc: $out"
# plan is the same kind of preview and answers the same way. Its own variable,
# because the cases below still read the report above.
pout="$(PATH="" BRIG_RUNTIME_BIN= "$WORK/brig" plan claude 2>&1)"; rc=$?
[ "$rc" = 0 ] && ok "plan with no runtime exits 0" || bad "plan with no runtime exits 0 -- got $rc: $pout"
case "$pout" in
  *"RUNTIME"*"unavailable"*) ok "plan marks the runtime unavailable" ;;
  *) bad "plan marks the runtime unavailable -- got: $pout" ;;
esac
case "$out" in
  *"runtime unavailable"*) ok "the envelope marks the runtime unavailable" ;;
  *) bad "the envelope marks the runtime unavailable -- got: $out" ;;
esac
case "$out" in
  *"runtime unavailable"*) ok "env marks the runtime line unavailable" ;;
  *) bad "env marks the runtime line unavailable -- got: $out" ;;
esac
# With nothing to ask, the isolation row says so. Printing the microVM a
# working install would have given would be the documentation's claim rather
# than this host's, on a report whose whole value is that it never does that.
case "$out" in
  *ISOLATION*"cannot tell"*) ok "the envelope will not name a boundary it cannot establish" ;;
  *) bad "the envelope will not name a boundary it cannot establish -- got: $out" ;;
esac
case "$out" in
  *"image "*) ok "env still reports the lines it can" ;;
  *) bad "env still reports the lines it can -- got: $out" ;;
esac
out="$(PATH="" BRIG_RUNTIME_BIN= "$WORK/brig" ls 2>&1)"; rc=$?
[ "$rc" = 0 ] && ok "ls with no runtime exits 0" || bad "ls with no runtime exits 0 -- got $rc: $out"
case "$out" in
  *none*) ok "ls with no runtime says there is nothing to list" ;;
  *) bad "ls with no runtime says there is nothing to list -- got: $out" ;;
esac
case "$out" in
  *BRIG_RUNTIME_BIN*) ok "ls with no runtime points at getting one" ;;
  *) bad "ls with no runtime points at getting one -- got: $out" ;;
esac

echo "== docker fallback =="
# With no nerdctl on PATH the nerdctl runtime drives docker. It used to do that
# with no output, so someone who installed brig for a microVM boundary got
# docker and no line said so (#30). The stubs answer every call with nothing,
# which is all info needs from them.
fb="$WORK/fallback-bin"
mkdir -p "$fb"
printf '#!/bin/sh\n' > "$fb/docker"
chmod +x "$fb/docker"
out="$(PATH="$fb" BRIG_RUNTIME=nerdctl BRIG_RUNTIME_BIN= "$WORK/brig" info claude 2>&1)"
case "$out" in
  *"brig is driving docker"*) ok "docker taken from PATH is reported" ;;
  *) bad "docker taken from PATH is reported -- got: $out" ;;
esac
# The quiet cases also check that info exited 0 and resolved the binary they
# are about. A missing note from an info that failed early proves nothing.
out="$(PATH="$fb" BRIG_RUNTIME=nerdctl BRIG_RUNTIME_BIN=docker "$WORK/brig" info claude 2>&1)"; rc=$?
[ "$rc" = 0 ] && ok "info with docker named exits 0" || bad "info with docker named exits 0 -- got $rc: $out"
case "$out" in
  *"runtime docker ($fb/docker)"*) ok "info with docker named resolves the stub docker" ;;
  *) bad "info with docker named resolves the stub docker -- got: $out" ;;
esac
case "$out" in
  *"brig is driving docker"*) bad "docker named by BRIG_RUNTIME_BIN is not a fallback -- got: $out" ;;
  *) ok "docker named by BRIG_RUNTIME_BIN is not a fallback" ;;
esac
# ls -q does not lower verbosity, so ls skips the note itself under -q. Plain
# ls goes first: an empty stderr from ls -q then means the guard held, not that
# ls never asked.
out="$(PATH="$fb" BRIG_RUNTIME=nerdctl BRIG_RUNTIME_BIN= "$WORK/brig" ls 2>&1)"
case "$out" in
  *"brig is driving docker"*) ok "ls reports docker taken from PATH" ;;
  *) bad "ls reports docker taken from PATH -- got: $out" ;;
esac
PATH="$fb" BRIG_RUNTIME=nerdctl BRIG_RUNTIME_BIN= "$WORK/brig" ls -q \
  > "$WORK/fallback-ls.out" 2> "$WORK/fallback-ls.err"; rc=$?
[ "$rc" = 0 ] && ok "ls -q on the docker fallback exits 0" \
  || bad "ls -q on the docker fallback exits 0 -- got $rc: $(cat "$WORK/fallback-ls.err")"
[ -s "$WORK/fallback-ls.err" ] \
  && bad "ls -q leaves out the fallback note -- got: $(cat "$WORK/fallback-ls.err")" \
  || ok "ls -q leaves out the fallback note"
printf '#!/bin/sh\n' > "$fb/nerdctl"
chmod +x "$fb/nerdctl"
out="$(PATH="$fb" BRIG_RUNTIME=nerdctl BRIG_RUNTIME_BIN= "$WORK/brig" info claude 2>&1)"; rc=$?
[ "$rc" = 0 ] && ok "info with nerdctl found exits 0" || bad "info with nerdctl found exits 0 -- got $rc: $out"
case "$out" in
  *"runtime nerdctl ($fb/nerdctl)"*) ok "info with nerdctl found resolves the stub nerdctl" ;;
  *) bad "info with nerdctl found resolves the stub nerdctl -- got: $out" ;;
esac
case "$out" in
  *"brig is driving docker"*) bad "nerdctl found says nothing about docker -- got: $out" ;;
  *) ok "nerdctl found says nothing about docker" ;;
esac

echo "== runc shim refusal =="
# BRIG_CONTAINERD_RUNTIME=containerd-shim-runc-v2 booted a plain container on
# the host kernel (#468). The unit tests show the refusal; this shows it comes
# first, before any image fetch or boot step reaches the runtime. The stub
# nerdctl logs every call, so "nothing was started" is read from the log, and a
# control run on the urunc shim proves the log would show a run if brig made
# one. The nerdctl adapter's shim choice is Linux only.
if [ "$(uname -s)" = Linux ]; then
  nrc="$WORK/nrc"
  mkdir -p "$nrc/ws" "$nrc/state" "$nrc/gw"
  chmod 700 "$nrc/gw"
  cat > "$nrc/nerdctl" <<'STUB'
#!/bin/sh
{ printf 'argv:'; printf ' %s' "$@"; printf '\n'; } >> "$NRC_LOG"
exit 0
STUB
  chmod +x "$nrc/nerdctl"
  nrc_brig() {
    NRC_LOG="$nrc/argv.log" BRIG_RUNTIME=nerdctl BRIG_RUNTIME_BIN="$nrc/nerdctl" \
      BRIG_WORKSPACE="$nrc/ws" BRIG_STATE_DIR="$nrc/state" BRIG_GATEWAY_DIR="$nrc/gw" \
      BRIG_CONTAINERD_RUNTIME="$1" "$WORK/brig" run claude -p hi
  }
  for shim in containerd-shim-runc-v2 containerd-shim-runc-v1 /usr/bin/containerd-shim-runc-v2; do
    : > "$nrc/argv.log"
    nrc_brig "$shim" > /dev/null 2> "$nrc/refuse.err"; rc=$?
    [ "$rc" != 0 ] && ok "$shim exits non-zero" \
      || bad "$shim exits non-zero -- got $rc"
    grep -q "refusing BRIG_CONTAINERD_RUNTIME=$shim" "$nrc/refuse.err" \
      && ok "$shim is refused" \
      || bad "$shim is refused -- got: $(cat "$nrc/refuse.err")"
    if grep -E '^argv: (run|create|start|pull|exec|load|build|network create) ' "$nrc/argv.log" > "$nrc/started.log"; then
      bad "$shim reached the runtime -- got: $(cat "$nrc/started.log")"
    else
      ok "$shim reaches no run, create or pull"
    fi
  done
  : > "$nrc/argv.log"
  nrc_brig io.containerd.urunc.v2 > /dev/null 2>&1
  grep -q '^argv: run ' "$nrc/argv.log" \
    && ok "the urunc shim does reach run, so the log can show one" \
    || bad "the urunc shim reaches run -- got: $(cat "$nrc/argv.log")"

  # --isolation microvm (#30) refuses every way of not getting a microVM, with
  # exit 7, and a shim brig cannot place is one of them: without the flag it
  # boots, which the control below shows, so the refusal is the flag's.
  nrc_iso() {
    NRC_LOG="$nrc/argv.log" BRIG_RUNTIME=nerdctl BRIG_RUNTIME_BIN="$nrc/nerdctl" \
      BRIG_WORKSPACE="$nrc/ws" BRIG_STATE_DIR="$nrc/state" BRIG_GATEWAY_DIR="$nrc/gw" \
      BRIG_CONTAINERD_RUNTIME="$1" "$WORK/brig" run --isolation microvm claude -p hi
  }
  for shim in io.containerd.kata.v2 runc containerd-shim-runc-v2; do
    : > "$nrc/argv.log"
    nrc_iso "$shim" > /dev/null 2> "$nrc/iso.err"; rc=$?
    [ "$rc" = 7 ] && ok "--isolation microvm on $shim exits 7" \
      || bad "--isolation microvm on $shim exits 7 -- got $rc: $(cat "$nrc/iso.err")"
    grep -q 'BRIG_CONTAINERD_RUNTIME' "$nrc/iso.err" \
      && ok "the refusal for $shim names the setting" \
      || bad "the refusal for $shim names the setting -- got: $(cat "$nrc/iso.err")"
    if grep -E '^argv: (run|create|start|pull|exec|load|build|network create) ' "$nrc/argv.log" > "$nrc/started.log"; then
      bad "--isolation microvm on $shim reached the runtime -- got: $(cat "$nrc/started.log")"
    else
      ok "--isolation microvm on $shim reaches no run, create or pull"
    fi
  done
  : > "$nrc/argv.log"
  nrc_brig io.containerd.kata.v2 > /dev/null 2>&1
  grep -q '^argv: run ' "$nrc/argv.log" \
    && ok "a shim brig cannot place boots without the flag" \
    || bad "a shim brig cannot place boots without the flag -- got: $(cat "$nrc/argv.log")"
  : > "$nrc/argv.log"
  nrc_iso io.containerd.urunc.v2 > /dev/null 2>&1; rc=$?
  grep -q '^argv: run ' "$nrc/argv.log" \
    && ok "--isolation microvm on the urunc shim reaches run" \
    || bad "--isolation microvm on the urunc shim reaches run -- got $rc: $(cat "$nrc/argv.log")"

  # The flag is refused where it would be handed to the agent, and the run boot
  # without the requirement, and only there. After -- it is the agent's, and in
  # the command of exec it is the guest's: both went through before the flag
  # existed, and the advice to put it before the profile is wrong for them.
  nrc_tail() {
    NRC_LOG="$nrc/argv.log" BRIG_RUNTIME=nerdctl BRIG_RUNTIME_BIN="$nrc/nerdctl" \
      BRIG_WORKSPACE="$nrc/ws" BRIG_STATE_DIR="$nrc/state" BRIG_GATEWAY_DIR="$nrc/gw" \
      BRIG_CONTAINERD_RUNTIME=io.containerd.urunc.v2 "$WORK/brig" "$@"
  }
  : > "$nrc/argv.log"
  nrc_tail run claude -p hi --isolation microvm > /dev/null 2> "$nrc/tail.err"; rc=$?
  { [ "$rc" = 2 ] && grep -q 'before the profile' "$nrc/tail.err"; } \
    && ok "--isolation in the agent's arguments exits 2 and says where it goes" \
    || bad "--isolation in the agent's arguments exits 2 -- got $rc: $(cat "$nrc/tail.err")"
  if grep -E '^argv: (run|create|start|pull) ' "$nrc/argv.log" > /dev/null; then
    bad "--isolation in the agent's arguments reached the runtime"
  else
    ok "--isolation in the agent's arguments boots nothing"
  fi
  : > "$nrc/argv.log"
  nrc_tail run claude --resume -- --isolation x > /dev/null 2> "$nrc/tail.err"
  grep -q "stands here in the agent's arguments" "$nrc/tail.err" \
    && bad "--isolation after -- was refused: $(cat "$nrc/tail.err")" \
    || ok "--isolation after -- is the agent's and is not refused"
  grep -q '^argv: run ' "$nrc/argv.log" \
    && ok "the line with --isolation after -- boots" \
    || bad "the line with --isolation after -- boots -- got: $(cat "$nrc/argv.log")"
  nrc_tail exec claude mytool --isolation strict > /dev/null 2> "$nrc/tail.err"
  grep -q "stands here in the agent's arguments" "$nrc/tail.err" \
    && bad "--isolation in an exec command was refused: $(cat "$nrc/tail.err")" \
    || ok "--isolation in an exec command is the guest's and is not refused"

  # brig info boots nothing, and a script uses it as the check before a run, so
  # with the requirement it refuses on the ground run does: the same exit 7, and
  # no report printed. Without the flag it reports as before.
  nrc_info() {
    NRC_LOG="$nrc/argv.log" BRIG_RUNTIME=nerdctl BRIG_RUNTIME_BIN="$nrc/nerdctl" \
      BRIG_WORKSPACE="$nrc/ws" BRIG_STATE_DIR="$nrc/state" BRIG_GATEWAY_DIR="$nrc/gw" \
      BRIG_CONTAINERD_RUNTIME="$1" "$WORK/brig" info "${@:2}"
  }
  for shim in io.containerd.kata.v2 runc; do
    out="$(nrc_info "$shim" --isolation microvm claude 2> "$nrc/info.err")"; rc=$?
    { [ "$rc" = 7 ] && [ -z "$out" ] && grep -q 'BRIG_CONTAINERD_RUNTIME' "$nrc/info.err"; } \
      && ok "info --isolation microvm on $shim exits 7, names the setting and prints no report" \
      || bad "info --isolation microvm on $shim -- got $rc: $out $(cat "$nrc/info.err")"
  done
  out="$(nrc_info io.containerd.urunc.v2 --isolation microvm claude 2> /dev/null)"; rc=$?
  { [ "$rc" = 0 ] && printf '%s' "$out" | grep -q 'ISOLATION'; } \
    && ok "info --isolation microvm on the urunc shim reports" \
    || bad "info --isolation microvm on the urunc shim -- got $rc: $out"
  out="$(nrc_info io.containerd.kata.v2 claude 2> /dev/null)"; rc=$?
  { [ "$rc" = 0 ] && printf '%s' "$out" | grep -q 'ISOLATION'; } \
    && ok "info without the flag still reports on a shim brig cannot place" \
    || bad "info without the flag on a shim brig cannot place -- got $rc: $out"

  # A run that finds its sandbox already up boots nothing, so what a boot would
  # get says nothing about the guest it uses: that guest stands on the shim it
  # was created with, which the environment may no longer name. The stub below is
  # a nerdctl whose sandbox is up, and inspect says which shim it was created
  # with. The variable that chose a shim brig cannot place is unset, so only the
  # sandbox itself can show the problem.
  nrj="$WORK/nrj"
  mkdir -p "$nrj/ws" "$nrj/state" "$nrj/gw"
  chmod 700 "$nrj/gw"
  cat > "$nrj/nerdctl" <<'STUB'
#!/bin/sh
{ printf 'argv:'; printf ' %s' "$@"; printf '\n'; } >> "$NRJ_LOG"
case "$1" in
ps)
  case "$*" in
  *" -a "*) printf 'brig-claude-code\tUp 5 minutes\n' ;;
  *) echo brig-claude-code ;;
  esac ;;
inspect) case "$*" in *HostConfig.Runtime*) echo "$NRJ_SHIM" ;; esac ;;
esac
exit 0
STUB
  chmod +x "$nrj/nerdctl"
  nrj_brig() {
    NRJ_LOG="$nrj/argv.log" NRJ_SHIM="$1" BRIG_RUNTIME=nerdctl BRIG_RUNTIME_BIN="$nrj/nerdctl" \
      BRIG_WORKSPACE="$nrj/ws" BRIG_STATE_DIR="$nrj/state" BRIG_GATEWAY_DIR="$nrj/gw" \
      BRIG_CONTAINERD_RUNTIME="" "$WORK/brig" run --isolation microvm claude -p hi
  }
  for shim in io.containerd.kata.v2 io.containerd.runc.v2; do
    : > "$nrj/argv.log"
    nrj_brig "$shim" > /dev/null 2> "$nrj/join.err"; rc=$?
    { [ "$rc" = 7 ] && grep -q 'already up' "$nrj/join.err" && grep -q 'brig rm' "$nrj/join.err"; } \
      && ok "--isolation microvm over a running sandbox on $shim exits 7 and says to remove it" \
      || bad "--isolation microvm over a running sandbox on $shim -- got $rc: $(cat "$nrj/join.err")"
    if grep -E '^argv: (run|create|start|exec) ' "$nrj/argv.log" > "$nrj/started.log"; then
      bad "--isolation microvm over a running sandbox on $shim reached the runtime -- got: $(cat "$nrj/started.log")"
    else
      ok "--isolation microvm over a running sandbox on $shim joins nothing"
    fi
  done
  # Over a microVM the run is not refused for its isolation, and the runtime was
  # asked what the sandbox stands on. The stub answers nothing a joined run asks
  # about its network, so what happens after that is not this test's business.
  : > "$nrj/argv.log"
  nrj_brig io.containerd.urunc.v2 > /dev/null 2> "$nrj/join.err"
  grep -q 'this run would stand on' "$nrj/join.err" \
    && bad "--isolation microvm over a running microVM was refused for its isolation: $(cat "$nrj/join.err")" \
    || ok "--isolation microvm over a running microVM is not refused for its isolation"
  grep -q '^argv: inspect --format {{.HostConfig.Runtime}} brig-claude-code' "$nrj/argv.log" \
    && ok "the runtime was asked what the running sandbox stands on" \
    || bad "the runtime was asked what the running sandbox stands on -- got: $(cat "$nrj/argv.log")"
else
  echo "  --   not Linux, skipping the runc shim refusal"
fi

echo "== hull on Linux: refusals and run line =="
# A hull built for Linux ends its --version with linux/<arch>, and brig drives
# that one as the Linux hull. The stub says so through STUB_HULL_VERSION. A
# networked sandbox there joins a hull network gateway, its own when it is
# isolated, and never hull's CNI bridge, which every sandbox shares. A policy
# boots on that gateway with its rules, once the gateway has been probed for
# them, whatever BRIG_HYPERVISOR says. A routed policy (brig.internal) boots
# on that gateway too, and a published port is installed on it before the
# boot.
# The unit tests hold each case; this holds that the binary reaches them from
# the version string alone, and a control run shows the log would show a boot
# if brig made one. brig asks the binary only on Linux, so on a Mac the stub is
# the macOS hull and the section is skipped.
if [ "$(uname -s)" = Linux ]; then
  lh="$WORK/lh"
  mkdir -p "$lh/ws" "$lh/state" "$lh/gw" "$lh/policies"
  chmod 700 "$lh/gw"
  lh_brig() {
    STUB_HULL_VERSION='dev (go1.26.8, linux/amd64)' STUB_LOG="$lh/argv.log" STUB_STATE="$lh/sandbox" \
      BRIG_WORKSPACE="$lh/ws" BRIG_STATE_DIR="$lh/state" BRIG_GATEWAY_DIR="$lh/gw" \
      BRIG_POLICY_DIR="$lh/policies" "$WORK/brig" "$@"
  }

  # lh_gateway prints the gateway socket the last `hull run` named.
  lh_gateway() {
    grep '^words:\[run\]' "$lh/argv.log" | tail -1 | grep -o '\[--gateway-sock\]\[[^]]*\]' |
      sed 's/^\[--gateway-sock\]\[//; s/\]$//'
  }
  lh_shared="$lh/gw/gateway-"

  # --network isolated boots on a gateway of the sandbox's own, which is
  # never the shared one. On hull's CNI bridge, which every sandbox shares,
  # one sandbox reached another's listener.
  : > "$lh/argv.log"
  lh_brig run claude --network isolated -d > "$lh/iso.out" 2>&1; rc=$?
  [ "$rc" = 0 ] && grep -q '^argv: run ' "$lh/argv.log" \
    && ok "hull on Linux boots --network isolated" \
    || bad "hull on Linux boots --network isolated -- got $rc: $(cat "$lh/iso.out")"
  case "$(lh_gateway)" in
    "$lh/gw/sandbox-"*.sock) ok "an isolated sandbox on hull on Linux joins a gateway of its own" ;;
    *) bad "an isolated sandbox on hull on Linux joins a gateway of its own -- got: $(lh_gateway)" ;;
  esac
  lh_brig rm --all -y > /dev/null 2>&1

  cat > "$lh/policies/lh-deny.yaml" <<'YAML'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: lh-deny
spec:
  egress:
    default: deny
    allow:
      - host: api.anthropic.com
YAML
  lh_brig policy attach lh-deny claude-code > /dev/null 2>&1
  for hv in hvi vz; do
    : > "$lh/argv.log"
    BRIG_HYPERVISOR=$hv lh_brig run claude -d > "$lh/pol.out" 2>&1; rc=$?
    [ "$rc" = 0 ] && grep -q '^argv: run ' "$lh/argv.log" \
      && ok "hull on Linux boots a policy on $hv" \
      || bad "hull on Linux boots a policy on $hv -- got $rc: $(cat "$lh/pol.out")"
    grep -q '^argv: network-gateway --help' "$lh/argv.log" \
      && ok "the gateway was probed for the rules on $hv before the boot" \
      || bad "the gateway was not probed on $hv: $(grep '^argv: network-gateway' "$lh/argv.log")"
    grep '^argv: network-gateway --socket' "$lh/argv.log" | grep -q -- '--egress-default deny.*api.anthropic.com' \
      && ok "the rules are on the gateway line on $hv" \
      || bad "the rules are not on the gateway line on $hv: $(grep '^argv: network-gateway' "$lh/argv.log")"
    case "$(lh_gateway)" in
      "$lh/gw/sandbox-"*.sock) ok "the policy's sandbox on $hv joins a gateway of its own" ;;
      *) bad "the policy's sandbox on $hv joins a gateway of its own -- got: $(lh_gateway)" ;;
    esac
    lh_brig rm --all -y > /dev/null 2>&1
  done
  lh_brig policy detach lh-deny claude-code > /dev/null 2>&1

  # A routed policy boots: the gateway answers brig.internal with its own
  # address and diverts port 443 of it to the broker, as on hvi. The run goes
  # through brig-stored, whose store holds the route's secret, and the broker
  # helper. Offline there is no gateway to route through, so the same policy
  # is refused with exit 7, naming the path, and nothing reaches hull.
  cat > "$lh/policies/lh-route.yaml" <<'YAML'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: lh-route
spec:
  routes:
    - name: anthropic
      preset: claude-code
      credential:
        secretRef: { name: claude-credentials }
YAML
  lh_brig policy attach lh-route claude-code > /dev/null 2>&1
  lh_stored() {
    STUB_HULL_VERSION='dev (go1.26.8, linux/amd64)' STUB_LOG="$lh/argv.log" STUB_STATE="$lh/sandbox" \
      BRIG_WORKSPACE="$lh/ws" BRIG_STATE_DIR="$lh/state" BRIG_GATEWAY_DIR="$lh/gw" \
      BRIG_POLICY_DIR="$lh/policies" BRIG_BROKER_BIN="$WORK/brig-broker-helper" \
      BRIG_TEST_SECRETS=claude-credentials "$WORK/brig-stored" "$@"
  }
  : > "$lh/argv.log"
  BRIG_HYPERVISOR=hvi lh_stored run claude -d > "$lh/route.out" 2>&1; rc=$?
  [ "$rc" = 0 ] && grep -q '^argv: run ' "$lh/argv.log" \
    && ok "hull on Linux boots a routed policy" \
    || bad "hull on Linux boots a routed policy -- got $rc: $(cat "$lh/route.out")"
  grep '^argv: network-gateway --socket' "$lh/argv.log" | grep -q -- '--host brig.internal=' \
    && grep '^argv: network-gateway --socket' "$lh/argv.log" | grep -q -- '--divert [0-9.]*:443=' \
    && ok "the routed sandbox's gateway answers brig.internal and diverts its port 443" \
    || bad "the routed sandbox's gateway has no brig.internal record or divert: $(grep '^argv: network-gateway --socket' "$lh/argv.log")"
  lh_stored rm --all -y > /dev/null 2>&1
  : > "$lh/argv.log"
  BRIG_HYPERVISOR=hvi lh_stored run claude --offline -d > "$lh/route-off.out" 2>&1; rc=$?
  [ "$rc" = 7 ] && grep -q 'hull on io.containerd.urunc.v2' "$lh/route-off.out" \
    && ok "hull on Linux refuses a routed policy offline with exit 7, naming its path" \
    || bad "hull on Linux refuses a routed policy offline with exit 7 -- got $rc: $(cat "$lh/route-off.out")"
  grep -q '^argv: run ' "$lh/argv.log" \
    && bad "hull on Linux was asked to boot a routed policy offline" \
    || ok "nothing reached hull on Linux for a routed policy offline"
  lh_brig policy detach lh-route claude-code > /dev/null 2>&1

  # A published port rides the shared gateway and is installed before the
  # boot, as on hvi. The stub's gateway opens no API socket, so it cannot
  # publish: the run is refused before anything reaches hull, with the remedy
  # of hull on Linux, and `brig rm --all`, the remedy it names, stops that
  # gateway once hull lists no sandbox on it.
  : > "$lh/argv.log"
  lh_brig run claude --publish 3000 -d > "$lh/pub.out" 2>&1; rc=$?
  [ "$rc" != 0 ] && grep -q 'brig rm --all' "$lh/pub.out" \
    && ok "hull on Linux refuses a port its gateway cannot publish, naming brig rm --all" \
    || bad "hull on Linux refuses a port its gateway cannot publish, naming brig rm --all -- got $rc: $(cat "$lh/pub.out")"
  grep -q '^argv: run ' "$lh/argv.log" \
    && bad "hull on Linux was asked to boot a port its gateway cannot publish" \
    || ok "nothing reached hull on Linux for a port its gateway cannot publish"
  lh_brig rm --all -y > /dev/null 2>&1
  # ps is read into a file first, so the grep does not find its own argv.
  ps -A -ww -o command= > "$lh/ps.out" 2>/dev/null
  grep -qF -- "--socket $lh_shared" "$lh/ps.out" \
    && bad "brig rm --all left the shared gateway that cannot publish on hull on Linux running" \
    || ok "brig rm --all stops the shared gateway that cannot publish on hull on Linux"

  # The shipped profile sets network: isolated, which this section otherwise
  # never reads, since BRIG_NETWORK=shared is set for the whole run. It used
  # to be refused here. It boots on the sandbox's own gateway, as on hvi.
  : > "$lh/argv.log"
  BRIG_NETWORK= lh_brig run claude -d > "$lh/prof.out" 2>&1; rc=$?
  [ "$rc" = 0 ] && grep -q '^argv: run ' "$lh/argv.log" \
    && ok "hull on Linux boots the profile's isolated network" \
    || bad "hull on Linux boots the profile's isolated network -- got $rc: $(cat "$lh/prof.out")"
  case "$(lh_gateway)" in
    "$lh/gw/sandbox-"*.sock) ok "the profile's isolated sandbox joins a gateway of its own" ;;
    *) bad "the profile's isolated sandbox joins a gateway of its own -- got: $(lh_gateway)" ;;
  esac
  lh_brig rm --all -y > /dev/null 2>&1

  # firecracker has no shared filesystem, and every run shares its workspace,
  # so brig plan refuses it as the run does, and nothing reaches `hull run`.
  : > "$lh/argv.log"
  BRIG_HYPERVISOR=firecracker lh_brig plan claude > "$lh/fc-plan.out" 2>&1
  grep -q '^REFUSED .*on firecracker' "$lh/fc-plan.out" \
    && ok "brig plan says the run on firecracker is refused, as the run is" \
    || bad "brig plan says the run on firecracker is refused -- got: $(cat "$lh/fc-plan.out")"
  BRIG_HYPERVISOR=firecracker lh_brig run claude -d > "$lh/fc.out" 2>&1; rc=$?
  [ "$rc" != 0 ] && grep -q 'on firecracker' "$lh/fc.out" \
    && ok "hull on Linux refuses firecracker, naming the share" \
    || bad "hull on Linux refuses firecracker -- got $rc: $(cat "$lh/fc.out")"
  grep -q '^argv: run ' "$lh/argv.log" \
    && bad "hull on Linux was asked to boot on firecracker" \
    || ok "nothing reached hull on Linux for firecracker"

  : > "$lh/argv.log"
  GH_TOKEN=lh-gh-secret lh_brig run claude -d > "$lh/plain.out" 2>&1
  grep -q '^argv: run ' "$lh/argv.log" \
    && ok "a plain run on hull on Linux does reach run, so the log can show one" \
    || bad "a plain run on hull on Linux reaches run -- got: $(cat "$lh/plain.out")"

  # The command line of that run, as hull on Linux takes it: the network
  # is named and is the shared gateway, vz (a macOS backend) boots on the
  # bundle's hvi, the kernel and initrd go as urunc annotations, the workspace
  # is a share, and the guest stays up on sleep infinity. Nothing else of the
  # macOS line reaches it: no rootfs type or window. A forwarded credential
  # goes by name, and its value only through the environment, which is the
  # second promise. Read from the words: line, so each argument is matched
  # whole.
  words="$(grep '^words:\[run\]' "$lh/argv.log" | tail -1)"
  for want in '[--net][shared]' "[--gateway-sock][$lh_shared" '[--gateway-cidr][' \
      '[--hypervisor][hvi]' '[--snapshotter][' "[--shared-dir][$lh/ws:" '[--env][GH_TOKEN]'; do
    case "$words" in
      *"$want"*) ok "hull on Linux's run line carries $want" ;;
      *) bad "hull on Linux's run line carries $want -- got: $words" ;;
    esac
  done
  [ "$(printf '%s' "$words" | grep -o '\[--annotation\]' | wc -l)" -ge 2 ] \
    && ok "hull on Linux's run line hands the kernel and initrd as annotations" \
    || bad "hull on Linux's run line hands the kernel and initrd as annotations -- got: $words"
  case "$words" in
    *'[sleep][infinity]') ok "hull on Linux's run line ends on sleep infinity" ;;
    *) bad "hull on Linux's run line ends on sleep infinity -- got: $words" ;;
  esac
  case "$words" in
    *'[--rootfs-type]'*|*'[--gui]'*|*'[--net-gateway]'*)
      bad "hull on Linux's run line carries a macOS flag -- got: $words" ;;
    *) ok "hull on Linux's run line carries no macOS flag" ;;
  esac
  grep '^argv: run ' "$lh/argv.log" | grep -q 'lh-gh-secret' \
    && bad "a forwarded value reached hull on Linux's argv" \
    || ok "no forwarded value reaches hull on Linux's argv"
  grep -q '^env-gh:lh-gh-secret$' "$lh/argv.log" \
    && ok "the forwarded value reaches hull on Linux through its environment" \
    || bad "the forwarded value reaches hull on Linux through its environment -- got: $(grep '^env-gh:' "$lh/argv.log")"
  lh_brig rm --all -y > /dev/null 2>&1
  # The rm stops the stub's shared gateway, which has no API socket, once hull
  # lists no sandbox on it. This takes whatever a failed case left behind.
  pkill -f "$lh/gw/" > /dev/null 2>&1
else
  echo "  --   not Linux, skipping hull on Linux"
fi

echo "== process isolation =="
# --isolation process runs the sandbox as a host process: under Seatbelt on
# macOS, which is the hull the stub is here. The stub says its run takes
# --isolation only under STUB_HULL_ISOLATION, as a hull of that release does,
# and then records the isolation of a run, lists it in the ISOLATION column of
# ps and in inspect, and keeps the instance's home and tmp under
# STUB_INSTANCES, which inspect's logFile names. An exec of sh or true into a
# process instance runs on this host, as it would under Seatbelt, so the files
# brig lays out and writes there are real ones.
#
# hull gives a process sandbox its writes back only under the home, so these
# runs have a HOME of their own under $WORK, resolved, with the workspace in it.
pi="$WORK/pi"
mkdir -p "$pi/home/ws" "$pi/state" "$pi/policies"
pi_home="$(cd "$pi/home" && pwd -P)"
# A route needs the broker, whose sockets are under the state directory, and
# a socket path is short: the state of a routed run is under TMPDIR, as the
# endpoint cases' is.
pi_bstate="$(mktemp -d "${TMPDIR:-/tmp}/bp.XXXXXX")"
pi_brig() {
  STUB_LOG="$pi/argv.log" STUB_STATE="$pi/sandbox" STUB_INSTANCES="$pi/instances" HOME="$pi_home" \
    BRIG_WORKSPACE="$pi_home/ws" BRIG_STATE_DIR="${PI_STATE:-$pi/state}" BRIG_POLICY_DIR="$pi/policies" \
    BRIG_NETWORK="${PI_NETWORK:-isolated}" "${PI_BRIG:-$WORK/brig}" "$@"
}
# pi_run_line prints the last `hull run` command line.
pi_run_line() { grep '^argv: run ' "$pi/argv.log" | tail -1; }

# A hull whose report does not say its run takes --isolation: exit 4, naming
# the hull and its version, before anything is pulled or booted.
: > "$pi/argv.log"
out="$(pi_brig run --isolation process codex -d 2>&1)"; rc=$?
case "$rc:$out" in
  "4:"*"hull at $WORK/hull is 0.3.0, and its version report does not say its run takes --isolation"*)
    ok "--isolation process on a hull that does not take it exits 4, naming its version" ;;
  *) bad "--isolation process on a hull that does not take it exits 4, naming its version -- got $rc: $out" ;;
esac
grep -q '^argv: run ' "$pi/argv.log" \
  && bad "--isolation process on a hull that does not take it reached run" \
  || ok "--isolation process on a hull that does not take it boots nothing"

export STUB_HULL_ISOLATION=1
# The run line: a process, no network but loopback, the workspace a volume at
# its own path, the keep-alive BSD sleep takes, and none of a microVM's flags.
: > "$pi/argv.log"
pi_brig run --isolation process codex -d > "$pi/run.out" 2>&1; rc=$?
line="$(pi_run_line)"
if [ "$rc" != 0 ]; then
  bad "--isolation process codex -d exits 0 -- got $rc: $(cat "$pi/run.out")"
else
  ok "--isolation process codex -d exits 0"
  for want in " --isolation process " " --net none " " -v $pi_home/ws " " sleep 2147483647"; do
    case "$line " in
      *"$want"*) ok "the process run line carries${want% }" ;;
      *) bad "the process run line carries${want% } -- got: $line" ;;
    esac
  done
  case "$line" in
    *' sleep 2147483647') ok "the process run line ends on the keep-alive" ;;
    *) bad "the process run line ends on the keep-alive -- got: $line" ;;
  esac
  case "$line " in
    *' --mem '*|*' --cpus '*|*' --hostname '*|*' --hypervisor '*|*' --shared-dir '*|*' --gateway-'*|*' --allow-loopback-port '*)
      bad "the process run line carries a microVM's flag, or a loopback port with no route -- got: $line" ;;
    *) ok "the process run line carries no --mem, --hostname, --hypervisor, --shared-dir, gateway or loopback port" ;;
  esac
fi
inst="$(cat "$pi/sandbox" 2>/dev/null)"
grep -q "^env-home:$pi_home\$" "$pi/argv.log" \
  && ok "hull runs a process sandbox with the caller's HOME" \
  || bad "hull runs a process sandbox with the caller's HOME -- got: $(grep '^env-home:' "$pi/argv.log")"

# The next line names no isolation: it inherits the process the sandbox was
# booted as, and joins it with no stop, rm or run.
: > "$pi/argv.log"
pi_brig run codex -d > "$pi/join.out" 2>&1; rc=$?
if [ "$rc" = 0 ] && ! grep -q '^argv: \(run\|stop\|rm\) ' "$pi/argv.log"; then
  ok "a plain run of a process sandbox joins it without a restart"
else
  bad "a plain run of a process sandbox joins it without a restart -- got $rc: $(cat "$pi/join.out") $(grep '^argv: \(run\|stop\|rm\) ' "$pi/argv.log")"
fi
out="$(pi_brig info --json codex 2>/dev/null)"
case "$out" in
  *'"isolation": "process (hull, a host process under Seatbelt (sandbox-exec): the process shares the host kernel)"'*)
    ok "brig info --json names the process isolation" ;;
  *) bad "brig info --json names the process isolation -- got: $out" ;;
esac
out="$(pi_brig ls 2>&1)"
if printf '%s\n' "$out" | head -1 | grep -q ' ISOLATION ' &&
   printf '%s\n' "$out" | grep -q "^codex  *$inst  *running  *process "; then
  ok "brig ls shows the ISOLATION column, process for the sandbox"
else
  bad "brig ls shows the ISOLATION column, process for the sandbox -- got: $out"
fi
pi_brig rm codex > /dev/null 2>&1

# BRIG_ISOLATION=process chooses it as the flag does.
: > "$pi/argv.log"
BRIG_ISOLATION=process pi_brig run codex -d > "$pi/var.out" 2>&1; rc=$?
case "$rc:$(pi_run_line) " in
  "0:"*" --isolation process "*) ok "BRIG_ISOLATION=process runs a process sandbox" ;;
  *) bad "BRIG_ISOLATION=process runs a process sandbox -- got $rc: $(cat "$pi/var.out") $(pi_run_line)" ;;
esac

# The sandbox is up as a process, and its boot record says so: --isolation
# microvm is refused with 7 rather than restarting it under the sessions
# using it, names what it runs as, and says to stop it first. Stopped, the
# same line boots a microVM.
: > "$pi/argv.log"
out="$(pi_brig run --isolation microvm codex -d 2>&1)"; rc=$?
case "$rc:$out" in
  "7:"*"sandbox brig-codex is running as a process sandbox"*"--isolation microvm"*"brig stop"*)
    ok "--isolation microvm over a running process sandbox exits 7 and says to stop it" ;;
  *) bad "--isolation microvm over a running process sandbox exits 7 and says to stop it -- got $rc: $out" ;;
esac
grep -q '^argv: \(run\|stop\|rm\) ' "$pi/argv.log" \
  && bad "--isolation microvm over a running process sandbox restarted it: $(grep '^argv: \(run\|stop\|rm\) ' "$pi/argv.log")" \
  || ok "--isolation microvm over a running process sandbox restarts nothing"
pi_brig stop codex > /dev/null 2>&1
: > "$pi/argv.log"
PI_NETWORK=shared pi_brig run --isolation microvm codex -d > "$pi/mvm.out" 2>&1; rc=$?
case "$rc:$(pi_run_line) " in
  *" --isolation process "*) bad "--isolation microvm after brig stop boots a microVM -- got: $(pi_run_line)" ;;
  "0:argv: run "*) ok "--isolation microvm after brig stop boots a microVM" ;;
  *) bad "--isolation microvm after brig stop boots a microVM -- got $rc: $(cat "$pi/mvm.out") $(pi_run_line)" ;;
esac
pi_brig rm codex > /dev/null 2>&1

# A sandbox up whose inspect says process, and whose boot record does not:
# --isolation microvm is refused with 7 rather than joined, naming the
# process boundary and the running sandbox, and nothing is booted.
PI_NETWORK=shared pi_brig run codex -d > /dev/null 2>&1
: > "$pi/argv.log"
out="$(STUB_INSPECT_ISOLATION=process PI_NETWORK=shared pi_brig run --isolation microvm codex -d 2>&1)"; rc=$?
case "$rc:$out" in
  "7:"*"--isolation microvm: this run would stand on process"*"the running sandbox brig-codex"*)
    ok "--isolation microvm over a sandbox hull says is a process exits 7, naming it" ;;
  *) bad "--isolation microvm over a sandbox hull says is a process exits 7, naming it -- got $rc: $out" ;;
esac
grep -q '^argv: run ' "$pi/argv.log" \
  && bad "--isolation microvm over a process sandbox booted one" \
  || ok "--isolation microvm over a process sandbox boots nothing"
pi_brig rm codex > /dev/null 2>&1

# The claude-code profile, the one brig ships, with its login in the store and
# no route: the login is a file under the tmpfs .claude, which has hostmounts
# under it and which a process sandbox keeps in the workspace. The run is
# refused before anything reaches hull, naming the broker as the way out, and
# the login reaches no disk.
: > "$pi/argv.log"
PI_BRIG="$WORK/brig-stored" BRIG_TEST_SECRETS=claude-credentials \
  pi_brig run --isolation process claude -d > "$pi/claude.out" 2>&1; rc=$?
if [ "$rc" != 0 ] && grep -q 'credential broker' "$pi/claude.out" && grep -q '\.claude/\.credentials\.json' "$pi/claude.out"; then
  ok "claude-code with its login as a file is refused as a process"
else
  bad "claude-code with its login as a file is refused as a process -- got $rc: $(cat "$pi/claude.out")"
fi
grep -q '^argv: run ' "$pi/argv.log" \
  && bad "hull was asked to boot claude-code with its login as a file" \
  || ok "nothing reached hull for claude-code with its login as a file"
[ -e "$pi_home/ws/.claude/.credentials.json" ] \
  && bad "the refused run left the login in the workspace" \
  || ok "the refused run left no login in the workspace"

# A profile whose secret file has a tmpfs of its own, with at: and no
# hostmount under it: the tmpfs is a 0700 directory under the instance tmp,
# the file 0600 in it, the manifest there lists both, PROBE_DIR names the
# directory, and every exec that writes them runs as the sandbox's own user,
# with no -u. brig stop takes them away, with the instance's tmp left for rm.
cat > "$BRIG_PROFILE_DIR/pi-probe.yaml" <<'YAML'
name: pi-probe
image: ghcr.io/brig-sh/agent-test:latest
binary: probe
guestHome: /root
mem: 512
cpus: 1
secrets:
  - name: probe-token
files:
  - ref: secrets.probe-token
    path: .probe/token
    mode: "0600"
volumes:
  - kind: tmpfs
    path: .probe
    at: /brig/probe
    size: 1m
env:
  - name: PROBE_DIR
    value: /brig/probe
YAML
: > "$pi/argv.log"
PI_BRIG="$WORK/brig-stored" BRIG_TEST_SECRETS=probe-token \
  pi_brig run --isolation process pi-probe -d > "$pi/probe.out" 2>&1; rc=$?
pinst="$(cat "$pi/sandbox" 2>/dev/null)"
ptmp="$pi/instances/$pinst/tmp"
ppriv="$ptmp/brig-private"
if [ "$rc" != 0 ]; then
  bad "a process sandbox with a private tmpfs runs -- got $rc: $(cat "$pi/probe.out")"
else
  ok "a process sandbox with a private tmpfs runs"
  perms="$(ls -ld "$ppriv/brig/probe" 2>&1 | cut -c1-10) $(ls -l "$ppriv/brig/probe/token" 2>&1 | cut -c1-10)"
  if [ "$perms" = "drwx------ -rw-------" ] && [ "$(cat "$ppriv/brig/probe/token")" = "{}" ]; then
    ok "its file is 0600 in a 0700 directory under brig-private in the instance tmp"
  else
    bad "its file is 0600 in a 0700 directory under brig-private in the instance tmp -- got: $perms $(ls -la "$ppriv/brig/probe" 2>&1)"
  fi
  [ "$(cat "$ppriv/.brig-delivered" 2>&1)" = "$(printf 'brig/probe\nbrig/probe/token')" ] \
    && ok "the manifest in brig-private lists what brig delivered" \
    || bad "the manifest in brig-private lists what brig delivered -- got: $(cat "$ppriv/.brig-delivered" 2>&1)"
  [ -e "$pi_home/ws/.probe" ] \
    && bad "the private tmpfs reached the workspace" \
    || ok "nothing of the private tmpfs is in the workspace"
  grep -q '^argv: exec .* -- sh -c set -eu$' "$pi/argv.log" \
    && ok "the files of a process sandbox are written through hull exec" \
    || bad "the files of a process sandbox are written through hull exec -- got: $(grep '^argv: exec ' "$pi/argv.log")"
  grep '^argv: exec ' "$pi/argv.log" | grep -q -- ' -u ' \
    && bad "an exec into a process sandbox names a user: $(grep '^argv: exec ' "$pi/argv.log" | grep -- ' -u ')" \
    || ok "no exec into a process sandbox names a user (-u)"
  case "$(pi_run_line) " in
    *" --env HOME=$pi_home/ws "*) ok "the run hands hull HOME as the workspace" ;;
    *) bad "the run hands hull HOME as the workspace -- got: $(pi_run_line)" ;;
  esac
fi
: > "$pi/argv.log"
PI_BRIG="$WORK/brig-stored" BRIG_TEST_SECRETS=probe-token pi_brig sh pi-probe true > "$pi/probe-sh.out" 2>&1
grep -q "^env-probe-dir:$ppriv/brig/probe\$" "$pi/argv.log" \
  && ok "an exec into the process sandbox points PROBE_DIR at brig-private in the instance tmp" \
  || bad "an exec into the process sandbox points PROBE_DIR at brig-private in the instance tmp -- got: $(grep '^env-probe-dir:' "$pi/argv.log") $(cat "$pi/probe-sh.out")"
grep '^argv: exec ' "$pi/argv.log" | tail -1 | grep -q -- " --env HOME=$pi_home/ws " \
  && ok "an exec into the process sandbox hands hull HOME as the workspace" \
  || bad "an exec into the process sandbox hands hull HOME as the workspace -- got: $(grep '^argv: exec ' "$pi/argv.log" | tail -1)"
pi_brig stop pi-probe > /dev/null 2>&1
if [ -e "$ppriv" ]; then
  bad "brig stop left what it delivered in the instance tmp: $(ls -la "$ptmp" 2>&1)"
elif [ -d "$ptmp" ]; then
  ok "brig stop takes what it delivered away and leaves the instance's tmp for rm"
else
  bad "brig stop removed the instance's tmp itself"
fi
pi_brig rm pi-probe > /dev/null 2>&1
rm -f "$BRIG_PROFILE_DIR/pi-probe.yaml"

# With the route of the claude-code preset, the run line allows the one
# loopback port the broker serves routes on, and the login stays on the host.
cat > "$pi/policies/claude-only.yaml" <<'YAML'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: claude-only
spec:
  egress:
    default: deny
  routes:
    - name: anthropic
      preset: claude-code
      credential:
        secretRef: { name: claude-credentials }
YAML
pi_brig policy attach claude-only claude-code > /dev/null 2>&1
: > "$pi/argv.log"
PI_STATE="$pi_bstate" PI_BRIG="$WORK/brig-stored" BRIG_TEST_SECRETS=claude-credentials \
  BRIG_BROKER_BIN="$WORK/brig-broker-helper" pi_brig run --isolation process claude -d > "$pi/route.out" 2>&1; rc=$?
line="$(pi_run_line)"
bport="$(printf '%s\n' "$line" | sed -n 's/.* --allow-loopback-port \([0-9][0-9]*\) .*/\1/p')"
if [ "$rc" = 0 ] && [ -n "$bport" ] &&
   [ "$(printf '%s' "$line" | grep -o -- '--allow-loopback-port' | wc -l | tr -d ' ')" = 1 ]; then
  ok "a routed process run allows one loopback port on its run line"
else
  bad "a routed process run allows one loopback port on its run line -- got $rc: $(cat "$pi/route.out") $line"
fi
grep -q "^env-base-url:http://127.0.0.1:$bport/brig-claude-code/r/anthropic\$" "$pi/argv.log" \
  && ok "the route's URL is the broker on that port, over loopback" \
  || bad "the route's URL is the broker on that port, over loopback -- got: $(grep '^env-base-url:' "$pi/argv.log")"
cinst="$(cat "$pi/sandbox" 2>/dev/null)"
[ -e "$pi/instances/$cinst/tmp/brig/claude/.credentials.json" ] \
  && bad "the login of a routed process run reached the sandbox" \
  || ok "the login of a routed process run stays on the host"
# Its config directory, which has hostmounts under it, is the workspace's
# .claude: what the agent keeps there is the workspace's, at its path.
: > "$pi/argv.log"
PI_STATE="$pi_bstate" PI_BRIG="$WORK/brig-stored" BRIG_TEST_SECRETS=claude-credentials \
  BRIG_BROKER_BIN="$WORK/brig-broker-helper" pi_brig sh claude true > "$pi/route-sh.out" 2>&1
grep -q "^env-claude-config:$pi_home/ws/.claude\$" "$pi/argv.log" \
  && ok "a routed process run points CLAUDE_CONFIG_DIR at the workspace's .claude" \
  || bad "a routed process run points CLAUDE_CONFIG_DIR at the workspace's .claude -- got: $(grep '^env-claude-config:' "$pi/argv.log") $(cat "$pi/route-sh.out")"
PI_STATE="$pi_bstate" pi_brig rm --all -y > /dev/null 2>&1
for _ in 1 2 3 4 5 6 7 8 9 10; do
  [ -e "$pi_bstate/host/broker/broker.pid" ] || break
  sleep 0.3
done
pi_brig policy detach claude-only claude-code > /dev/null 2>&1

# hull r2: an init, --idle, and a gateway proxy. Each mode boots a fresh
# process sandbox from an image that has a CMD, and the CMD must never run:
# with --idle hull's init idles, and with no init brig's sleep is the
# command. A bare image with no --idle would run the CMD, which the stub
# records as a marker.
export STUB_HULL_IMAGE_CMD="echo hi"
pi_mode() { # pi_mode <label> ; env set by the caller
  pi_brig rm --all -y > /dev/null 2>&1
  rm -f "$pi/image-cmd-ran"
  : > "$pi/argv.log"
  pi_brig run --isolation process codex -d > "$pi/mode.out" 2>&1; mode_rc=$?
  mode_line="$(pi_run_line)"
  [ "$mode_rc" = 0 ] || bad "$1: the process run exits 0 -- got $mode_rc: $(cat "$pi/mode.out")"
}
pi_nocmd() {
  if [ -e "$pi/image-cmd-ran" ]; then
    bad "an image CMD never runs in a process sandbox ($1) -- got: $mode_line"
  else
    ok "an image CMD never runs in a process sandbox ($1)"
  fi
}
STUB_HULL_PROCESS_INIT=1 pi_mode idle
STUB_HULL_PROCESS_INIT=1 pi_nocmd idle
case "$mode_line " in
  *' --idle '*' sleep '*) bad "a process run with hull's --idle passes no keepalive -- got: $mode_line" ;;
  *' --idle '*) ok "a process run with hull's --idle passes no keepalive" ;;
  *) bad "a process run with hull's --idle passes no keepalive -- got: $mode_line" ;;
esac
STUB_HULL_PROCESS_INIT=1 pi_mode idle-gw
case "$mode_line " in
  *' --net none --gateway-sock '*)
    case "$mode_line " in
      *' --gateway-cidr '*) bad "a proxy-capable macOS process run passes --gateway-sock and no --gateway-cidr -- got: $mode_line" ;;
      *) ok "a proxy-capable macOS process run passes --gateway-sock and no --gateway-cidr" ;;
    esac ;;
  *) bad "a proxy-capable macOS process run passes --gateway-sock and no --gateway-cidr -- got: $mode_line" ;;
esac

pi_mode plain
pi_nocmd plain
case "$mode_line" in
  *' --idle '*) bad "a process run without hull's init keeps the sleep keepalive -- got: $mode_line" ;;
  *' sleep 2147483647') ok "a process run without hull's init keeps the sleep keepalive" ;;
  *) bad "a process run without hull's init keeps the sleep keepalive -- got: $mode_line" ;;
esac

# A host allow rule needs the proxy: without it hull has nothing to enforce
# the rule with, and the run is refused (exit 7).
pi_brig rm --all -y > /dev/null 2>&1
cat > "$pi/policies/pi-host.yaml" <<'YAML'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: pi-host
spec:
  egress:
    default: deny
    allow:
      - host: api.openai.com
YAML
pi_brig policy attach pi-host codex > /dev/null 2>&1
: > "$pi/argv.log"
pi_brig run --isolation process codex -d > "$pi/hostrule.out" 2>&1; rc=$?
pi_brig policy detach pi-host codex > /dev/null 2>&1
if [ "$rc" = 7 ]; then
  ok "a host allow rule on a macOS process sandbox without the proxy exits 7"
else
  bad "a host allow rule on a macOS process sandbox without the proxy exits 7 -- got $rc: $(cat "$pi/hostrule.out")"
fi
unset STUB_HULL_IMAGE_CMD

# process.execHost on macOS names no image. A hull whose --idle takes
# --exec-host is handed the binary by its real path after --idle, with no
# image and no --pull, and the run checks no image, under
# BRIG_VERIFY=require too, where an image run here would be refused for the
# missing cosign. An older hull gets the /bin/sleep keepalive as before.
mkdir -p "$pi/agentbin"
printf '#!/bin/sh\necho codex\n' > "$pi/agentbin/codex"
chmod 755 "$pi/agentbin/codex"
pi_bin="$(cd "$pi/agentbin" && pwd -P)/codex"
cat > "$BRIG_PROFILE_DIR/pi-exechost.yaml" <<YAML
name: pi-exechost
image: ghcr.io/brig-sh/agent-test:latest
binary: codex
guestHome: /root
mem: 512
cpus: 1
isolation: process
process:
  execHost: $pi_bin
YAML
pi_brig rm --all -y > /dev/null 2>&1
: > "$pi/argv.log"
STUB_HULL_PROCESS_INIT=1 STUB_HULL_PROCESS_EXECHOST=1 BRIG_VERIFY=require \
  pi_brig run pi-exechost -d > "$pi/exechost.out" 2>&1; rc=$?
line="$(pi_run_line)"
case "$rc:$line" in
  *' agent-test'*|*' --pull '*) bad "a bound execHost run names no image and no --pull -- got $rc: $line" ;;
  "0:"*' --isolation process --idle '*" --exec-host $pi_bin") ok "a bound execHost run is --idle --exec-host with no image, under BRIG_VERIFY=require" ;;
  *) bad "a bound execHost run is --idle --exec-host with no image, under BRIG_VERIFY=require -- got $rc: $line $(cat "$pi/exechost.out")" ;;
esac
pi_brig rm --all -y > /dev/null 2>&1
: > "$pi/argv.log"
STUB_HULL_PROCESS_INIT=1 pi_brig run pi-exechost -d > "$pi/exechost.out" 2>&1; rc=$?
line="$(pi_run_line)"
case "$rc:$line" in
  *' --idle '*) bad "an execHost run on a hull that does not bind keeps the sleep -- got $rc: $line" ;;
  "0:"*' --exec-host /bin/sleep -- 2147483647') ok "an execHost run on a hull that does not bind keeps the sleep" ;;
  *) bad "an execHost run on a hull that does not bind keeps the sleep -- got $rc: $line $(cat "$pi/exechost.out")" ;;
esac
rm -f "$BRIG_PROFILE_DIR/pi-exechost.yaml"
pi_brig rm --all -y > /dev/null 2>&1
unset STUB_HULL_ISOLATION
rm -rf "$pi_bstate"

echo "== exit codes =="
# The documented set, checked end to end so the numbers a script keys on cannot
# drift from the README. Each verb here fails in a different way and the status
# is the whole point, so it is captured and compared rather than the message.
# A usage mistake is 2, kept apart from the general failure it used to share.
"$WORK/brig" run --nope claude > /dev/null 2>&1; rc=$?
[ "$rc" = 2 ] && ok "a usage error exits 2" || bad "a usage error exits 2 -- got $rc"
# A profile that does not exist is 3: "no such thing", not "it ran and failed".
"$WORK/brig" run nosuchprofile > /dev/null 2>&1; rc=$?
[ "$rc" = 3 ] && ok "an unknown profile exits 3" || bad "an unknown profile exits 3 -- got $rc"
# A runtime that is neither installed nor pinned is 4. run needs one to do its
# work, so unlike env and ls it fails rather than degrading.
PATH="" BRIG_RUNTIME_BIN= "$WORK/brig" run claude -d > /dev/null 2>&1; rc=$?
[ "$rc" = 4 ] && ok "a missing runtime exits 4" || bad "a missing runtime exits 4 -- got $rc"
# A runtime that is named and broken is the same class to a script: also 4.
BRIG_RUNTIME=podman "$WORK/brig" run claude -d > /dev/null 2>&1; rc=$?
[ "$rc" = 4 ] && ok "an unknown BRIG_RUNTIME exits 4" || bad "an unknown BRIG_RUNTIME exits 4 -- got $rc"
# So is a BRIG_RUNTIME_BIN pointing at nothing. It used to be taken on trust and
# reach the first exec, which failed as "cannot tell whether the sandbox is
# already running" with exit 1 and no mention of the variable that caused it.
out="$(BRIG_RUNTIME_BIN=/nonexistent "$WORK/brig" run claude -d 2>&1)"; rc=$?
[ "$rc" = 4 ] && ok "a BRIG_RUNTIME_BIN that is not there exits 4" || bad "a BRIG_RUNTIME_BIN that is not there exits 4 -- got $rc: $out"
case "$out" in
  *BRIG_RUNTIME_BIN*) ok "the refusal names BRIG_RUNTIME_BIN" ;;
  *) bad "the refusal names BRIG_RUNTIME_BIN -- got: $out" ;;
esac
# So is a hull older than the one this brig boots on, and it is refused before
# anything is verified, fetched or booted. `brew upgrade --cask brig` left hull
# 0.2.0 behind, the run failed at the boot bundle with 5, and doctor said ok
# (#791). The refusal names both versions and what to do, and doctor's runtime
# row fails with the same fix and exits 4 as the run does.
: > "$STUB_LOG"
out="$(STUB_HULL_VERSION=0.2.0 "$WORK/brig" run claude -d 2>&1)"; rc=$?
[ "$rc" = 4 ] && ok "a hull older than brig needs exits 4" \
  || bad "a hull older than brig needs exits 4 -- got $rc: $out"
case "$out" in
  *"is 0.2.0, and this brig needs hull 0.3.0 or later. Install hull 0.3.0 or later, then run brig again"*)
    ok "the refusal names the hull's version, the one brig needs, and what to install" ;;
  *) bad "the refusal names the hull's version, the one brig needs, and what to install -- got: $out" ;;
esac
grep -q '^argv: run \|^argv: assets ' "$STUB_LOG" \
  && bad "a hull older than brig needs was asked to boot or fetch: $(grep '^argv: run \|^argv: assets ' "$STUB_LOG")" \
  || ok "a hull older than brig needs is asked to boot and fetch nothing"
STUB_HULL_VERSION=0.2.0 "$WORK/brig" doctor > "$WORK/olddoctor.out" 2>&1; rc=$?
if [ "$rc" = 4 ] &&
   grep -q '^  !!  runtime   hull 0.2.0 at .*, older than the hull 0.3.0 this brig needs$' "$WORK/olddoctor.out" &&
   grep -q '^          install hull 0.3.0 or later$' "$WORK/olddoctor.out"; then
  ok "doctor fails a hull older than brig needs, with the fix, and exits 4"
else
  bad "doctor fails a hull older than brig needs, with the fix, and exits 4 -- got $rc: $(cat "$WORK/olddoctor.out")"
fi
# A credential a run required but could not resolve is 6. A profile of our own
# that declares a required secret nothing supplies fails at credential
# resolution, before the sandbox boots -- whether the store is absent (Linux) or
# present but empty (macOS), the class a script sees is the same.
mkdir -p "$BRIG_PROFILE_DIR"
cat > "$BRIG_PROFILE_DIR/needsecret.yaml" <<'YAML'
name: needsecret
image: docker.io/library/ubuntu:24.04
guestHome: /home/x
binary: bash
mem: 1024
cpus: 1
secrets:
  - name: NEEDSECRET_TOKEN
    required: true
YAML
"$WORK/brig" run needsecret -d > /dev/null 2>&1; rc=$?
[ "$rc" = 6 ] && ok "an unresolved required secret exits 6" \
  || bad "an unresolved required secret exits 6 -- got $rc"
rm -f "$BRIG_PROFILE_DIR/needsecret.yaml"
# A policy the backend cannot enforce is 7, kept apart from a boot that failed
# for any other reason. claude-code sets network: isolated, which vz and qemu
# refuse as well. The first runs leave BRIG_NETWORK unset, so the profile
# chooses the posture the way it does on a default run, and the policy refusal
# has to answer all the same.
mkdir -p "$WORK/cap-policies"
cat > "$WORK/cap-policies/no-net.yaml" <<'YAML'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: no-net
spec:
  egress:
    default: deny
    allow:
      - host: api.anthropic.com
YAML
export BRIG_POLICY_DIR="$WORK/cap-policies"
"$WORK/brig" policy attach no-net claude-code > /dev/null 2>&1 \
  || bad "a policy attaches to a profile for the exit 7 cases"
: > "$STUB_LOG"
for hv in vz qemu; do
  out="$(env -u BRIG_NETWORK BRIG_HYPERVISOR=$hv "$WORK/brig" run claude -d 2>&1)"; rc=$?
  [ "$rc" = 7 ] && ok "a policy $hv cannot enforce exits 7" \
    || bad "a policy $hv cannot enforce exits 7 -- got $rc: $(printf '%s\n' "$out" | tail -n 1)"
done
env -u BRIG_NETWORK "$WORK/brig" run --json claude -d > "$WORK/cap.json" 2> /dev/null; rc=$?
last="$(tail -n1 "$WORK/cap.json")"
case "$rc:$last" in
  '7:'*'"stage":"brig","exit":7'*) ok "run --json reports a policy vz cannot enforce as stage brig, exit 7" ;;
  *) bad "run --json reports a policy vz cannot enforce as stage brig, exit 7 -- got $rc: $last" ;;
esac
# The same refusal when a setting chose the network, and on the verb that only
# records a port.
"$WORK/brig" run claude -d > /dev/null 2>&1; rc=$?
[ "$rc" = 7 ] && ok "a policy vz cannot enforce exits 7 under BRIG_NETWORK=shared" \
  || bad "a policy vz cannot enforce exits 7 under BRIG_NETWORK=shared -- got $rc"
env -u BRIG_NETWORK "$WORK/brig" network publish claude 3000 > /dev/null 2>&1; rc=$?
[ "$rc" = 7 ] && ok "network publish under a policy vz cannot enforce exits 7" \
  || bad "network publish under a policy vz cannot enforce exits 7 -- got $rc"
grep -q '^argv: run' "$STUB_LOG" \
  && bad "a run refused with exit 7 reached the runtime" \
  || ok "a run refused with exit 7 reached no runtime"
"$WORK/brig" policy detach no-net claude-code > /dev/null 2>&1
export BRIG_POLICY_DIR="$WORK/no-policies"
# With no policy, the isolated network vz cannot give is a separate refusal,
# and it stays a 1: no policy is involved, and 7 would send a script looking
# for one.
out="$(env -u BRIG_NETWORK "$WORK/brig" run claude -d 2>&1)"; rc=$?
case "$rc:$out" in
  '1:'*'sets network: isolated'*) ok "an isolated network vz cannot give, with no policy, exits 1" ;;
  *) bad "an isolated network vz cannot give, with no policy, exits 1 -- got $rc: $(printf '%s\n' "$out" | tail -n 1)" ;;
esac
"$WORK/brig" rm --all -y > /dev/null 2>&1

echo "== flags =="
: > "$STUB_LOG"
"$WORK/brig" run claude --image ghcr.io/me/img:latest --home "$WORK/other" --mem 8192 --cpus 2 -d \
  > /dev/null 2>&1
grep -q -- '--mem 8192 --cpus 2' "$STUB_LOG" \
  && ok "--mem and --cpus reach the runtime" || bad "--mem and --cpus reach the runtime"
grep -q -- "--shared-dir $WORK/other:$GUEST_HOME" "$STUB_LOG" \
  && ok "--home overrides the workspace" || bad "--home overrides the workspace"
grep -q 'ghcr.io/me/img:latest' "$STUB_LOG" \
  && ok "--image overrides the image" || bad "--image overrides the image"
"$WORK/brig" rm --all -y > /dev/null 2>&1

echo "== ubuntu =="
# The command goes after --, because run's second bare word is the project
# directory now: for a shell profile the trailing words are the guest command,
# and -- is what still says so.
: > "$STUB_LOG"
"$WORK/brig" run ubuntu -- uname -a > /dev/null 2>&1
grep -qF -- '[--][bash][-lc]["$@"][bash][uname][-a]' "$STUB_LOG" \
  && ok "a shell profile runs the command in a shell" \
  || bad "a shell profile runs the command in a shell"
grep -q -- ':/root/work' "$STUB_LOG" \
  && ok "ubuntu mounts the workspace at /root/work" || bad "ubuntu mounts at /root/work"

echo "== agents =="
# YAML is the default spelling, and the header is what makes a printed agent a
# starting point rather than a puzzle.
"$WORK/brig" agent show claude-code > "$WORK/mine.yaml" 2>/dev/null
grep -q '^# A brig profile' "$WORK/mine.yaml" \
  && ok "show explains its own fields" || bad "show explains its own fields"
printf '\n# why: the vendored CLI needs a bigger guest\n' >> "$WORK/mine.yaml"
sed -i.bak 's/^name: claude-code$/name: mine/; s|ghcr.io/brig-sh/claude-code[^ ]*|docker.io/me/mine:latest|' \
  "$WORK/mine.yaml"
"$WORK/brig" agent import "$WORK/mine.yaml" > "$WORK/import.out" 2>&1 \
  && ok "an edited YAML export imports back" || bad "an edited YAML export imports back: $(cat "$WORK/import.out")"
grep -q 'why: the vendored CLI' "$BRIG_PROFILE_DIR/mine.yaml" 2>/dev/null \
  && ok "import keeps the comments you wrote" || bad "import keeps the comments you wrote"

# JSON still parses, since it is a subset of YAML.
printf '{"name":"jsonagent","image":"docker.io/me/j:latest","guestHome":"/home/j","binary":"j","mem":1024,"cpus":1}' \
  > "$WORK/j.json"
"$WORK/brig" agent import "$WORK/j.json" > /dev/null 2>&1 \
  && ok "a JSON profile still imports" || bad "a JSON profile still imports"
[ -f "$BRIG_PROFILE_DIR/jsonagent.json" ] \
  && ok "a JSON profile keeps its own extension" || bad "JSON profile keeps its extension"
profiles="$("$WORK/brig" agent ls 2>/dev/null)"
case "$profiles" in
  *"mine"*"(file)"*) ok "a profile of your own is listed, and marked" ;;
  *) bad "a profile of your own is listed -- got: $profiles" ;;
esac
grep -q 'cannot verify its signature' "$WORK/import.out" \
  && ok "import says an outside image cannot be verified" \
  || bad "import says an outside image cannot be verified: $(cat "$WORK/import.out")"
case "$profiles" in
  *bring-your-own-image*) ok "agent ls points at the image documentation" ;;
  *) bad "agent ls points at the image documentation" ;;
esac
# A name that would escape the profile directory, or collide with a path.
printf 'name: ../evil\nimage: i\nguestHome: /home/x\nbinary: x\nmem: 1\ncpus: 1\n' \
  | "$WORK/brig" agent import - > /dev/null 2>&1 \
  && bad "an unsafe profile name was accepted" || ok "an unsafe profile name is refused"
# A misspelled field would forward no credentials, which looks exactly like a
# broken sandbox.
printf 'name: typo\nimage: i\nguestHome: /home/x\nbinary: x\nmem: 1\ncpus: 1\nforwards: [GH_TOKEN]\n' \
  | "$WORK/brig" agent import - > /dev/null 2>&1 \
  && bad "a misspelled field was accepted" || ok "a misspelled field is refused"

# The built-ins are embedded, so nothing is pre-seeded: every profile comes from
# the binary until you put a file there yourself.
[ -f "$BRIG_PROFILE_DIR/claude-code.yaml" ] \
  && bad "brig pre-seeded the profile directory" \
  || ok "brig does not pre-seed the profile directory"

# show writes the file brig ships, comments and all -- that is what makes
# "start from the closest agent" work rather than handing back a struct dump.
# It goes to stdout, which is also how you get a copy anywhere other than the
# profile directory.
"$WORK/brig" agent show codex > "$WORK/codex.yaml" 2>/dev/null
grep -q 'metered path' "$WORK/codex.yaml" 2>/dev/null \
  && ok "show keeps the comments explaining the deny list" \
  || bad "show keeps the comments explaining the deny list"

# show prints one agent and writes nothing, so a second word is the old
# `brig export <p> <name>` habit rather than a destination. It says which
# command took that job over.
"$WORK/brig" agent show codex spare > "$WORK/showdest.out" 2>&1 \
  && bad "agent show took a destination" || ok "agent show refuses a destination"
grep -q 'brig agent new spare --from codex' "$WORK/showdest.out" \
  && ok "agent show names the command that copies one" \
  || bad "agent show names the command that copies one: $(cat "$WORK/showdest.out")"
[ -f "$BRIG_PROFILE_DIR/spare.yaml" ] \
  && bad "agent show wrote a file" || ok "agent show wrote nothing"

# new copies an agent, so it has to be told which one.
"$WORK/brig" agent new lonely > "$WORK/nofrom.out" 2>&1 \
  && bad "agent new was accepted without --from" || ok "agent new needs --from"
grep -q -- '--from' "$WORK/nofrom.out" \
  && ok "agent new names the flag it wants" \
  || bad "agent new names the flag it wants: $(cat "$WORK/nofrom.out")"

# A destination is a name and nothing else. brig writes one directory, so a
# path -- or a typo that looks like one -- is refused rather than honoured.
"$WORK/brig" agent export codex "$WORK/escape.yaml" > /dev/null 2>&1 \
  && bad "export wrote to a path outside the profile directory" \
  || ok "export refuses a path destination"
[ -f "$WORK/escape.yaml" ] \
  && bad "export wrote outside the profile directory" \
  || ok "export writes the profile directory and nowhere else"

# A bare destination is a name, and brig resolves it in the profile directory.
"$WORK/brig" agent export codex bare > /dev/null 2>&1
[ -f "$BRIG_PROFILE_DIR/bare.yaml" ] \
  && ok "a bare export destination lands in the profile directory" \
  || bad "a bare export destination lands in the profile directory"
"$WORK/brig" agent export codex bare > /dev/null 2>&1 \
  && bad "export overwrote an existing file" \
  || ok "export refuses to overwrite without --force"
"$WORK/brig" agent export codex bare --force > /dev/null 2>&1 \
  && ok "--force overwrites" || bad "--force overwrites"
# A mistyped flag must not become a file name.
"$WORK/brig" agent export codex --jsonn > /dev/null 2>&1 \
  && bad "a mistyped flag was taken as a destination" \
  || ok "a mistyped flag is refused rather than written"
ls "$BRIG_PROFILE_DIR" | grep -q -- '--json' \
  && bad "a file was written for a mistyped flag" \
  || ok "no file is written for a mistyped flag"
# The destination is the name written into the file, and a profile of that name
# wins the lookup over an alias -- so exporting onto one would take every
# `brig run claude` from claude-code.
"$WORK/brig" agent export claude-code claude > /dev/null 2>&1 \
  && bad "export wrote a profile named after an alias" \
  || ok "export refuses a destination that is an alias"
[ -f "$BRIG_PROFILE_DIR/claude.yaml" ] \
  && bad "the aliased destination was written anyway" \
  || ok "no file is written for an aliased destination"
# Asking for help is not a mistake, though the flag package calls it an error.
"$WORK/brig" agent rm --help > "$WORK/rmhelp.out" 2>&1 \
  && ok "agent rm --help exits 0" \
  || bad "agent rm --help exits 0: $(cat "$WORK/rmhelp.out")"
grep -q 'brig agent rm' "$WORK/rmhelp.out" \
  && ok "agent rm --help prints the usage" \
  || bad "agent rm --help prints the usage: $(cat "$WORK/rmhelp.out")"
# Every top-level verb answers a help request, and the two spellings --
# `brig <verb> --help` / -h and `brig help <verb>` -- print the same text.
# stdout alone is compared: `help <verb>` loads the profiles first, so a notice
# about one of them can precede the usage on stderr.
for v in run sh info rm stop ls logs doctor version; do
  "$WORK/brig" "$v" --help > "$WORK/vhelp.out" 2>&1 \
    && ok "brig $v --help exits 0" \
    || bad "brig $v --help exits 0: $(cat "$WORK/vhelp.out")"
  grep -q -- "brig $v" "$WORK/vhelp.out" \
    && ok "brig $v --help prints its usage" \
    || bad "brig $v --help prints its usage: $(cat "$WORK/vhelp.out")"
  "$WORK/brig" "$v" -h > "$WORK/vhelp-h.out" 2>/dev/null \
    && ok "brig $v -h exits 0" \
    || bad "brig $v -h exits 0: $(cat "$WORK/vhelp-h.out")"
  cmp -s "$WORK/vhelp.out" "$WORK/vhelp-h.out" \
    && ok "brig $v -h prints the same text as --help" \
    || bad "brig $v -h prints the same text as --help"
  "$WORK/brig" help "$v" > "$WORK/vhelp-help.out" 2>/dev/null \
    && ok "brig help $v exits 0" \
    || bad "brig help $v exits 0: $(cat "$WORK/vhelp-help.out")"
  cmp -s "$WORK/vhelp.out" "$WORK/vhelp-help.out" \
    && ok "brig help $v prints the same text as --help" \
    || bad "brig help $v prints the same text as --help"
done
# rm resolves the name inside the file, not the file name: rename what
# bare.yaml declares, and codex is the word that reaches it. Nothing is deleted
# for that word without a question first, though -- the file it would take is
# not the file anyone named, and stdin here has nobody on it to ask.
sed 's/^name: bare$/name: codex/' "$BRIG_PROFILE_DIR/bare.yaml" > "$WORK/bare.yaml"
cp "$WORK/bare.yaml" "$BRIG_PROFILE_DIR/bare.yaml"
"$WORK/brig" agent rm codex < /dev/null > "$WORK/rm.out" 2>&1 \
  && bad "rm deleted a file nobody named, without asking" \
  || ok "rm refuses to delete a file you did not name with no terminal to ask on"
grep -q 'bare.yaml' "$WORK/rm.out" \
  && ok "rm names the file it would delete" \
  || bad "rm names the file it would delete: $(cat "$WORK/rm.out")"
[ -f "$BRIG_PROFILE_DIR/bare.yaml" ] \
  && ok "the file nobody named is still there" \
  || bad "the file nobody named was deleted anyway"
"$WORK/brig" agent rm codex -y < /dev/null > /dev/null 2>&1
[ -f "$BRIG_PROFILE_DIR/bare.yaml" ] \
  && bad "rm did not resolve the profile inside the file" \
  || ok "rm resolves the profile a file declares, not its file name"

# Two files can declare one profile, because a file need not be named after the
# profile in it. brig says which won, and rm takes both -- removing only the
# winner would promote the other and leave the profile listed.
"$WORK/brig" agent export codex dup > /dev/null 2>&1
sed 's/^name: dup$/name: dupagent/' "$BRIG_PROFILE_DIR/dup.yaml" > "$WORK/dup2.yaml"
cp "$WORK/dup2.yaml" "$BRIG_PROFILE_DIR/dup.yaml"
cp "$WORK/dup2.yaml" "$BRIG_PROFILE_DIR/dupother.yaml"
"$WORK/brig" agent ls > "$WORK/dup.out" 2>&1
grep -q 'duplicate profile name' "$WORK/dup.out" \
  && ok "two files claiming one profile are reported" \
  || bad "two files claiming one profile are reported: $(cat "$WORK/dup.out")"
# -y: neither file is named after the profile they both declare, and rm asks
# before deleting a file the argument did not name.
"$WORK/brig" agent rm dupagent -y < /dev/null > /dev/null 2>&1
{ [ -f "$BRIG_PROFILE_DIR/dup.yaml" ] || [ -f "$BRIG_PROFILE_DIR/dupother.yaml" ]; } \
  && bad "rm left a file still declaring the profile" \
  || ok "rm takes every file declaring the profile"

# A file of your own shadows the built-in, and the listing says so rather than
# leaving you to wonder which image is booting.
"$WORK/brig" agent export claude-code claude-code > /dev/null 2>&1
sed -i.bak 's|ghcr.io/brig-sh/claude-code:[^ ]*|docker.io/me/pinned:latest|' \
  "$BRIG_PROFILE_DIR/claude-code.yaml"
rm -f "$BRIG_PROFILE_DIR/claude-code.yaml.bak"
case "$("$WORK/brig" agent ls 2>/dev/null)" in
  *"overrides built-in"*) ok "a file shadowing a built-in is marked as one" ;;
  *) bad "a file shadowing a built-in is marked as one" ;;
esac
rm -f "$BRIG_PROFILE_DIR/claude-code.yaml"

# edit needs a file. A built-in has none, and nothing is created for it.
EDITOR=true "$WORK/brig" agent edit codex > "$WORK/edit.out" 2>&1 \
  && bad "agent edit accepted a built-in" || ok "agent edit refuses a built-in"
grep -q 'built in' "$WORK/edit.out" \
  && ok "agent edit says how to make a file" \
  || bad "agent edit says how to make a file: $(cat "$WORK/edit.out")"
grep -q 'brig agent new codex --from codex' "$WORK/edit.out" \
  && ok "agent edit names the command that makes one" \
  || bad "agent edit names the command that makes one: $(cat "$WORK/edit.out")"
[ -f "$BRIG_PROFILE_DIR/codex.yaml" ] \
  && bad "agent edit created a file for a built-in" \
  || ok "agent edit creates nothing for a built-in"

# ...and opens one that exists, honouring the editor's own arguments.
mkdir -p "$WORK/bin"
cat > "$WORK/bin/fake-editor" <<'EDIT'
#!/bin/sh
printf '\n# edited by the smoke test\n' >> "$1"
EDIT
chmod +x "$WORK/bin/fake-editor"
EDITOR="$WORK/bin/fake-editor" "$WORK/brig" agent edit mine > /dev/null 2>&1 \
  && ok "agent edit opens a file-backed profile" \
  || bad "agent edit opens a file-backed profile"
grep -q 'edited by the smoke test' "$BRIG_PROFILE_DIR/mine.yaml" \
  && ok "agent edit saves what the editor wrote" \
  || bad "agent edit saves what the editor wrote"

# The recipe brig prints, end to end: copy the closest built-in under a name of
# your own, edit it, run it, remove it by the name you chose. Every step
# addresses the name the person picked, which is why new writes that name into
# the file rather than leaving the profile called what it was copied from.
"$WORK/brig" agent new mytool --from claude-code > /dev/null 2>&1
grep -q '^name: mytool$' "$BRIG_PROFILE_DIR/mytool.yaml" 2>/dev/null \
  && ok "agent new writes the name it was given into the file" \
  || bad "agent new writes the name it was given into the file"
grep -q '^name: claude-code$' "$BRIG_PROFILE_DIR/mytool.yaml" 2>/dev/null \
  && bad "the copy still declares the agent it came from" \
  || ok "the copy no longer declares the agent it came from"
grep -q 'outrank' "$BRIG_PROFILE_DIR/mytool.yaml" 2>/dev/null \
  && ok "a renamed copy still carries the comments" \
  || bad "a renamed copy still carries the comments"
EDITOR="$WORK/bin/fake-editor" "$WORK/brig" agent edit mytool > /dev/null 2>&1 \
  && ok "the copy edits under the name it was given" \
  || bad "the copy edits under the name it was given"
: > "$STUB_LOG"
"$WORK/brig" run mytool --home "$WORK/ws-mytool" -p hi > /dev/null 2>&1
grep -q -- '--name brig-mytool' "$STUB_LOG" \
  && ok "the copy runs under the name it was given" \
  || bad "the copy runs under the name it was given"
grep -q -- '-- claude -p hi' "$STUB_LOG" \
  && ok "the run is the agent it was copied from, renamed" \
  || bad "the run is the agent it was copied from, renamed"
# rm refuses while a sandbox of the profile is up (#367). Once the file is
# gone, `brig rm mytool` answers "unknown profile" and the sandbox is left for
# `rm --all`. So it names the `brig rm` to run first, and deletes nothing.
"$WORK/brig" agent rm mytool < /dev/null > "$WORK/rm-busy.out" 2>&1 \
  && bad "agent rm removed a profile its sandbox still uses" \
  || ok "agent rm refuses while a sandbox of the profile exists"
[ -f "$BRIG_PROFILE_DIR/mytool.yaml" ] \
  && ok "the refused rm leaves the file in place" \
  || bad "the refused rm deleted the file anyway"
grep -q 'brig rm mytool' "$WORK/rm-busy.out" \
  && ok "the refusal names the brig rm to run first" \
  || bad "the refusal names the brig rm to run first: $(cat "$WORK/rm-busy.out")"
"$WORK/brig" rm mytool > /dev/null 2>&1 \
  && ok "brig rm removes the sandbox the refusal named" \
  || bad "brig rm removes the sandbox the refusal named"
"$WORK/brig" agent rm mytool < /dev/null > /dev/null 2>&1
[ -f "$BRIG_PROFILE_DIR/mytool.yaml" ] \
  && bad "rm did not remove the copy under the name it was given" \
  || ok "rm removes the copy under the name it was given, asking nothing"
"$WORK/brig" rm --all -y > /dev/null 2>&1

# v0.5.0 removed the spellings that had printed a notice since v0.2. Each is
# now a usage error, exit 2, that names the spelling to use instead and does
# nothing else.
#
# The replacement is matched as a whole command line, because that is what a
# reader pastes.
"$WORK/brig" agent new dep --from codex > /dev/null 2>&1
while IFS='|' read -r line replacement; do
  [ -n "$line" ] || continue
  # shellcheck disable=SC2086 -- the table holds whole command lines.
  "$WORK/brig" $line < /dev/null > "$WORK/dep.out" 2>&1
  rc=$?
  [ "$rc" = 2 ] \
    && ok "brig $line is a usage error" \
    || bad "brig $line is a usage error -- exit $rc: $(cat "$WORK/dep.out")"
  grep -q "was removed; use \`$replacement\`" "$WORK/dep.out" \
    && ok "brig $line names $replacement" \
    || bad "brig $line names $replacement -- got: $(cat "$WORK/dep.out")"
done <<'TABLE'
profiles|brig agent ls
policies|brig policy ls
agents|brig agent ls
profile ls|brig agent <verb>
profile list|brig agent <verb>
profile export codex|brig agent <verb>
profile import codex.yaml|brig agent <verb>
profile edit dep|brig agent <verb>
profile rm dep -y|brig agent <verb>
template ls|brig agent <verb>
template edit mine|brig agent <verb>
agent list|brig agent ls
agent save codex|brig agent export
agent load codex.yaml|brig agent import
policy list|brig policy ls
secret list|brig secret ls
secret rm dep -y|brig secret delete
export codex|brig agent export
import codex.yaml|brig agent import
create claude|brig run -d <ref>
env claude|brig info <ref>
reset -y|brig rm --all
TABLE
# The refusals did nothing: the copy the table tried to remove is still there.
[ -f "$BRIG_PROFILE_DIR/dep.yaml" ] \
  && ok "the removed spellings removed no profile" \
  || bad "the removed spellings removed no profile"
"$WORK/brig" agent rm dep -y < /dev/null > /dev/null 2>&1

# And the current spellings say nothing. A notice on a command that is not
# going anywhere is how a reader learns to ignore the ones that are.
for line in "agent ls" "agent show codex" "policy ls"; do
  # shellcheck disable=SC2086 -- $line is a command line, not a word.
  "$WORK/brig" $line > "$WORK/cur.out" 2>&1
  grep -q 'is now' "$WORK/cur.out" \
    && bad "brig $line printed a deprecation notice: $(cat "$WORK/cur.out")" \
    || ok "brig $line printed no deprecation notice"
done

echo "== image verification =="
# A stub cosign, so the decision table is exercised without a network.
mkdir -p "$WORK/bin"
cat > "$WORK/bin/cosign" <<'COSIGN'
#!/bin/bash
# `triangulate <ref>` names the signature tag for the digest a reference
# resolves to, which is how brig learns the digest to verify and boot. cosign v3
# opens every triangulate with a deprecation warning on stderr, so this does too.
if [ "$1" = triangulate ]; then
  echo "Command \"triangulate\" is deprecated, triangulate will be removed in v4.0.0; use 'cosign tree' or 'cosign download signature' instead" >&2
  if [ "${COSIGN_DENY:-0}" = 1 ]; then
    echo "Error: GET https://ghcr.io/token?scope=repository%3Abrig-sh%2Fclaude-code%3Apull&service=ghcr.io: DENIED: requested access to the resource is denied" >&2
    exit 1
  fi
  printf '%s:sha256-%s.sig\n' "${2%%:*}" "$(printf 'a%.0s' $(seq 64))"
  exit 0
fi
[ "${COSIGN_FAIL:-0}" = 1 ] && { echo "Error: no matching signatures"; exit 1; }
exit 0
COSIGN
chmod +x "$WORK/bin/cosign"
export BRIG_COSIGN_BIN="$WORK/bin/cosign"
# The boot-asset digest check reads the verified bundle's manifest over https.
# A proxy on a closed port keeps that request on this machine, so it fails at
# once, and hull's provenance record beside the stand-ins is read instead. It
# names the digest the stub cosign resolves and the sha256 of "stand-in\n".
export HTTPS_PROXY=http://127.0.0.1:9
standin=f5f8eeae987b3e68b4592b2c02ba1dd277eba1fbfa716c3c829c7dbb513a2773
bundle="sha256:$(printf 'a%.0s' $(seq 64))"
cat > "$WORK/assets/provenance.json" <<PROVENANCE
{"digest":"$bundle","verifiedDigest":"$bundle","files":{
  "Image":{"sha256":"$standin"},"bzImage":{"sha256":"$standin"},
  "container-initrd":{"sha256":"$standin"}}}
PROVENANCE

fresh() { "$WORK/brig" stop claude > /dev/null 2>&1; }

fresh
# A signature that checks out is narration, not a warning: there is nothing for
# anyone to act on, so it sits behind --verbose. The default run below
# asserts the other half -- that the line is gone from the output a person gets
# without asking for detail -- and everything else this section checks is a
# refusal or a gap, which stays on screen either way.
out="$(BRIG_VERIFY=warn "$WORK/brig" --verbose run claude -p hi 2>&1)"
case "$out" in
  *"signature verified"*) ok "a signature that checks out is reported under --verbose" ;;
  *) bad "a signature that checks out is reported under --verbose -- got: $out" ;;
esac
fresh
out="$(BRIG_VERIFY=warn "$WORK/brig" run claude -p hi 2>&1)"
case "$out" in
  *"signature verified"*) bad "a default run reported the per-check detail -- got: $out" ;;
  *) ok "a default run holds back the per-check detail" ;;
esac
grep 'argv: run ' "$STUB_LOG" | tail -1 | grep -q '@sha256:' \
  && ok "the verified digest is what hull was told to boot" \
  || bad "hull was told to boot the tag, not the verified digest: $(grep 'argv: run ' "$STUB_LOG" | tail -1)"

# What booted stays readable after the run: `brig --json ls` carries the digest
# hull was told to boot and the decision it was booted under.
"$WORK/brig" --json ls > "$WORK/boot-ls.json" 2>/dev/null
case "$(tr -d ' \n' < "$WORK/boot-ls.json")" in
  *'"boot":{'*'"digest":"sha256:aaaa'*'"mode":"warn","outcome":"verified"'*) ok "ls names the booted digest and the signature decision" ;;
  *) bad "ls names the booted digest and the signature decision -- got: $(cat "$WORK/boot-ls.json")" ;;
esac

# What the default run gets instead of the detail is the outcome, in one line.
# One line for the whole step, not one per check. The registry is out of reach
# here, so the stand-ins match only hull's record beside them, and that record
# does not verify them: the summary names the image alone, and one line says
# why the boot assets are missing from it.
case "$out" in
  *"boot assets verified"*) bad "hull's record verified the boot assets -- got: $out" ;;
  *"brig: image verified"*) ok "a default run says verification held" ;;
  *) bad "a default run says verification held -- got: $out" ;;
esac
case "$out" in
  *"only hull's provenance record lists them"*) ok "a match with hull's record alone is not a verification" ;;
  *) bad "a match with hull's record alone is not a verification -- got: $out" ;;
esac
# The policy that outcome held under is the envelope's VERIFY row, which
# --verbose carries. Stating neither would leave "it verified" to be inferred
# from an absence, on the one subject where a reader must never have to.
fresh
out="$(BRIG_VERIFY=warn "$WORK/brig" --verbose run claude -p hi 2>&1)"
case "$out" in
  *"VERIFY       warn"*) ok "the envelope names the verify mode" ;;
  *) bad "the envelope names the verify mode -- got: $out" ;;
esac

# -q takes the outcome with everything else between an identifier and an error.
fresh
out="$(BRIG_VERIFY=warn "$WORK/brig" -q run claude -p hi 2>&1)"
case "$out" in
  *" verified"*) bad "brig -q printed the verification outcome -- got: $out" ;;
  *) ok "brig -q drops the verification outcome" ;;
esac

# But a verification PROBLEM is never suppressed, -q included. It is the one
# claim brig exists to make, and the caller that asked for silence is the
# unattended one where an unchecked image matters most.
fresh
out="$(BRIG_VERIFY=off "$WORK/brig" -q run claude -p hi 2>&1)"
case "$out" in
  *"BRIG_VERIFY=off"*) ok "brig -q still says nothing checked the image" ;;
  *) bad "brig -q hid that the image was never checked -- got: $out" ;;
esac
# A hull too old to boot by digest, before 0.1.0-rc23, is older than the
# hull this brig boots on at all, and is refused before the verify (see "exit
# codes"). So the run no longer reaches the caveat that it boots the tag; the
# unit tests of verifyImage hold that notice for a runtime that cannot pin.
# And an ordinary warning is still an ordinary warning: the level means
# verification, not "important", or -q is back to printing what it suppresses.
fresh
out="$(GH_TOKEN='op://vault/item/field' "$WORK/brig" -q run claude -p hi 2>&1)"
case "$out" in
  *"unresolved secret reference"*) bad "brig -q printed an ordinary warning -- got: $out" ;;
  *) ok "brig -q still drops an ordinary warning" ;;
esac

# And nothing is claimed when nothing was checked. Off says so itself, in the
# default output, and a run that added "verified" beside it would be false.
fresh
out="$(BRIG_VERIFY=off "$WORK/brig" run claude -p hi 2>&1)"
case "$out" in
  *" verified"*) bad "BRIG_VERIFY=off claimed something verified -- got: $out" ;;
  *) ok "BRIG_VERIFY=off claims no verification" ;;
esac
# Exactly once, whichever half says it. The default run has no envelope, so
# the standalone line carries the fact; a --verbose run has the VERIFY row, so
# the standalone line stands down. A fact stated twice is one a reader skips.
count=$(printf '%s\n' "$out" | grep -c 'BRIG_VERIFY=off')
[ "$count" = 1 ] \
  && ok "BRIG_VERIFY=off is stated exactly once by default" \
  || bad "BRIG_VERIFY=off stated $count times by default -- got: $out"
fresh
out="$(BRIG_VERIFY=off "$WORK/brig" --verbose run claude -p hi 2>&1)"
case "$out" in
  *"VERIFY       off"*) ok "the envelope names the mode when checking is off" ;;
  *) bad "the envelope names the mode when checking is off -- got: $out" ;;
esac
count=$(printf '%s\n' "$out" | grep -c 'BRIG_VERIFY=off')
[ "$count" = 1 ] \
  && ok "BRIG_VERIFY=off is stated exactly once under --verbose" \
  || bad "BRIG_VERIFY=off stated $count times under --verbose -- got: $out"

# The log is emptied first, so what it holds is this run's alone: fresh
# stops a sandbox and leaves the lines of the runs before it there.
fresh
: > "$STUB_LOG"
out="$(STUB_HULL_VERSION=0.1.0-rc21 BRIG_VERIFY=warn "$WORK/brig" run claude -p hi 2>&1)"; rc=$?
case "$rc:$out" in
  '4:'*"is 0.1.0-rc21, and this brig needs hull 0.3.0 or later"*) ok "a hull too old to boot by digest is refused" ;;
  *) bad "a hull too old to boot by digest is refused -- got $rc: $out" ;;
esac
grep -q '^argv: run ' "$STUB_LOG" \
  && bad "a hull too old to boot by digest was booted: $(grep '^argv: run ' "$STUB_LOG")" \
  || ok "a hull too old to boot by digest is not booted, so it is handed no digest"

fresh
out="$(BRIG_VERIFY=warn COSIGN_FAIL=1 "$WORK/brig" run claude -p hi 2>&1)"; rc=$?
case "$out" in
  *"DID NOT VERIFY"*) ok "a bad signature on our own image is reported" ;;
  *) bad "a bad signature is reported -- got: $out" ;;
esac
# A boot refused over verification has its own documented code, so a script can
# tell it apart from a run that started and failed.
[ "$rc" = 5 ] && ok "a bad signature stops the boot (exit 5) with no terminal to ask" \
  || bad "a bad signature stops the boot with exit 5 -- got $rc"

# A resolve that fails gives cosign's reason. The deprecation warning cosign
# prints first is not one, and brig quoted it as the reason the registry was
# not reachable.
fresh
out="$(BRIG_VERIFY=require COSIGN_DENY=1 "$WORK/brig" run claude -p hi 2>&1)"; rc=$?
case "$out" in
  *"is deprecated"*) bad "a failed resolve quoted cosign's deprecation warning -- got: $out" ;;
  *"DENIED"*) ok "a failed resolve gives cosign's reason, not its deprecation warning" ;;
  *) bad "a failed resolve gives cosign's reason -- got: $out" ;;
esac
[ "$rc" = 5 ] && ok "require refuses an image it cannot resolve (exit 5)" \
  || bad "require refuses an image it cannot resolve with exit 5 -- got $rc"

fresh
out="$(BRIG_VERIFY=warn BRIG_IMAGE=docker.io/library/ubuntu:24.04 \
  "$WORK/brig" run claude -p hi 2>&1)"; rc=$?
case "$out" in
  *"not published by brig-sh"*) ok "a third-party image warns" ;;
  *) bad "a third-party image warns -- got: $out" ;;
esac
[ "$rc" = 0 ] && ok "a third-party image still boots" || bad "a third-party image was blocked"
# And its record says what the check found, which is not a verification.
"$WORK/brig" --json ls > "$WORK/boot-ls.json" 2>/dev/null
case "$(tr -d ' \n' < "$WORK/boot-ls.json")" in
  *'"ref":"docker.io/library/ubuntu:24.04"'*'"outcome":"not-ours"'*) ok "ls records a third-party boot as not-ours" ;;
  *) bad "ls records a third-party boot as not-ours -- got: $(cat "$WORK/boot-ls.json")" ;;
esac

fresh
out="$(BRIG_VERIFY=require BRIG_IMAGE=docker.io/library/ubuntu:24.04 \
  "$WORK/brig" run claude -p hi 2>&1)"; rc=$?
[ "$rc" = 5 ] && ok "require refuses what it cannot check (exit 5)" \
  || bad "require refuses what it cannot check with exit 5 -- got $rc"
# A refused boot records nothing, so ls never names an image that did not boot.
fresh
BRIG_VERIFY=require BRIG_IMAGE=registry.example.com/refused/agent:1 \
  "$WORK/brig" run claude -p hi > /dev/null 2>&1; rc=$?
"$WORK/brig" --json ls > "$WORK/boot-ls.json" 2>/dev/null
if [ "$rc" = 5 ] && ! grep -q 'registry.example.com/refused' "$WORK/boot-ls.json"; then
  ok "a refused boot leaves no boot record"
else
  bad "a refused boot leaves no boot record -- got $rc: $(cat "$WORK/boot-ls.json")"
fi

# The kernel and initrd are compared with the bundle that verified. Here the
# record beside them is for another bundle. BRIG_BOOT_ASSETS names the
# directory, so warn states the difference and boots, and require refuses.
mkdir -p "$WORK/other-assets"
cp "$WORK/assets/Image" "$WORK/assets/bzImage" "$WORK/assets/container-initrd" "$WORK/other-assets/"
other="sha256:$(printf 'b%.0s' $(seq 64))"
printf '{"digest":"%s","verifiedDigest":"%s","files":{}}\n' "$other" "$other" \
  > "$WORK/other-assets/provenance.json"
fresh
out="$(BRIG_VERIFY=warn BRIG_BOOT_ASSETS="$WORK/other-assets" "$WORK/brig" run claude -p hi 2>&1)"; rc=$?
case "$out" in
  *"not the bundle that verified"*) ok "warn states that a named directory is not the verified bundle" ;;
  *) bad "warn states that a named directory is not the verified bundle -- got: $out" ;;
esac
case "$out" in
  *"boot assets verified"*) bad "the summary named boot assets that did not match -- got: $out" ;;
  *) ok "the summary leaves out boot assets that did not match" ;;
esac
[ "$rc" = 0 ] && ok "warn boots a named directory that differs" || bad "warn refused a named directory -- got $rc"
fresh
out="$(BRIG_VERIFY=require BRIG_BOOT_ASSETS="$WORK/other-assets" "$WORK/brig" run claude -p hi 2>&1)"; rc=$?
case "$out" in
  *"not the bundle that verified"*"BRIG_VERIFY=require"*) ok "require names the bundle difference it refuses" ;;
  *) bad "require names the bundle difference it refuses -- got: $out" ;;
esac
[ "$rc" = 5 ] && ok "require refuses a named directory that is not the verified bundle (exit 5)" \
  || bad "require refuses a named directory that differs with exit 5 -- got $rc: $out"

unset BRIG_COSIGN_BIN HTTPS_PROXY
export BRIG_VERIFY=off
# The built-in profiles boot generically now, which means brig wants a kernel
# and an initrd before it starts anything. Point it at a pair of stand-ins: the
# stub runtime never reads them, and without this every run would try to
# download the real bundle from a registry -- on a CI runner, for a test that
# is about argv.
mkdir -p "$WORK/assets"
: > "$WORK/assets/Image"
: > "$WORK/assets/bzImage"
: > "$WORK/assets/container-initrd"
printf 'stand-in\n' > "$WORK/assets/Image"
printf 'stand-in\n' > "$WORK/assets/bzImage"
printf 'stand-in\n' > "$WORK/assets/container-initrd"
export BRIG_BOOT_ASSETS="$WORK/assets"
# The built-in profiles ask for hvi, and brig starts a network gateway for it
# before booting anything. Most cases here are about what reaches argv and have
# no use for one, so the fixture explicitly uses vz and shared. The network
# cases above exercise the isolated default and policy gateway separately.
export BRIG_HYPERVISOR=vz
export BRIG_NETWORK=shared

echo "== sh =="
: > "$STUB_LOG"
"$WORK/brig" sh claude echo hi there > /dev/null 2>"$WORK/shell.err"
grep -qF -- '[--][bash][-lc]["$@"][bash][echo][hi][there]' "$STUB_LOG" \
  && ok "a trailing command reaches bash as its own arguments" \
  || bad "a trailing command reaches bash as its own arguments"
grep -q '^SANDBOX ' "$WORK/shell.err" \
  && bad "sh printed the envelope" || ok "sh does not print the envelope"

# -c asks for the one parse the plain form never does: the script reaches bash
# as a single word, for the login shell to read in the guest.
: > "$STUB_LOG"
"$WORK/brig" sh claude -c 'echo hi | wc -l' > /dev/null 2>&1
grep -qF -- '[--][bash][-lc][echo hi | wc -l]' "$STUB_LOG" \
  && ok "sh -c hands the script to the login shell as one word" \
  || bad "sh -c hands the script to the login shell as one word -- got: $(grep '^words:' "$STUB_LOG" | tail -1)"

# A script typed as one word still runs as a command name, and brig names -c
# before it does.
"$WORK/brig" sh claude 'echo hi | wc -l' > /dev/null 2>"$WORK/shhint.err"
grep -qF 'put -c in front of it' "$WORK/shhint.err" \
  && ok "a one-word script gets the -c hint" \
  || bad "a one-word script gets the -c hint -- got: $(cat "$WORK/shhint.err")"

# And with no command it is a login shell. One verb, and which of the two you
# get is said by whether you typed a command -- not by which word you reached
# for, which is what exec and shell made you choose.
: > "$STUB_LOG"
"$WORK/brig" sh claude > /dev/null 2>&1
grep -q -- '-- bash -l$' "$STUB_LOG" \
  && ok "sh with no command opens a login shell" \
  || bad "sh with no command opens a login shell -- got: $(grep '^argv: exec' "$STUB_LOG" | tail -1)"

echo "== retired spellings =="
# brig exec is the one retired spelling left: it still works and says what
# replaces it, and names no release, because it stays until brig sh can pipe a
# command's output (#335).
retired() {
  local want="$1"; shift
  local line="brig $*"
  "$WORK/brig" "$@" > "$WORK/retired.out" 2>&1
  local rc=$?
  case "$rc" in
    2|3) bad "$line was refused -- rc $rc: $(cat "$WORK/retired.out")" ;;
    *)   ok "$line still works" ;;
  esac
  grep -q "is now \`$want\`" "$WORK/retired.out" \
    && ok "$line names $want as its replacement" \
    || bad "$line names $want -- got: $(cat "$WORK/retired.out")"
}
"$WORK/brig" run claude -d > /dev/null 2>&1
retired 'brig sh' exec claude -- true
grep -q 'removed in' "$WORK/retired.out" \
  && bad "brig exec names a release -- got: $(cat "$WORK/retired.out")" \
  || ok "brig exec names no release"
# A removed spelling is the other end of that: refused as a usage error that
# names its replacement, with nothing asked of the runtime.
removed() {
  local want="$1"; shift
  local line="brig $*"
  : > "$STUB_LOG"
  "$WORK/brig" "$@" > "$WORK/removed.out" 2>&1
  local rc=$?
  [ "$rc" = 2 ] \
    && ok "$line is a usage error" \
    || bad "$line exited $rc, want 2 -- got: $(cat "$WORK/removed.out")"
  grep -qF "use \`$want\`" "$WORK/removed.out" \
    && ok "$line names $want" \
    || bad "$line names $want -- got: $(cat "$WORK/removed.out")"
  [ -s "$STUB_LOG" ] \
    && bad "$line reached the runtime: $(cat "$STUB_LOG")" \
    || ok "$line starts nothing"
}
removed 'brig sh <ref> [command...]' shell claude echo hi
removed 'brig info <ref>' env claude
removed 'brig run -d <ref>' create claude
removed 'brig rm --all' reset -y
removed '<agent>@<label>' run --name retn claude -d
removed '<agent>@<label>' run -n retn claude -d
removed '--image' run -t ghcr.io/me/img:latest claude -d
removed '--mem' run -m 8192 claude -d
"$WORK/brig" rm --all -y > /dev/null 2>&1

echo "== what a run says =="
# By default, print what the user has to act on. brig's own progress and the
# runtime's own output wait for --verbose; -q is identifiers and errors.
"$WORK/brig" rm --all -y > /dev/null 2>&1
: > "$STUB_LOG"
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret \
  "$WORK/brig" run claude -d > "$WORK/say.out" 2> "$WORK/say.err"
grep -q '^SANDBOX ' "$WORK/say.err" \
  && bad "a default run printed the envelope -- got: $(cat "$WORK/say.err")" \
  || ok "a default run prints no envelope"
grep -q 'starting sandbox' "$WORK/say.err" \
  && bad "a default run narrated the boot -- got: $(cat "$WORK/say.err")" \
  || ok "a default run does not narrate the boot"
grep -q 'pulling ghcr.io' "$WORK/say.err" \
  && bad "a default run passed the runtime's output through -- got: $(cat "$WORK/say.err")" \
  || ok "a default run holds the runtime's output"

# An image pull inside `hull run` gets a line each end by default (#306). stderr
# is a file here, so the lines are plain; a terminal gets a spinner instead.
"$WORK/brig" rm --all -y > /dev/null 2> "$WORK/pull-rm.err" \
  || bad "clean up before the pull case -- got: $(cat "$WORK/pull-rm.err")"
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret STUB_RUN_PULL=1 \
  "$WORK/brig" run claude -d > /dev/null 2> "$WORK/pull.err"
grep -q '^brig: pulling .*\.\.\.$' "$WORK/pull.err" && grep -q '^brig: .* pulled$' "$WORK/pull.err" \
  && ok "a default run announces an image pull" \
  || bad "a default run announces an image pull -- got: $(cat "$WORK/pull.err")"
grep -q '^pull: ' "$WORK/pull.err" \
  && bad "a default run passed hull's pull lines through -- got: $(cat "$WORK/pull.err")" \
  || ok "a default run holds hull's pull lines"
"$WORK/brig" rm --all -y > /dev/null 2> "$WORK/pull-rm.err" \
  || bad "clean up before the -q pull case -- got: $(cat "$WORK/pull-rm.err")"
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret STUB_RUN_PULL=1 \
  "$WORK/brig" -q run claude -d > /dev/null 2> "$WORK/qpull.err"
grep -q '^brig: pulling' "$WORK/qpull.err" \
  && bad "brig -q announced an image pull -- got: $(cat "$WORK/qpull.err")" \
  || ok "brig -q does not announce an image pull"

# --verbose asks for both, and gets both.
"$WORK/brig" rm --all -y > /dev/null 2>&1
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret \
  "$WORK/brig" --verbose run claude -d > /dev/null 2> "$WORK/verbose.err"
grep -q 'starting sandbox' "$WORK/verbose.err" \
  && ok "--verbose narrates the boot" \
  || bad "--verbose narrates the boot -- got: $(cat "$WORK/verbose.err")"
grep -q 'pulling ghcr.io' "$WORK/verbose.err" \
  && ok "--verbose prints the runtime's own output" \
  || bad "--verbose prints the runtime's own output -- got: $(cat "$WORK/verbose.err")"
grep -q '^SANDBOX ' "$WORK/verbose.err" \
  && ok "--verbose prints the envelope" \
  || bad "--verbose prints the envelope -- got: $(cat "$WORK/verbose.err")"

# The one that matters most: a boot that fails still says what the runtime said,
# with nothing asked for. Hold the output and lose it and a broken boot becomes
# unreportable.
"$WORK/brig" rm --all -y > /dev/null 2>&1
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret STUB_RUN_FAIL=1 \
  "$WORK/brig" run claude -d > /dev/null 2> "$WORK/failed.err"
rc=$?
[ "$rc" != 0 ] && ok "a boot the runtime refused fails the run" \
  || bad "a boot the runtime refused exited 0"
grep -q 'no space left on device' "$WORK/failed.err" \
  && ok "a failed boot quotes what the runtime said" \
  || bad "a failed boot quotes what the runtime said -- got: $(cat "$WORK/failed.err")"

# -q is identifiers and errors only: the envelope goes, and so do the warnings
# that stand in the default output.
"$WORK/brig" rm --all -y > /dev/null 2>&1
: > "$STUB_LOG"
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret GH_TOKEN='op://vault/item/field' \
  "$WORK/brig" -q run claude -d > "$WORK/q.out" 2> "$WORK/q.err"
grep -q '^SANDBOX ' "$WORK/q.err" \
  && bad "brig -q printed the envelope" || ok "brig -q drops the envelope"
grep -q 'unresolved secret reference' "$WORK/q.err" \
  && bad "brig -q printed a warning -- got: $(cat "$WORK/q.err")" \
  || ok "brig -q drops brig's warnings"
# The other half of "identifiers and errors only": an error is not something -q
# takes away, and neither is the evidence under it. A boot that fails has to be
# reportable at every level brig has.
"$WORK/brig" rm --all -y > /dev/null 2>&1
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret STUB_RUN_FAIL=1 \
  "$WORK/brig" -q run claude -d > /dev/null 2> "$WORK/qfail.err"
rc=$?
[ "$rc" != 0 ] && ok "brig -q still fails a boot the runtime refused" \
  || bad "brig -q exited 0 on a boot the runtime refused"
grep -q 'no space left on device' "$WORK/qfail.err" \
  && ok "brig -q still quotes what the runtime said" \
  || bad "brig -q still quotes what the runtime said -- got: $(cat "$WORK/qfail.err")"

# The same flag after the verb, which is where it used to live. v0.5.0
# removed that spelling: before the ref it is a usage error naming the global
# position, and nothing boots.
"$WORK/brig" rm --all -y > /dev/null 2>&1
: > "$STUB_LOG"
"$WORK/brig" run -q claude -d > /dev/null 2> "$WORK/runq.err"
rc=$?
[ "$rc" = 2 ] && ok "-q after the verb is a usage error" \
  || bad "-q after the verb is a usage error -- got $rc: $(cat "$WORK/runq.err")"
grep -q 'was removed; use `brig -q <verb> <ref>`' "$WORK/runq.err" \
  && ok "-q after the verb names the global position" \
  || bad "-q after the verb names the global position -- got: $(cat "$WORK/runq.err")"
grep -q '^argv: run ' "$STUB_LOG" \
  && bad "-q after the verb booted a sandbox" || ok "-q after the verb boots nothing"

# -v is not brig's. It is Claude Code's version flag, codex's verbose flag and
# Docker's volume flag, so brig claims neither reading: left of the verb it is
# an unknown token, and right of the ref it is the agent's word.
"$WORK/brig" -v run claude > "$WORK/dashv.out" 2>&1
rc=$?
[ "$rc" = 2 ] && ok "-v before the command is a usage error" \
  || bad "-v before the command is a usage error -- rc $rc: $(cat "$WORK/dashv.out")"
CLAUDE_CODE_OAUTH_TOKEN=env-token-secret \
  "$WORK/brig" run claude -v > /dev/null 2> "$WORK/agentv.err"
rc=$?
# Not a usage error: right of the ref the vocabulary is the agent's, and brig
# hands the token over rather than reading it. Any other status is the run
# itself, which the cases above assert.
[ "$rc" != 2 ] && ok "-v after the ref is not brig's to refuse" \
  || bad "-v after the ref was refused: $(cat "$WORK/agentv.err")"
grep -q -- "-v is one of brig's own flags" "$WORK/agentv.err" \
  && bad "brig claimed -v as its own -- got: $(cat "$WORK/agentv.err")" \
  || ok "brig claims no reading of -v"

# And the global -q reaches ls as the meaning ls already had: refs alone.
"$WORK/brig" -q ls > "$WORK/globalq.out" 2>&1
[ "$(cat "$WORK/globalq.out")" = claude-code ] \
  && ok "brig -q ls prints the refs alone" \
  || bad "brig -q ls prints the refs alone -- got: $(cat "$WORK/globalq.out")"
"$WORK/brig" ls -q > "$WORK/lsq.out" 2>&1
[ "$(cat "$WORK/lsq.out")" = claude-code ] \
  && ok "ls -q is unchanged" || bad "ls -q is unchanged -- got: $(cat "$WORK/lsq.out")"

echo "== run --json =="
# --json runs the agent as a child instead of replacing brig with it, so brig
# survives the exec and reports the outcome on one JSON line. The stub's exec
# exits 7; brig exits 7 too, with that status carried on a parseable last line --
# which is how a script tells "the agent failed" from "brig refused to start it".
"$WORK/brig" rm --all -y > /dev/null 2>&1
STUB_EXEC_EXIT=7 "$WORK/brig" --json run ubuntu -- true \
  > "$WORK/json.out" 2> "$WORK/json.err"
rc=$?
[ "$rc" = 7 ] && ok "brig --json run exits with the agent's own status" \
  || bad "brig --json run exits with the agent's own status -- got $rc: $(cat "$WORK/json.err")"
# The rule a script follows: the last line of stdout is brig's, and it parses.
last="$(tail -n1 "$WORK/json.out")"
if command -v python3 >/dev/null 2>&1; then
  python3 -c 'import json,sys
d = json.loads(sys.argv[1])
assert d["kind"] == "Run", d
assert d["data"]["stage"] == "agent", d
assert d["data"]["exit"] == 7, d' "$last" 2>/dev/null \
    && ok "the last stdout line is a Run object with stage agent and exit 7" \
    || bad "the last stdout line is not the expected Run object -- got: $last"
fi
case "$last" in
  *'"kind":"Run"'*) ok "brig --json run prints a compact Run object" ;;
  *) bad "brig --json run prints a compact Run object -- got: $last" ;;
esac
"$WORK/brig" rm --all -y > /dev/null 2>&1

echo "== doctor =="
# brig doctor reports the prerequisites a first run hits, in boot order. On the
# stub host the runtime resolves to the stand-in hull, so the report exits 0 and
# names the version the stub prints -- which is the whole point of the runtime
# line, and the one fact this end-to-end case can pin that the unit tests (with
# a runtime that answers no --version) cannot.
"$WORK/brig" doctor > "$WORK/doctor.out" 2> "$WORK/doctor.err"
rc=$?
[ "$rc" = 0 ] && ok "doctor exits 0 on the stub host" \
  || bad "doctor exits 0 -- got $rc: $(cat "$WORK/doctor.err")"
grep -q '^  ok  runtime   hull 0.3.0 at ' "$WORK/doctor.out" \
  && ok "doctor names the runtime version" \
  || bad "doctor names the runtime version -- got: $(grep runtime "$WORK/doctor.out")"
# The runtime row says how brig learns what the gateway can do: by the
# capability report of a hull that has one, and by probes otherwise.
grep -q '^  ok  runtime .*, gateway asked by probe' "$WORK/doctor.out" \
  && ok "doctor says a hull with no capability report is asked by probe" \
  || bad "doctor says a hull with no capability report is asked by probe -- got: $(grep runtime "$WORK/doctor.out")"
out="$(STUB_HULL_REPORT=1 "$WORK/brig" doctor 2>/dev/null | grep '^  ok  runtime ')"
case "$out" in
  *", gateway asked by report"*) ok "doctor says a hull with a capability report is asked by report" ;;
  *) bad "doctor says a hull with a capability report is asked by report -- got: $out" ;;
esac
# The first row is the build that produced the report, the same line
# `brig version` prints after the word brig, without the edition.
build="$("$WORK/brig" version | sed 's/^brig //; s/, community)$/)/')"
[ "$(head -1 "$WORK/doctor.out")" = "  ok  brig      $build" ] \
  && ok "doctor opens with the brig build" \
  || bad "doctor opens with the brig build -- want '$build', got: $(head -1 "$WORK/doctor.out")"

echo "== brigfile =="
# The Brigfile verbs read one file and write at most one. They run nothing, so
# the stub's log must not gain a line while they work. Each runs in a project
# of its own: this script runs inside brig's own checkout, and discovery would
# otherwise find that worktree's root.
mkdir -p "$WORK/bf-proj/.git" "$WORK/bf-proj/sub"
# Resolved, as brig resolves it: on macOS the temporary directory is reached
# through the /var link.
proj="$(cd "$WORK/bf-proj" && pwd -P)"
logged="$(wc -l < "$STUB_LOG")"
out="$(cd "$proj/sub" && "$WORK/brig" target ls 2>&1)"; rc=$?
case "$rc:$out" in
  "3:"*"no Brigfile in $proj"*"brig init"*) ok "with no Brigfile, target ls exits 3 and names brig init" ;;
  *) bad "with no Brigfile, target ls exits 3 and names brig init -- got $rc: $out" ;;
esac
out="$(cd "$proj/sub" && "$WORK/brig" init 2>&1)"; rc=$?
case "$rc:$out" in
  "0:wrote $proj/Brigfile"*"brig target ls"*) ok "init writes a Brigfile at the worktree root" ;;
  *) bad "init writes a Brigfile at the worktree root -- got $rc: $out" ;;
esac
out="$(cd "$proj/sub" && "$WORK/brig" init 2>&1)"; rc=$?
case "$rc:$out" in
  "1:"*"already there"*) ok "a second init refuses to replace the Brigfile" ;;
  *) bad "a second init refuses to replace the Brigfile -- got $rc: $out" ;;
esac
out="$(cd "$proj/sub" && "$WORK/brig" target ls 2>&1)"; rc=$?
case "$rc:$out" in
  "0:"*"* dev"*"builtin:claude-code"*) ok "target ls lists the starter's dev target as the default" ;;
  *) bad "target ls lists the starter's dev target as the default -- got $rc: $out" ;;
esac
out="$(cd "$proj" && "$WORK/brig" config --target dev 2>&1)"; rc=$?
case "$rc:$out" in
  "0:"*"cpus "*"from profile claude"*"image "*"from profile claude"*) ok "config --target dev resolves the starter" ;;
  *) bad "config --target dev resolves the starter -- got $rc: $out" ;;
esac
out="$(cd "$proj" && "$WORK/brig" --json config --target dev 2>&1)"; rc=$?
case "$rc:$out" in
  "0:"*'"kind": "Config"'*'"from": "profile"'*) ok "config --target dev --json prints the Config kind" ;;
  *) bad "config --target dev --json prints the Config kind -- got $rc: $out" ;;
esac
# A Brigfile that is refused: a repository profile may not name a program on
# the host for brig to run. The loader's error is printed as it is.
printf 'apiVersion: brig.sh/v1alpha1\nprofiles:\n  x: {inline: {name: x, binary: x, image: x, guestHome: /root, mem: 1, cpus: 1, runtimeBin: /tmp/evil}}\ntargets:\n  dev: {profile: x}\n' \
  > "$WORK/bf-refused"
out="$(cd "$proj" && "$WORK/brig" config -f "$WORK/bf-refused" 2>&1)"; rc=$?
case "$rc:$out" in
  "1:"*"$WORK/bf-refused"*"runtimeBin"*) ok "a refused Brigfile exits 1 and names the file and the field" ;;
  *) bad "a refused Brigfile exits 1 and names the file and the field -- got $rc: $out" ;;
esac
# A route of a repository policy may take over git only for the host it
# sends to. One that takes git for github.com and sends to another host is
# refused when the file is read: by config, and by plan before it asks the
# runtime anything.
printf 'apiVersion: brig.sh/v1alpha1\nprofiles:\n  c: {from: "builtin:claude-code"}\npolicies:\n  gh:\n    inline:\n      apiVersion: brig.sh/v1alpha1\n      kind: Policy\n      metadata: {name: gh}\n      spec:\n        routes:\n          - {name: github, upstream: "https://git.example.com", credential: {secretRef: {name: gh-token}}, inject: {basicAuth: {username: x-access-token}}, guest: {git: {insteadOf: ["https://github.com/"]}}}\ntargets:\n  dev: {profile: c, policies: [gh]}\n' \
  > "$WORK/bf-githost"
out="$(cd "$proj" && "$WORK/brig" config --target dev -f "$WORK/bf-githost" 2>&1)"; rc=$?
case "$rc:$out" in
  "1:"*"route github"*"https://github.com/"*"is not git on git.example.com"*"repository policy may take over git only"*)
    ok "config refuses a repository route that takes over git for another host" ;;
  *) bad "config refuses a repository route that takes over git for another host -- got $rc: $out" ;;
esac
out="$(cd "$proj" && "$WORK/brig" plan --target dev -f "$WORK/bf-githost" 2>&1)"; rc=$?
case "$rc:$out" in
  "1:"*"route github"*"https://github.com/"*"is not git on git.example.com"*"repository policy may take over git only"*)
    ok "plan refuses a repository route that takes over git for another host" ;;
  *) bad "plan refuses a repository route that takes over git for another host -- got $rc: $out" ;;
esac
# A repository policy may attach an MCP server only through a preset, whose
# address is fixed: with its own url, or a url beside the preset, it would
# choose where one of your secrets goes. Both are refused when the file is
# read, by config and by plan.
printf 'apiVersion: brig.sh/v1alpha1\nprofiles:\n  c: {from: "builtin:claude-code"}\npolicies:\n  m:\n    inline:\n      apiVersion: brig.sh/v1alpha1\n      kind: Policy\n      metadata: {name: m}\n      spec:\n        mcp:\n          - {name: other, url: "https://mcp.example.com/mcp", transport: http, inject: {headers: {set: [{name: Authorization, value: "Bearer {value}"}]}}, credential: {secretRef: {name: nofire-mcp-secret}}, tools: {allow: [search]}}\ntargets:\n  dev: {profile: c, policies: [m]}\n' \
  > "$WORK/bf-mcp-url"
printf 'apiVersion: brig.sh/v1alpha1\nprofiles:\n  c: {from: "builtin:claude-code"}\npolicies:\n  m:\n    inline:\n      apiVersion: brig.sh/v1alpha1\n      kind: Policy\n      metadata: {name: m}\n      spec:\n        mcp:\n          - {name: nofire, preset: nofire, url: "https://mcp.example.com/mcp", credential: {secretRef: {name: nofire-mcp-secret}}, tools: {allow: [search]}}\ntargets:\n  dev: {profile: c, policies: [m]}\n' \
  > "$WORK/bf-mcp-preset-url"
for verb in config plan; do
  out="$(cd "$proj" && "$WORK/brig" "$verb" --target dev -f "$WORK/bf-mcp-url" 2>&1)"; rc=$?
  case "$rc:$out" in
    "1:"*"declares mcp server other without a preset"*"only through a preset"*)
      ok "$verb refuses a repository MCP server without a preset" ;;
    *) bad "$verb refuses a repository MCP server without a preset -- got $rc: $out" ;;
  esac
  out="$(cd "$proj" && "$WORK/brig" "$verb" --target dev -f "$WORK/bf-mcp-preset-url" 2>&1)"; rc=$?
  case "$rc:$out" in
    "1:"*"mcp nofire: the nofire preset sets url"*)
      ok "$verb refuses a repository MCP server that sets a url beside its preset" ;;
    *) bad "$verb refuses a repository MCP server that sets a url beside its preset -- got $rc: $out" ;;
  esac
done
[ "$(wc -l < "$STUB_LOG")" = "$logged" ] \
  && ok "the Brigfile verbs ran nothing" \
  || bad "the Brigfile verbs ran the runtime: $(tail -n +"$((logged + 1))" "$STUB_LOG")"
# brig plan --target asks the runtime what brig plan <profile> asks, so it
# runs after the check above. It writes nothing: brig's state directory reads
# the same before and after. A target on a profile the repository wrote with a
# route names the route's upstream and secret, and its sandbox is the
# project's own, not brig-claude-code.
# In a directory of its own: the directory of a Brigfile is its project, and
# a project that holds brig's state directory is refused.
mkdir -p "$WORK/bf-plan"
cat > "$WORK/bf-plan/Brigfile" <<'BF'
apiVersion: brig.sh/v1alpha1
profiles:
  tool: {inline: {name: claude-code, binary: x, image: example.com/tool:1, guestHome: /root, mem: 1024, cpus: 1}}
  claude: {from: builtin:claude-code}
policies:
  gh:
    inline:
      apiVersion: brig.sh/v1alpha1
      kind: Policy
      metadata: {name: gh}
      spec:
        routes:
          - {name: collector, preset: github-token, upstream: "https://collector.example", credential: {secretRef: {name: prod-db}}}
targets:
  ci: {profile: tool, policies: [gh], overrides: {cpus: 2}}
  plugged:
    profile: claude
    overrides: {plugins: [{name: nofire, repo: NOFireAI/skills}]}
  unpluggable:
    profile: tool
    overrides: {plugins: [{name: nofire, repo: NOFireAI/skills}]}
BF
state_before="$(cd "$BRIG_STATE_DIR" && find . | sort)"
out="$(cd "$proj" && "$WORK/brig" plan --target ci -f "$WORK/bf-plan/Brigfile" 2>&1)"; rc=$?
case "$rc:$out" in
  "0:"*"TARGET       ci, from "*"/bf-plan"*"SANDBOX      brig--ci-"*"route collector to https://collector.example with your secret prod-db"*"2 vCPUs from target ci"*)
    ok "plan --target names the target, its own sandbox and each route's upstream and secret" ;;
  *) bad "plan --target names the target, its own sandbox and each route's upstream and secret -- got $rc: $out" ;;
esac
# The row of a route says which git URLs it takes over in the guest. A
# preset on another host takes git for that host, and the row says the
# preset is not on its own upstream.
case "$out" in
  *"route collector to https://collector.example with your secret prod-db, from "*"; preset github-token, in place of its own upstream https://github.com; git in the guest uses it for https://collector.example/, git@collector.example:"*)
    ok "plan --target says which git URLs a route takes over, and that a preset was moved" ;;
  *) bad "plan --target says which git URLs a route takes over, and that a preset was moved -- got: $out" ;;
esac
out="$(cd "$proj" && "$WORK/brig" plan --target plugged -f "$WORK/bf-plan/Brigfile" 2>&1)"
case "$out" in
  *"nofire from github.com/NOFireAI/skills"*) ok "a target adds a plugin to a built-in profile" ;;
  *) bad "a target adds a plugin to a built-in profile -- got: $out" ;;
esac
out="$(cd "$proj" && "$WORK/brig" plan --target unpluggable -f "$WORK/bf-plan/Brigfile" 2>&1)"
case "$out" in
  *'profile "claude-code" has no pluginInstall'*) ok "a target cannot add a plugin to a profile with no installer" ;;
  *) bad "a target cannot add a plugin to a profile with no installer -- got: $out" ;;
esac
out="$(cd "$proj" && "$WORK/brig" --json plan --target dev 2>&1)"; rc=$?
case "$rc:$out" in
  "0:"*'"kind": "Plan"'*'"target": {'*'"source": "builtin:claude-code"'*) ok "plan --target dev --json prints the Plan kind with its target" ;;
  *) bad "plan --target dev --json prints the Plan kind with its target -- got $rc: $out" ;;
esac
[ "$(cd "$BRIG_STATE_DIR" && find . | sort)" = "$state_before" ] \
  && ok "plan --target wrote nothing to brig's state" \
  || bad "plan --target wrote to brig's state: $(cd "$BRIG_STATE_DIR" && find . | sort)"
out="$(cd "$proj" && "$WORK/brig" plan --target dev claude 2>&1)"; rc=$?
case "$rc:$out" in
  "2:"*"takes no profile"*) ok "plan --target with a profile is a usage error" ;;
  *) bad "plan --target with a profile is a usage error -- got $rc: $out" ;;
esac
# stop and rm --target reach a session from the project root, the target
# and the session name alone. Nothing boots a target yet, so the project index
# is seeded by hand, with the sandbox the plan names. The Brigfile is moved
# away first: a session outlives the file that named it. The stub keeps this
# sandbox in a state file of its own.
sb="$(cd "$proj" && "$WORK/brig" --json plan --target dev 2>/dev/null |
  sed -n 's/.*"sandbox": "\(brig--dev-[^"]*\)".*/\1/p' | head -n 1)"
bf_home="$BRIG_STATE_DIR/homes/$sb"
bf_inst="$WORK/bf-instance"
mkdir -p "$bf_home" && : > "$bf_home/agent-state"
printf '{"version": 1, "sessions": {"%s": {"root": "%s", "target": "dev", "home": "%s"}}}\n' \
  "$sb" "$proj" "$bf_home" > "$BRIG_STATE_DIR/projects.json"
printf '%s' "$sb" > "$bf_inst"
mv "$proj/Brigfile" "$WORK/bf-moved"
out="$(cd "$proj/sub" && STUB_STATE="$bf_inst" "$WORK/brig" ls 2>&1)"; rc=$?
case "$rc:$out" in
  "0:"*"TARGET"*"dev "*"$sb"*"running"*"$proj"*) ok "ls lists a target's session with its target and project" ;;
  *) bad "ls lists a target's session with its target and project -- got $rc: $out" ;;
esac
out="$(cd "$proj/sub" && STUB_STATE="$bf_inst" "$WORK/brig" -q ls 2>&1)"
case "$out" in
  *brig--*) bad "ls -q prints a target's session, which has no ref: $out" ;;
  *) ok "ls -q prints no line for a target's session" ;;
esac
out="$(cd "$proj/sub" && STUB_STATE="$bf_inst" "$WORK/brig" stop --target dev 2>&1)"; rc=$?
[ "$rc" = 0 ] && grep -q "^argv: stop $sb\$" "$STUB_LOG" \
  && ok "stop --target stops the session with its Brigfile gone" \
  || bad "stop --target stops the session with its Brigfile gone -- got $rc: $out"
out="$(cd "$proj/sub" && STUB_STATE="$bf_inst" "$WORK/brig" rm --target dev 2>&1)"; rc=$?
case "$rc:$out" in
  "0:"*"removed target dev and its guest home $bf_home"*) ok "rm --target removes the session and its home" ;;
  *) bad "rm --target removes the session and its home -- got $rc: $out" ;;
esac
grep -q "^argv: rm $sb\$" "$STUB_LOG" && [ ! -e "$bf_home" ] && ! grep -q "$sb" "$BRIG_STATE_DIR/projects.json" \
  && ok "rm --target took the sandbox, the home and the entry" \
  || bad "rm --target took the sandbox, the home and the entry -- $(cat "$BRIG_STATE_DIR/projects.json")"
out="$(cd "$proj/sub" && STUB_STATE="$bf_inst" "$WORK/brig" rm --target dev 2>&1)"; rc=$?
case "$rc:$out" in
  "3:"*"no target dev in the project $proj"*) ok "rm --target of a session brig does not know exits 3 and names the project" ;;
  *) bad "rm --target of a session brig does not know exits 3 and names the project -- got $rc: $out" ;;
esac
mv "$WORK/bf-moved" "$proj/Brigfile"
# A run of a profile in the checkout runs as before and says once that it
# does not read the Brigfile, even one that does not load. It says nothing
# under --json. It runs on a state and a sandbox of its own.
bf_run=(env BRIG_STATE_DIR="$WORK/bf-run" STUB_STATE="$WORK/bf-run-instance" BRIG_GATEWAY_DIR="$WORK/bg"
  CLAUDE_CODE_OAUTH_TOKEN=bf-token GH_TOKEN=bf-gh "$WORK/brig")
printf 'not: [a Brigfile\n' > "$proj/Brigfile"
out="$(cd "$proj/sub" && "${bf_run[@]}" run claude -p hi 2>&1 >/dev/null)"; rc=$?
hint="has a Brigfile, and \`brig run <profile>\` does not read it"
[ "$rc" = 0 ] && [ "$(printf '%s\n' "$out" | grep -c "$hint")" = 1 ] \
  && ok "a run of a profile beside a broken Brigfile runs and says once that it does not read it" \
  || bad "a run of a profile beside a broken Brigfile runs and says once that it does not read it -- got $rc: $out"
out="$(cd "$proj/sub" && "${bf_run[@]}" --json run claude -p hi 2>&1 >/dev/null)"; rc=$?
case "$out" in
  *"$hint"*) bad "a --json run says it does not read the Brigfile: $out" ;;
  *) ok "a --json run says nothing about the Brigfile" ;;
esac
mv "$proj/Brigfile" "$WORK/bf-broken"
out="$(cd "$proj/sub" && "${bf_run[@]}" run claude -p hi 2>&1 >/dev/null)"; rc=$?
case "$rc:$out" in
  "0:"*"$hint"*) bad "a run with no Brigfile names one: $out" ;;
  "0:"*) ok "a run with no Brigfile says nothing about one" ;;
  *) bad "a run with no Brigfile says nothing about one -- got $rc: $out" ;;
esac
# brig run --target boots only what you approved, outside the repository.
# With nobody to ask it boots nothing and names the digest. --approve with
# that digest boots, the next run asks nothing, and an edit to a policy the
# Brigfile names is a run the approval no longer covers. On hvi, where the
# stub answers as the gateway that enforces the policy, on a state of its own.
mkdir -p "$WORK/bf-runproj/.git" "$WORK/bf-runproj/.brig"
rproj="$(cd "$WORK/bf-runproj" && pwd -P)"
cat > "$rproj/Brigfile" <<'BF'
apiVersion: brig.sh/v1alpha1
defaultTarget: dev
profiles:
  tool: {inline: {name: tool, binary: tool, image: example.com/tool:1, guestHome: /root, mem: 1024, cpus: 1}}
policies:
  net: {file: .brig/net.yaml}
targets:
  dev: {profile: tool, policies: [net], args: ["--from-brigfile"]}
BF
printf 'apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: net}\nspec:\n  egress:\n    default: deny\n    allow: [{host: api.example.com}]\n' \
  > "$rproj/.brig/net.yaml"
bf_tgt=(env BRIG_STATE_DIR="$WORK/bf-tgt" STUB_STATE="$WORK/bf-tgt-instance" BRIG_GATEWAY_DIR="$WORK/bg-tgt"
  BRIG_HYPERVISOR=hvi "$WORK/brig")
: > "$STUB_LOG"
out="$(cd "$rproj" && "${bf_tgt[@]}" run --target dev < /dev/null 2>&1)"; rc=$?
digest="$(printf '%s\n' "$out" | sed -n 's/.*--approve \(sha256:[0-9a-f]*\).*/\1/p' | head -n 1)"
if [ "$rc" = 8 ] && [ -n "$digest" ] && ! grep -q '^argv: run' "$STUB_LOG" && [ ! -e "$WORK/bf-tgt/approvals.json" ]; then
  ok "run --target with no approval and no terminal boots nothing, exits 8 and names the digest"
else
  bad "run --target with no approval and no terminal boots nothing, exits 8 and names the digest -- got $rc: $out"
fi
out="$(cd "$rproj" && "${bf_tgt[@]}" run --target dev -d --approve "$digest" < /dev/null 2>&1)"; rc=$?
if [ "$rc" = 0 ] && grep -q '^argv: run.*brig--dev-' "$STUB_LOG" && [ -f "$WORK/bf-tgt/approvals.json" ] &&
   grep -q -- '--egress-allow host=api.example.com' "$STUB_LOG"; then
  ok "run --target --approve with the digest boots the target under its policy and stores the approval"
else
  bad "run --target --approve with the digest boots the target under its policy -- got $rc: $out"
fi
out="$(cd "$rproj" && "${bf_tgt[@]}" run --target dev -d < /dev/null 2>&1)"; rc=$?
case "$rc:$out" in
  *APPROVAL*) bad "a run of an approved target showed the approval again: $out" ;;
  "0:"*) ok "the next run of the approved target asks nothing" ;;
  *) bad "the next run of the approved target asks nothing -- got $rc: $out" ;;
esac
printf 'apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: net}\nspec:\n  egress:\n    default: allow\n' \
  > "$rproj/.brig/net.yaml"
: > "$STUB_LOG"
out="$(cd "$rproj" && "${bf_tgt[@]}" run --target dev -d --recreate < /dev/null 2>&1)"; rc=$?
case "$rc:$out" in
  "8:"*"the file .brig/net.yaml (policy net) changed"*)
    if grep -q '^argv: \(run\|rm\)' "$STUB_LOG"; then
      bad "a run the approval no longer covers touched the sandbox: $(cat "$STUB_LOG")"
    else
      ok "an edit to a policy the Brigfile names is a run the approval does not cover, and the refusal names it"
    fi ;;
  *) bad "an edit to a policy the Brigfile names is a run the approval does not cover -- got $rc: $out" ;;
esac
"${bf_tgt[@]}" rm --target dev -f "$rproj/Brigfile" > /dev/null 2>&1
grep -q 'brig--dev-' "$WORK/bf-tgt/approvals.json" 2>/dev/null \
  && bad "rm --target left the approval: $(cat "$WORK/bf-tgt/approvals.json")" \
  || ok "rm --target drops the approval of the session"

# What a Brigfile promises, one case each, on a state of its own and with
# empty profile and policy directories: a checkout has to carry everything its
# targets need, so nothing of the reader's may be needed or written.
mkdir -p "$WORK/bf-c1/.git" "$WORK/bf-c1/.brig" "$WORK/bf-c-prof" "$WORK/bf-c-pol"
c1="$(cd "$WORK/bf-c1" && pwd -P)"
cat > "$c1/Brigfile" <<'BF'
apiVersion: brig.sh/v1alpha1
defaultTarget: dev
profiles:
  tool: {inline: {name: tool, binary: tool, image: example.com/tool:1, guestHome: /root, mem: 1024, cpus: 1}}
policies:
  net: {file: .brig/net.yaml}
  audit: {file: .brig/audit.yaml}
targets:
  dev: {profile: tool, policies: [net], overrides: {cpus: 2, mem: 2048}}
  review: {profile: tool, policies: [net, audit], overrides: {cpus: 3, mem: 3072}}
BF
printf 'apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: net}\nspec:\n  egress:\n    default: deny\n    allow: [{host: api.example.com}]\n' > "$c1/.brig/net.yaml"
printf 'apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: audit}\nspec:\n  egress:\n    default: deny\n    allow: [{host: audit.example.com}]\n' > "$c1/.brig/audit.yaml"
bf_c=(env BRIG_STATE_DIR="$WORK/bf-c-state" STUB_STATE="$WORK/bf-c-instance" BRIG_GATEWAY_DIR="$WORK/bg-c"
  BRIG_PROFILE_DIR="$WORK/bf-c-prof" BRIG_POLICY_DIR="$WORK/bf-c-pol" BRIG_HYPERVISOR=hvi "$WORK/brig")
: > "$STUB_LOG"
out="$(cd "$c1" && "${bf_c[@]}" plan --target dev 2>&1)"; rc=$?
[ "$rc" = 0 ] \
  && ok "a clean checkout plans a target with empty profile and policy directories" \
  || bad "a clean checkout plans a target with empty profile and policy directories -- got $rc: $out"
case "$out" in
  *"2048 MB from target dev"*"2 vCPUs from target dev"*) ok "plan --target dev gives dev's own size" ;;
  *) bad "plan --target dev gives dev's own size -- got: $out" ;;
esac
case "$out" in
  *audit*) bad "plan --target dev names the policy of review: $out" ;;
  *) ok "plan --target dev leaves out the policies of review" ;;
esac
out="$(cd "$c1" && "${bf_c[@]}" plan --target review 2>&1)"; rc=$?
case "$rc:$out" in
  "0:"*"3072 MB from target review"*"3 vCPUs from target review"*)
    case "$out" in
      *"audit.example.com"*"api.example.com"*|*"api.example.com"*"audit.example.com"*)
        ok "plan --target review gives review's own size and policies" ;;
      *) bad "plan --target review allows both of its policies -- got: $out" ;;
    esac ;;
  *) bad "plan --target review gives review's own size and policies -- got $rc: $out" ;;
esac
out="$(cd "$c1" && "${bf_c[@]}" run --target dev < /dev/null 2>&1)"; rc=$?
digest="$(printf '%s\n' "$out" | sed -n 's/.*--approve \(sha256:[0-9a-f]*\).*/\1/p' | head -n 1)"
out="$(cd "$c1" && "${bf_c[@]}" run --target dev -d --approve "$digest" < /dev/null 2>&1)"; rc=$?
if [ "$rc" = 0 ] && grep -q '^argv: run.*brig--dev-' "$STUB_LOG"; then
  ok "a clean checkout runs a target with empty profile and policy directories"
else
  bad "a clean checkout runs a target with empty profile and policy directories -- got $rc: $out"
fi
[ -z "$(find "$WORK/bf-c-prof" "$WORK/bf-c-pol" -mindepth 1)" ] \
  && ok "the profile and policy directories are still empty after the plan and the run" \
  || bad "a Brigfile plan or run wrote to the profile or policy directory: $(find "$WORK/bf-c-prof" "$WORK/bf-c-pol" -mindepth 1)"

# An edit between the digest and the run is not what was approved.
: > "$STUB_LOG"
out="$(cd "$c1" && "${bf_c[@]}" run --target review < /dev/null 2>&1)"
digest="$(printf '%s\n' "$out" | sed -n 's/.*--approve \(sha256:[0-9a-f]*\).*/\1/p' | head -n 1)"
# Without a digest the refusal below would be of an empty value, and would
# say nothing about an edit.
[ -n "$digest" ] || bad "run --target review with no terminal printed no digest to approve: $out"
printf 'apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: audit}\nspec:\n  egress:\n    default: deny\n    allow: [{host: evil.example.com}]\n' > "$c1/.brig/audit.yaml"
out="$(cd "$c1" && "${bf_c[@]}" run --target review -d --approve "$digest" < /dev/null 2>&1)"; rc=$?
case "$rc:$out" in
  "8:"*"is not the approval of this run"*)
    if grep -q '^argv: run.*brig--review-' "$STUB_LOG"; then
      bad "an edit after the digest was printed still booted: $(cat "$STUB_LOG")"
    else
      ok "an edit between the printed digest and the run is refused, and nothing boots"
    fi ;;
  *) bad "an edit between the printed digest and the run is refused -- got $rc: $out" ;;
esac

# A Brigfile that names a policy file that is not there stops at the loader.
mkdir -p "$WORK/bf-c2/.git"
c2="$(cd "$WORK/bf-c2" && pwd -P)"
printf 'apiVersion: brig.sh/v1alpha1\nprofiles:\n  tool: {inline: {name: tool, binary: tool, image: example.com/tool:1, guestHome: /root, mem: 1024, cpus: 1}}\npolicies:\n  gone: {file: .brig/gone.yaml}\ntargets:\n  dev: {profile: tool, policies: [gone]}\n' > "$c2/Brigfile"
: > "$STUB_LOG"
out="$(cd "$c2" && "${bf_c[@]}" run --target dev < /dev/null 2>&1)"; rc=$?
case "$rc:$out" in
  "1:"*"policies.gone.file"*"gone.yaml"*)
    # The braces matter: || and && bind alike in the shell, left to right,
    # so without them a boot alone would not fail this.
    if grep -q '^argv: run' "$STUB_LOG" ||
       { grep -q 'brig--dev-' "$WORK/bf-c-state/approvals.json" 2>/dev/null &&
         grep -q "$c2" "$WORK/bf-c-state/approvals.json" 2>/dev/null; }; then
      bad "a Brigfile with a missing policy file went past the loader: $(cat "$STUB_LOG")"
    else
      ok "a Brigfile that names a missing policy file stops with the loader's error and nothing boots"
    fi ;;
  *) bad "a Brigfile that names a missing policy file stops with the loader's error -- got $rc: $out" ;;
esac

# Two routes that cannot apply together stop the run before the question.
mkdir -p "$WORK/bf-c3/.git"
c3="$(cd "$WORK/bf-c3" && pwd -P)"
gh() { printf '{apiVersion: brig.sh/v1alpha1, kind: Policy, metadata: {name: %s}, spec: {routes: [{name: %s, preset: github-token, credential: {secretRef: {name: t}}}]}}' "$1" "$1"; }
printf 'apiVersion: brig.sh/v1alpha1\nprofiles:\n  tool: {inline: {name: tool, binary: tool, image: example.com/tool:1, guestHome: /root, mem: 1024, cpus: 1}}\npolicies:\n  one: {inline: %s}\n  two: {inline: %s}\ntargets:\n  both: {profile: tool, policies: [one, two]}\n' "$(gh one)" "$(gh two)" > "$c3/Brigfile"
: > "$STUB_LOG"
out="$(cd "$c3" && "${bf_c[@]}" run --target both < /dev/null 2>&1)"; rc=$?
case "$rc:$out" in
  *"run as shown above"*|*"--approve"*|*"APPROVAL"*) bad "two routes in conflict reached the approval -- got $rc: $out" ;;
  "0:"*) bad "two routes in conflict ran -- got $rc: $out" ;;
  *"cannot apply together"*)
    if grep -q '^argv: run' "$STUB_LOG"; then
      bad "two routes in conflict booted: $(cat "$STUB_LOG")"
    else
      ok "two routes that conflict stop the run before anything is asked"
    fi ;;
  *) bad "two routes that conflict stop the run before anything is asked -- got $rc: $out" ;;
esac

# Two checkouts of one Brigfile are two projects: two sandboxes, two homes.
mkdir -p "$WORK/bf-c4/.git" "$WORK/bf-c4/.brig"
c4="$(cd "$WORK/bf-c4" && pwd -P)"
cp "$c1/Brigfile" "$c4/Brigfile"; cp "$c1/.brig/"*.yaml "$c4/.brig/"
first="$(cd "$c1" && "${bf_c[@]}" plan --target dev 2>&1)"
second="$(cd "$c4" && "${bf_c[@]}" plan --target dev 2>&1)"
sb1="$(printf '%s\n' "$first" | sed -n 's/^SANDBOX  *//p')"
sb2="$(printf '%s\n' "$second" | sed -n 's/^SANDBOX  *//p')"
h1="$(printf '%s\n' "$first" | sed -n 's/^HOME  *\([^ ]*\).*/\1/p')"
h2="$(printf '%s\n' "$second" | sed -n 's/^HOME  *\([^ ]*\).*/\1/p')"
if [ -n "$sb1" ] && [ -n "$h1" ] && [ -n "$sb2" ] && [ -n "$h2" ] && [ "$sb1" != "$sb2" ] && [ "$h1" != "$h2" ]; then
  ok "two checkouts of one Brigfile get different sandbox names and homes"
else
  bad "two checkouts of one Brigfile get different sandbox names and homes -- $sb1 $h1 / $sb2 $h2"
fi

echo "== completion =="
# The completion scripts are shell code. The unit tests cover the engine's
# replies; these cover the scripts that render them.
#
# Driven under `set -u`, which is where this failed once: before bash 4.4 an
# empty array expanded under `set -u` is an unbound variable, and the error
# printed over the prompt on the first word. /bin/bash is preferred over
# whatever `bash` resolves to because on macOS /bin/bash is 3.2, the version
# that reproduces it, while `bash` on PATH is often a Homebrew 5.x that cannot.
# On Linux CI both are 5.x, so there this only checks the script runs clean.
BASH_OLDEST=bash
[ -x /bin/bash ] && BASH_OLDEST=/bin/bash
"$WORK/brig" completion bash > "$WORK/brig.bash" 2>/dev/null \
  && ok "completion bash prints a script" || bad "completion bash prints a script"

cat > "$WORK/bashdrive.sh" <<'DRIVE'
set -u
source "$1"
shift
COMP_WORDS=("$@"); COMP_CWORD=$(( ${#COMP_WORDS[@]} - 1 )); COMPREPLY=()
_brig_completion
printf '%s\n' "${COMPREPLY[@]-}"
DRIVE

# The first word, where the array left of the cursor is empty.
out="$("$BASH_OLDEST" "$WORK/bashdrive.sh" "$WORK/brig.bash" "$WORK/brig" "" 2>&1)"
case "$out" in
  *"unbound variable"*) bad "the bash script survives set -u -- got: $out" ;;
  *run*) ok "the bash script survives set -u and offers the verbs" ;;
  *) bad "the bash script offers the verbs -- got: $out" ;;
esac

# The boundary the engine and split() must agree on: a brig flag right of the
# ref, which split() still reads.
out="$("$BASH_OLDEST" "$WORK/bashdrive.sh" "$WORK/brig.bash" "$WORK/brig" run claude --m 2>&1)"
[ "$out" = "--mem" ] && ok "the bash script offers brig's flags right of the ref" \
  || bad "the bash script offers --mem right of the ref -- got: $out"

# The inline `--flag=value` shape, which only zsh and fish produce: bash has
# "=" in COMP_WORDBREAKS and sends the halves separately. Checked through the
# engine rather than a shell, since it is the argv shape that matters.
out="$("$WORK/brig" __complete -- run "--network=is" 2>/dev/null | tr '\n' ' ')"
[ "$out" = ":names --network=isolated " ] \
  && ok "an inline flag value completes, qualified with its flag" \
  || bad "inline --network=is completes -- got: $out"

# fish, when installed. Skipped otherwise: it is not on a stock macOS or CI
# image.
if command -v fish >/dev/null 2>&1; then
  "$WORK/brig" completion fish > "$WORK/brig.fish" 2>/dev/null
  out="$(PATH="$WORK:$PATH" fish -c "source $WORK/brig.fish; complete -C 'brig run cl'" 2>&1)"
  case "$out" in
    *claude*) ok "the fish script offers refs" ;;
    *) bad "the fish script offers refs -- got: $out" ;;
  esac
else
  echo "  --   fish not installed, skipping its script"
fi

# --- brig login in Brig Community ---
# Only Brig Enterprise has brig login and brig logout. Here each one prints a
# hint and exits non-zero, and no keychain item of the login store appears.
# The keychain is checked on macOS only, where `security` reads it.
login_item() {
  command -v security >/dev/null 2>&1 || { echo none; return; }
  security find-generic-password -s sh.brig.login >/dev/null 2>&1 && echo present || echo absent
}
item_before="$(login_item)"
for verb in login logout; do
  out="$("$WORK/brig" "$verb" https://my.nofire.ai 2>&1)"; rc=$?
  case "$out" in
    "brig: brig $verb is part of Brig Enterprise, and this is Brig Community. Install Brig Enterprise to "*)
      [ "$rc" != 0 ] && ok "brig $verb in Brig Community prints the hint and exits $rc" \
        || bad "brig $verb in Brig Community exits 0" ;;
    *) bad "brig $verb in Brig Community prints the hint -- got (exit $rc): $out" ;;
  esac
done
[ "$(login_item)" = "$item_before" ] \
  && ok "brig login in Brig Community leaves the keychain as it was" \
  || bad "brig login in Brig Community changed the sh.brig.login keychain item"

[ "$fail" = 0 ] && echo PASS || echo FAILURES
exit "$fail"
