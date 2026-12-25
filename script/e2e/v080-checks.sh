# shellcheck shell=bash
# The checks of what landed on main after v0.7.0: the answers that need no
# boot (brig-broker --version, the Enterprise verbs in Brig Community,
# BRIG_SECRET_STORE, the cloud flags with --from-command, request.allow
# rules, the gcloud token variable, ulimits and plugin specs, a target's
# projectDir, brig sh --target with nothing running, and a hull older than
# brig needs), and the boots of agent plugins, of Brigfile targets, of a
# route with allow rules beside a gcp route, and of ulimits.
# canary-linux.sh and canary-macos.sh source this file after broker-checks.sh,
# v050-checks.sh and v070-checks.sh. Written for the bash 3.2 that macOS
# ships.
#
# The canary supplies res, run, gsh, one_line, field, broker_store_up and
# broker_store_down; broker-checks.sh supplies bto, rand_hex, count_of, kv,
# put_policy, POLICY_DIR, BROKER_DIR, ECHO_ORIGIN, REQ and SCAN.
#
# Every secret here is a dummy that this file draws, and no request reaches
# an upstream with a real credential.
# Guest command text is single-quoted, so that the guest's shell expands it.
# shellcheck disable=SC2016

V080_DIR="$HOME/e2e-v080"

# is_mac: whether this is the macOS canary.
is_mac() { [ "$(uname -s)" = Darwin ]; }

# v080_profile BASE NAME: exports the built-in BASE as NAME and prints the
# file it wrote, or nothing.
v080_profile() {
  local w
  w="$(bto 60 brig agent export "$1" "$2" --force < /dev/null 2>&1)" || true
  echo "$w" >&2
  echo "$w" | sed -n 's/^wrote .* -> //p' | head -n 1
}

# v080_sh TARGET DIR TEXT: TEXT in the session of TARGET, through brig sh
# --target from DIR. A command after -- needs no terminal. It prints what
# came back, and the exit status on a last line, EXIT=<n>.
v080_sh() {
  local out rc=0
  out="$(cd "$2" && bto 300 brig sh --target "$1" -- sh -c "$3" < /dev/null 2>&1)" || rc=$?
  # brig sh answers on a pty even with no terminal here, so lines end in CR
  # LF, as gsh's do.
  out="$(printf '%s' "$out" | unpty)"
  printf '$ (cd %s && brig sh --target %s -- sh -c %q)\n%s\n[exit %s]\n' "$2" "$1" "$3" "$out" "$rc" >&2
  printf '%s\nEXIT=%s\n' "$out" "$rc"
}

# sandboxes: what brig ls lists, one line.
sandboxes() { bto 60 brig ls -q < /dev/null 2> /dev/null | grep -v '^(none' | one_line 200 || true; }

# ------------------------------------------------------------- no boot

# check_v080_cli: the answers of what landed after v0.7.0 that need no
# sandbox.
check_v080_cli() {
  local G_BVER="brig-broker --version names its build, and an extra argument is a usage error (05c1f0ba)"
  local G_ENT="Brig Community names the Enterprise verbs as Enterprise's, and has no policy relax (e5f5e782, 8deda4c3)"
  local G_STORE="BRIG_SECRET_STORE takes keyring or gcp-secret-manager, and refuses anything else with no fallback (7e262797)"
  local G_FCMD="A cloud flag with --from-command is refused before the command runs (675caec9)"
  local G_RULES="policy check prints each request.allow rule, and a broken rule list is refused with its reason (6fe249f8)"
  local G_GCPENV="A gcp route that sets the gcloud token file variable itself is refused (71fd520d)"
  local G_ULIM="A profile's ulimits are checked as it is read: an unknown limit, a soft limit above the hard, and nofile with no limit (47a96539)"
  local G_PSPEC="A profile's plugins are checked as it is read: a repo that is not owner/name, a bad ref, a name listed twice, and plugins with no pluginInstall (54359511)"
  local out out2 rc=0 rc2=0 bin f

  # The canary installs brig-broker beside the brig the launcher execs: the
  # bundle's bin on Linux, the scratch bin on macOS.
  bin=""
  for f in "$(command -v brig-broker || true)" "${BUNDLE_DIR:+$BUNDLE_DIR/bin/brig-broker}" "${BIN:+$BIN/brig-broker}"; do
    [ -n "$f" ] && [ -x "$f" ] && { bin="$f"; break; }
  done
  bin="${bin:-brig-broker}"
  out="$(bto 30 "$bin" --version < /dev/null 2>&1)" || rc=$?
  out2="$(bto 30 "$bin" --version extra < /dev/null 2>&1)" || rc2=$?
  echo "brig-broker --version: exit $rc: $out"
  echo "brig-broker --version extra: exit $rc2: $out2"
  if [ "$rc" = 0 ] && echo "$out" | gq -E '^brig-broker [^ ]+ \([0-9a-f]{7}, ' && [ "$rc2" = 2 ] && echo "$out2" | gq 'usage: brig-broker'; then
    res check Broker "$G_BVER" pass "$(echo "$out" | one_line 160); with an extra argument exit 2 and the usage"
  else
    res check Broker "$G_BVER" fail "--version exit $rc: $(echo "$out" | one_line 160); --version extra exit $rc2: $(echo "$out2" | one_line 160)"
  fi

  rc=0; rc2=0
  out="$(bto 30 brig host status < /dev/null 2>&1)" || rc=$?
  out2="$(bto 30 brig policy relax --help < /dev/null 2>&1)" || rc2=$?
  echo "brig host status: exit $rc: $out"
  echo "brig policy relax --help: exit $rc2: $out2"
  if [ "$rc" != 0 ] && echo "$out" | gq 'is part of Brig Enterprise, and this is Brig Community' &&
     [ "$rc2" != 0 ] && echo "$out2" | gq 'unknown policy subcommand "relax"'; then
    res check Enterprise "$G_ENT" pass "brig host: exit $rc, $(echo "$out" | one_line 140); brig policy relax: exit $rc2, $(echo "$out2" | one_line 120)"
  else
    res check Enterprise "$G_ENT" fail "brig host: exit $rc: $(echo "$out" | one_line 200); brig policy relax: exit $rc2: $(echo "$out2" | one_line 200)"
  fi

  rc=0; rc2=0
  out="$(BRIG_SECRET_STORE=vault bto 30 brig secret ls < /dev/null 2>&1)" || rc=$?
  out2="$(BRIG_SECRET_STORE=gcp-secret-manager BRIG_SECRET_STORE_GCP_PROJECT='' bto 30 brig secret ls < /dev/null 2>&1)" || rc2=$?
  echo "BRIG_SECRET_STORE=vault brig secret ls: exit $rc: $out"
  echo "BRIG_SECRET_STORE=gcp-secret-manager brig secret ls: exit $rc2: $out2"
  if [ "$rc" != 0 ] && echo "$out" | gq 'which is not a secret store: it is keyring (the default) or gcp-secret-manager' &&
     [ "$rc2" != 0 ] && echo "$out2" | gq 'needs BRIG_SECRET_STORE_GCP_PROJECT'; then
    res check Secrets "$G_STORE" pass "vault: exit $rc, $(echo "$out" | one_line 160); gcp-secret-manager with no project: exit $rc2"
  else
    res check Secrets "$G_STORE" fail "vault: exit $rc: $(echo "$out" | one_line 200); gcp-secret-manager with no project: exit $rc2: $(echo "$out2" | one_line 200)"
  fi

  # The marker shows whether the command ran: it must not.
  f="$OUT/e2e-fromcommand.ran"
  rm -f "$f"
  rc=0
  out="$(bto 60 brig secret import claude-code claude-credentials --from-command "touch '$f'" --aws-profile default < /dev/null 2>&1)" || rc=$?
  echo "secret import --from-command --aws-profile: exit $rc: $out"
  if [ "$rc" != 0 ] && echo "$out" | gq -- '--aws-profile does not combine with --from-command' && [ ! -e "$f" ]; then
    res check Secrets "$G_FCMD" pass "exit $rc: $(echo "$out" | one_line 200); the command did not run"
  else
    res check Secrets "$G_FCMD" fail "exit $rc, the command ran: $([ -e "$f" ] && echo yes || echo no): $(echo "$out" | one_line 240)"
  fi
  rm -f "$f"

  # request.allow.rules: a good document, and three that are refused.
  put_policy e2e-rules << 'EOF'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: { name: e2e-rules }
spec:
  routes:
    - name: echo
      upstream: https://echo.example.com
      credential: { secretRef: { name: e2e-rules-none } }
      inject: { headers: { set: [{ name: X-E2e, value: "{value}" }] } }
      guest: { env: { E2E_URL: "{route.url}" } }
      request:
        allow:
          rules:
            - { methods: [GET], paths: [/get] }
            - { methods: [POST], paths: [/post] }
EOF
  local bad body
  for bad in empty mixed bare; do
    case "$bad" in
      empty) body='          rules: []' ;;
      mixed) body='          methods: [GET]
          rules:
            - { methods: [GET], paths: [/get] }' ;;
      bare)  body='          rules:
            - {}' ;;
    esac
    put_policy "e2e-bad-rules-$bad" << EOF
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: { name: e2e-bad-rules-$bad }
spec:
  routes:
    - name: echo
      upstream: https://echo.example.com
      credential: { secretRef: { name: e2e-rules-none } }
      inject: { headers: { set: [{ name: X-E2e, value: "{value}" }] } }
      guest: { env: { E2E_URL: "{route.url}" } }
      request:
        allow:
$body
EOF
  done
  run 60 brig policy attach e2e-rules claude-code -n rules < /dev/null || true
  rc=0
  out="$(bto 60 brig policy check claude-code -n rules < /dev/null 2>&1)" || rc=$?
  echo "policy check claude-code -n rules: exit $rc"
  echo "$out"
  run 60 brig policy detach e2e-rules claude-code -n rules < /dev/null || true
  local ls e m b
  ls="$(bto 60 brig policy ls < /dev/null 2>&1 || true)"
  echo "policy ls: $(echo "$ls" | grep e2e-bad-rules | one_line 900)"
  e="$(echo "$ls" | grep 'e2e-bad-rules-empty' | grep -c 'request.allow.rules is empty' || true)"
  m="$(echo "$ls" | grep 'e2e-bad-rules-mixed' | grep -c 'sets rules and methods or paths' || true)"
  b="$(echo "$ls" | grep 'e2e-bad-rules-bare' | grep -c 'lists no methods and no paths' || true)"
  rm -f "$POLICY_DIR/e2e-rules.yaml" "$POLICY_DIR"/e2e-bad-rules-*.yaml
  if echo "$out" | gq 'allow rule  methods GET  paths /get' && echo "$out" | gq 'allow rule  methods POST  paths /post' &&
     [ "$e" -ge 1 ] && [ "$m" -ge 1 ] && [ "$b" -ge 1 ]; then
    res check Policy "$G_RULES" pass "check prints both rules: $(echo "$out" | grep 'allow rule' | one_line 160); refused: an empty list, rules beside methods, a rule with neither"
  else
    res check Policy "$G_RULES" fail "check exit $rc: $(echo "$out" | grep -E 'allow|error|refus' | one_line 200); refusals named: empty $e, mixed $m, bare $b"
  fi

  put_policy e2e-bad-gcpenv << 'EOF'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: { name: e2e-bad-gcpenv }
spec:
  routes:
    - name: gcp
      preset: gcp
      credential: { secretRef: { name: e2e-gcp-none } }
      services:
        - name: storage
      guest:
        env: { CLOUDSDK_AUTH_ACCESS_TOKEN_FILE: /tmp/mine }
EOF
  ls="$(bto 60 brig policy ls < /dev/null 2>&1 || true)"
  rm -f "$POLICY_DIR/e2e-bad-gcpenv.yaml"
  out="$(echo "$ls" | grep 'e2e-bad-gcpenv' || true)"
  echo "policy ls: $out"
  if echo "$out" | gq 'brig writes the gcloud token file variable itself'; then
    res check Policy "$G_GCPENV" pass "$(echo "$out" | one_line 240)"
  else
    res check Policy "$G_GCPENV" fail "policy ls: [$(echo "$out" | one_line 240)]"
  fi

  # Profiles brig must refuse as it reads them. Each is an export of ubuntu
  # with one key added; agent ls names an unusable profile and its reason.
  local name bad_u=""
  for name in unknown softhard nofile; do
    f="$(v080_profile ubuntu "e2e-ulim-$name")"
    [ -n "$f" ] && [ -f "$f" ] || { bad_u="$bad_u $name:no-export"; continue; }
    case "$name" in
      unknown)  printf '%s\n' 'ulimits:' '  e2elimit: 1' >> "$f" ;;
      softhard) printf '%s\n' 'ulimits:' '  nofile: {soft: 8192, hard: 4096}' >> "$f" ;;
      nofile)   printf '%s\n' 'ulimits:' '  nofile: -1' >> "$f" ;;
    esac
  done
  out="$(bto 60 brig agent ls < /dev/null 2>&1 || true)"
  echo "agent ls: $(echo "$out" | grep e2e-ulim | one_line 900)"
  echo "$out" | grep 'e2e-ulim-unknown' | gq 'unknown limit "e2elimit"' || bad_u="$bad_u unknown"
  echo "$out" | grep 'e2e-ulim-softhard' | gq 'soft 8192 is above hard 4096' || bad_u="$bad_u softhard"
  echo "$out" | grep 'e2e-ulim-nofile' | gq 'no limit is not an option for nofile' || bad_u="$bad_u nofile"
  for name in unknown softhard nofile; do rm -f "$(dirname "${f:-/nonexistent}")/e2e-ulim-$name.yaml"; done
  if [ -z "$bad_u" ]; then
    res check Profile "$G_ULIM" pass "$(echo "$out" | grep e2e-ulim | one_line 300)"
  else
    res check Profile "$G_ULIM" fail "not refused as expected:$bad_u; agent ls: $(echo "$out" | grep e2e-ulim | one_line 300)"
  fi

  local bad_p=""
  for name in repo ref twice noinstall; do
    f="$(v080_profile ubuntu "e2e-pspec-$name")"
    [ -n "$f" ] && [ -f "$f" ] || { bad_p="$bad_p $name:no-export"; continue; }
    case "$name" in
      repo)      printf '%s\n' 'plugins:' '  - {name: p, repo: not-a-repo}' 'pluginInstall: "true"' >> "$f" ;;
      ref)       printf '%s\n' 'plugins:' '  - {name: p, repo: brig-sh/brig, ref: "a b"}' 'pluginInstall: "true"' >> "$f" ;;
      twice)     printf '%s\n' 'plugins:' '  - {name: p, repo: brig-sh/brig}' '  - {name: p, repo: brig-sh/hull}' 'pluginInstall: "true"' >> "$f" ;;
      noinstall) printf '%s\n' 'plugins:' '  - {name: p, repo: brig-sh/brig}' >> "$f" ;;
    esac
  done
  out="$(bto 60 brig agent ls < /dev/null 2>&1 || true)"
  echo "agent ls: $(echo "$out" | grep e2e-pspec | one_line 900)"
  echo "$out" | grep 'e2e-pspec-repo' | gq 'must be a GitHub owner/name' || bad_p="$bad_p repo"
  echo "$out" | grep 'e2e-pspec-ref' | gq 'must be a branch, tag or full commit SHA' || bad_p="$bad_p ref"
  echo "$out" | grep 'e2e-pspec-twice' | gq 'is listed twice' || bad_p="$bad_p twice"
  echo "$out" | grep 'e2e-pspec-noinstall' | gq 'plugins needs pluginInstall' || bad_p="$bad_p noinstall"
  for name in repo ref twice noinstall; do rm -f "$(dirname "${f:-/nonexistent}")/e2e-pspec-$name.yaml"; done
  if [ -z "$bad_p" ]; then
    res check Profile "$G_PSPEC" pass "$(echo "$out" | grep e2e-pspec | one_line 300)"
  else
    res check Profile "$G_PSPEC" fail "not refused as expected:$bad_p; agent ls: $(echo "$out" | grep e2e-pspec | one_line 300)"
  fi
}

# check_v080_projectdir: a target's projectDir is refused before anything
# boots when it leaves the Brigfile's directory, is missing, is a file or is
# reached through a link; and brig sh --target starts nothing.
check_v080_projectdir() {
  local G_PD="A target's projectDir outside the Brigfile's directory, missing, a file or through a link is refused before boot (a0dbf7e6)"
  local G_SHT="brig sh --target starts nothing: a session that is not running exits 3 and names brig run --target, and a command before -- is a usage error (ced70eee)"
  local d c out rc bad="" said=""
  rm -rf "$V080_DIR"
  for c in abs up missing file link; do
    d="$V080_DIR/pd-$c"
    mkdir -p "$d"
    case "$c" in
      abs)     printf 'projectDir: /tmp' > "$d/.pd" ;;
      up)      printf 'projectDir: ../pd-abs' > "$d/.pd" ;;
      missing) printf 'projectDir: nope' > "$d/.pd" ;;
      file)    : > "$d/afile"; printf 'projectDir: afile' > "$d/.pd" ;;
      link)    mkdir -p "$V080_DIR/outside"; ln -s "$V080_DIR/outside" "$d/alink"; printf 'projectDir: alink' > "$d/.pd" ;;
    esac
    printf '%s\n' 'apiVersion: brig.sh/v1alpha1' 'profiles:' '  u: { from: "builtin:ubuntu" }' 'targets:' '  t:' \
      '    profile: u' "    $(cat "$d/.pd")" > "$d/Brigfile"
    rm -f "$d/.pd"
    rc=0
    out="$(cd "$d" && bto 60 brig plan --target t < /dev/null 2>&1)" || rc=$?
    echo "plan --target t ($c): exit $rc: $out"
    case "$c" in
      abs)     echo "$out" | gq 'is absolute' ;;
      up)      echo "$out" | gq 'has a .. component' ;;
      missing) echo "$out" | gq 'does not exist' ;;
      file)    echo "$out" | gq 'is not a directory' ;;
      link)    echo "$out" | gq 'is a symlink to' ;;
    esac || bad="$bad $c(exit $rc)"
    [ "$rc" != 0 ] || bad="$bad $c:exit0"
    said="$said $c: $(echo "$out" | grep -E 'projectDir|absolute|component|exist|directory|symlink' | head -n 1 | one_line 110);"
  done
  if [ -z "$bad" ] && [ -z "$(sandboxes)" ]; then
    res check Brigfile "$G_PD" pass "each refused, nothing booted:$said"
  else
    res check Brigfile "$G_PD" fail "not refused as expected:$bad;$said brig ls: [$(sandboxes)]"
  fi

  d="$V080_DIR/sht"
  mkdir -p "$d"
  printf '%s\n' 'apiVersion: brig.sh/v1alpha1' 'profiles:' '  u: { from: "builtin:ubuntu" }' 'targets:' '  t:' \
    '    profile: u' '    projectDir: none' > "$d/Brigfile"
  local r1=0 r2=0 o1 o2
  o1="$(cd "$d" && bto 60 brig sh --target t -- true < /dev/null 2>&1)" || r1=$?
  o2="$(cd "$d" && bto 60 brig sh --target t true < /dev/null 2>&1)" || r2=$?
  echo "sh --target t -- true: exit $r1: $o1"
  echo "sh --target t true: exit $r2: $o2"
  # A session brig never started has no record; one that stopped is not
  # running. Both are exit 3 and name the run that starts it.
  if [ "$r1" = 3 ] && echo "$o1" | gq 'brig run --target t' &&
     echo "$o1" | gq -E 'does not start it|starts it, after you approve' &&
     [ "$r2" = 2 ] && [ -z "$(sandboxes)" ]; then
    res check Brigfile "$G_SHT" pass "sh -- true: exit 3, $(echo "$o1" | one_line 200); a command before --: exit 2; nothing booted"
  else
    res check Brigfile "$G_SHT" fail "sh -- true: exit $r1: $(echo "$o1" | one_line 200); a command before --: exit $r2: $(echo "$o2" | one_line 120); brig ls: [$(sandboxes)]"
  fi
  rm -rf "$V080_DIR"
}

# check_v080_hull_min: a hull older than the one brig needs is refused before
# anything boots, and doctor names it; a development build is not held to
# the minimum. The hulls are scripts that answer --version and nothing else.
check_v080_hull_min() {
  local G_RUN="A run with a hull older than brig needs exits 4 and names the hull brig needs, before anything boots (5f63361f)"
  local G_DOC="doctor names a hull older than brig needs, and holds a development build to no minimum (2f8794a4)"
  local d="$OUT/e2e-oldhull" out rc=0 dold ddev ver
  rm -rf "$d"
  mkdir -p "$d/old" "$d/dev"
  # shellcheck disable=SC2016
  # Like hull, inspect of an instance it does not hold says so on stderr.
  printf '#!/bin/sh\necho "$*" >> "%s/called"\ncase "$1" in --version) echo "hull %s (go1.26.4, e2e)" ;; inspect) echo "instance not found" >&2; exit 1 ;; *) exit 1 ;; esac\n' \
    "$d/old" 0.2.0 > "$d/old/hull"
  # shellcheck disable=SC2016
  printf '#!/bin/sh\necho "$*" >> "%s/called"\ncase "$1" in --version) echo "hull %s (go1.26.4, e2e)" ;; inspect) echo "instance not found" >&2; exit 1 ;; *) exit 1 ;; esac\n' \
    "$d/dev" 0.0.0-20261221000000-e2e0e2e0e2e0 > "$d/dev/hull"
  chmod +x "$d/old/hull" "$d/dev/hull"

  out="$(BRIG_RUNTIME=hull BRIG_RUNTIME_BIN="$d/old/hull" bto 120 brig run -d ubuntu@oldhull < /dev/null 2>&1)" || rc=$?
  echo "brig run -d ubuntu@oldhull with hull 0.2.0: exit $rc: $out"
  echo "the old hull was asked: $(cat "$d/old/called" 2> /dev/null | one_line 300)"
  if [ "$rc" = 4 ] && echo "$out" | gq "hull at $d/old/hull is 0.2.0, and this brig needs hull" &&
     ! grep -qE '^(run|create|start|pull|load|network-gateway)' "$d/old/called" 2> /dev/null; then
    res check Runtime "$G_RUN" pass "exit 4: $(echo "$out" | grep 'this brig needs' | one_line 240); the hull was asked only $(sort -u "$d/old/called" | awk '{ print $1 }' | paste -s -d, -)"
  else
    res check Runtime "$G_RUN" fail "exit $rc: $(echo "$out" | one_line 300); the hull was asked: [$(cat "$d/old/called" 2> /dev/null | one_line 120)]"
  fi
  bto 60 brig rm ubuntu@oldhull < /dev/null > /dev/null 2>&1 || true

  dold="$(BRIG_RUNTIME=hull BRIG_RUNTIME_BIN="$d/old/hull" bto 120 brig doctor < /dev/null 2>&1 || true)"
  ddev="$(BRIG_RUNTIME=hull BRIG_RUNTIME_BIN="$d/dev/hull" bto 120 brig doctor < /dev/null 2>&1 || true)"
  echo "doctor with hull 0.2.0:"; echo "$dold"
  echo "doctor with a development hull:"; echo "$ddev"
  ver="$(echo "$ddev" | grep -E '^ *[a-z!-]+ +runtime ' | head -n 1)"
  if echo "$dold" | grep -E '^ *[a-z!-]+ +runtime ' | gq 'older than the hull' &&
     [ -n "$ver" ] && ! echo "$ver" | gq 'older than'; then
    res check Runtime "$G_DOC" pass "0.2.0: $(echo "$dold" | grep -E ' runtime ' | one_line 200); dev: $(echo "$ver" | one_line 160)"
  else
    res check Runtime "$G_DOC" fail "0.2.0: [$(echo "$dold" | grep -E ' runtime ' | one_line 200)]; dev: [$(echo "$ver" | one_line 160)]"
  fi
  rm -rf "$d"
}

# ------------------------------------------------------------- boots

# check_v080_ulimits: on Linux a profile with ulimits is refused before boot;
# on macOS the guest gets the limits.
check_v080_ulimits() {
  local G_LNX="A profile with ulimits is refused on Linux before boot, and says why (47a96539)"
  local G_MAC="A profile's ulimits reach the guest's shell (47a96539)"
  local f out rc=0 g
  f="$(v080_profile ubuntu e2e-ulim)"
  if [ -z "$f" ] || [ ! -f "$f" ]; then
    res check Profile "$(is_mac && echo "$G_MAC" || echo "$G_LNX")" fail "agent export wrote no file"
    return 0
  fi
  printf '%s\n' 'ulimits:' '  nofile: 65536' '  core: {soft: 0, hard: -1}' >> "$f"
  out="$(bto 900 brig run -d e2e-ulim < /dev/null 2>&1)" || rc=$?
  echo "brig run -d e2e-ulim: exit $rc: $out"
  if ! is_mac; then
    if [ "$rc" != 0 ] && echo "$out" | gq 'which only hull on macOS applies for now' && [ -z "$(sandboxes)" ]; then
      res check Profile "$G_LNX" pass "exit $rc: $(echo "$out" | grep 'ulimits' | one_line 240)"
    else
      res check Profile "$G_LNX" fail "exit $rc: $(echo "$out" | one_line 300); brig ls: [$(sandboxes)]"
    fi
  elif [ "$rc" != 0 ]; then
    res check Profile "$G_MAC" fail "brig run -d e2e-ulim exit $rc: $(echo "$out" | one_line 300)"
  else
    g="$(gsh e2e-ulim 'echo NOFILE=$(ulimit -Sn)/$(ulimit -Hn); echo CORE=$(ulimit -Sc)/$(ulimit -Hc)')" || true
    if [ "$(kv NOFILE "$g")" = 65536/65536 ] && [ "$(kv CORE "$g")" = 0/unlimited ]; then
      res check Profile "$G_MAC" pass "nofile $(kv NOFILE "$g"), core $(kv CORE "$g")"
    else
      res check Profile "$G_MAC" fail "nofile [$(kv NOFILE "$g")], want 65536/65536; core [$(kv CORE "$g")], want 0/unlimited. hull passes --ulimit and the boot assets' urunit applies it (0.2.7 or later)"
    fi
  fi
  bto 300 brig rm e2e-ulim < /dev/null > /dev/null 2>&1 || true
  rm -f "$f"
}

# The plugin installer of e2e-plug. It needs no network: it records what it
# was asked, and fails on purpose for the plugin named bad.
V080_PLUGIN_INSTALL='pluginInstall: |
  case "$1" in bad) echo "e2e: bad fails on purpose"; exit 3 ;; esac
  echo "$1 $2 ${3:-}" >> "$HOME/e2e-plugins.log"'

# check_v080_plugins: a profile's plugins are installed by its pluginInstall
# on brig run, once for a guest home; a failing one warns and the run starts;
# and a run whose policy or network keeps github.com away is refused before
# boot.
check_v080_plugins() {
  local G_PLAN="brig plan lists each plugin and says the profile's own script installs it (978e5bff)"
  local G_INST="brig run installs a profile's plugins once, records each, and leaves no lock (978e5bff, 0a68ce8e)"
  local G_FAIL="A plugin that does not install is a warning with the installer's words, and the run starts (978e5bff)"
  local G_EGR="A run whose policy or --offline keeps github.com away is refused before boot, and names the policy (978e5bff)"
  local f out rc=0 r2=0 out2 g
  f="$(v080_profile ubuntu e2e-plug)"
  if [ -z "$f" ] || [ ! -f "$f" ]; then
    for g in "$G_PLAN" "$G_INST" "$G_FAIL" "$G_EGR"; do res check Plugins "$g" fail "agent export wrote no file"; done
    return 0
  fi
  printf '%s\n' 'plugins:' '  - {name: good, repo: brig-sh/brig, ref: main}' '  - {name: bad, repo: brig-sh/hull}' \
    "$V080_PLUGIN_INSTALL" >> "$f"
  cat "$f"

  out="$(bto 60 brig plan e2e-plug < /dev/null 2>&1)" || rc=$?
  echo "brig plan e2e-plug: exit $rc"; echo "$out"
  # One row per plugin, sorted by name; PLUGINS labels the first.
  if echo "$out" | gq '^PLUGINS *bad from github.com/brig-sh/hull, installed by the profile.s own script' &&
     echo "$out" | gq -E '^ +good from github.com/brig-sh/brig@main, installed by the profile.s own script'; then
    res check Plugins "$G_PLAN" pass "$(echo "$out" | grep -A1 '^PLUGINS' | one_line 240)"
  else
    res check Plugins "$G_PLAN" fail "exit $rc: $(echo "$out" | grep -iE 'plugin|error' | one_line 300)"
  fi

  # A policy attaches to an agent only, and ubuntu is kind: shell, so the
  # deny case is a claude-code export with a plugin added; its own
  # pluginInstall stays. It must be refused before boot, so no installer runs.
  local fc
  fc="$(v080_profile claude-code e2e-plugcc)"
  [ -z "$fc" ] || printf '%s\n' 'plugins:' '  - {name: good, repo: brig-sh/brig, ref: main}' >> "$fc"
  put_policy e2e-plug-deny << 'EOF'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: { name: e2e-plug-deny }
spec:
  egress:
    default: deny
    allow:
      - host: example.com
EOF
  run 60 brig policy attach e2e-plug-deny e2e-plugcc -n deny < /dev/null || true
  rc=0
  out="$(bto 300 brig run -d e2e-plugcc@deny < /dev/null 2>&1)" || rc=$?
  out2="$(bto 300 brig run -d e2e-plug@off --offline < /dev/null 2>&1)" || r2=$?
  echo "brig run -d e2e-plugcc@deny: exit $rc: $out"
  echo "brig run -d e2e-plug@off --offline: exit $r2: $out2"
  run 60 brig policy detach e2e-plug-deny e2e-plugcc -n deny < /dev/null || true
  rm -f "$POLICY_DIR/e2e-plug-deny.yaml"
  if [ "$rc" != 0 ] && echo "$out" | gq 'plugin "good" needs github.com. Allow it in policy "e2e-plug-deny"' &&
     [ "$r2" != 0 ] && echo "$out2" | gq 'needs github.com, but the run is offline' && [ -z "$(sandboxes)" ]; then
    res check Plugins "$G_EGR" pass "deny: exit $rc, $(echo "$out" | grep 'needs github.com' | one_line 160); --offline: exit $r2; nothing booted"
  else
    res check Plugins "$G_EGR" fail "deny: exit $rc: $(echo "$out" | one_line 200); --offline: exit $r2: $(echo "$out2" | one_line 160); brig ls: [$(sandboxes)]"
  fi
  bto 300 brig rm e2e-plugcc@deny < /dev/null > /dev/null 2>&1 || true
  bto 120 brig rm e2e-plug@off < /dev/null > /dev/null 2>&1 || true
  [ -z "$fc" ] || rm -f "$fc"

  rc=0; r2=0
  out="$(bto 900 brig run -d e2e-plug < /dev/null 2>&1)" || rc=$?
  echo "brig run -d e2e-plug (1): exit $rc"; echo "$out"
  out2="$(bto 900 brig run -d e2e-plug < /dev/null 2>&1)" || r2=$?
  echo "brig run -d e2e-plug (2): exit $r2"; echo "$out2"
  g="$(gsh e2e-plug 'echo LOG=$(tr "\n" ";" < $HOME/e2e-plugins.log 2> /dev/null); echo MARK=$(cat $HOME/.brig-plugins/good 2> /dev/null); echo BADMARK=$(test -e $HOME/.brig-plugins/bad && echo yes || echo no); echo LOCKS=$(ls -A $HOME/.brig-plugins/.locks 2> /dev/null | tr "\n" " ")')" || true
  local log mark badmark locks
  log="$(kv LOG "$g")"; mark="$(kv MARK "$g")"; badmark="$(kv BADMARK "$g")"; locks="$(kv LOCKS "$g")"
  if [ "$rc" = 0 ] && [ "$r2" = 0 ] && [ "$log" = "good brig-sh/brig main;" ] && [ "$mark" = "brig-sh/brig@main" ] &&
     [ "$badmark" = no ] && [ -z "$(echo "$locks" | tr -d ' ')" ]; then
    res check Plugins "$G_INST" pass "two runs, the installer ran once for good: [$log]; marker $mark; no marker for bad; no lock left"
  else
    res check Plugins "$G_INST" fail "runs exit $rc and $r2; installer log [$log], want [good brig-sh/brig main;]; marker [$mark]; bad marker [$badmark]; locks [$locks]"
  fi
  if [ "$rc" = 0 ] && echo "$out" | gq 'could not install plugin "bad" from' && echo "$out" | gq 'e2e: bad fails on purpose' &&
     echo "$out2" | gq 'could not install plugin "bad"' && ! echo "$out" | gq 'could not install plugin "good"'; then
    res check Plugins "$G_FAIL" pass "$(echo "$out" | grep -A2 'could not install plugin' | one_line 240); the second run tried again"
  else
    res check Plugins "$G_FAIL" fail "exit $rc: $(echo "$out" | grep -iE -A2 'plugin' | one_line 300); second run: $(echo "$out2" | grep -i plugin | one_line 160)"
  fi
  bto 300 brig rm e2e-plug < /dev/null > /dev/null 2>&1 || true
  rm -f "$f"
}

# check_v080_targets: a run of a target boots only what was approved; with
# projectDir: none it starts in an empty /work, with a subdirectory it mounts
# that one; brig sh --target reaches the session after the Brigfile is gone,
# with the command's exit status. Both targets run ubuntu, a root guest whose
# guest home names no account.
check_v080_targets() {
  local G_APP="A target's run with no terminal is refused with exit 8 and the --approve digest, and nothing boots (ced70eee)"
  local G_NONE="projectDir: none starts the agent in an empty /work, with BRIG_PROJECT=/work (caff45ba, f19f7637)"
  local G_SUB="projectDir: a subdirectory is mounted at /work/<name>, and the agent starts there (a0dbf7e6)"
  local G_SH="brig sh --target reaches the session after the Brigfile is gone, with the command's exit status (ced70eee)"
  local G_INFO="brig info --target --json is a TargetSession with the target's project, and brig ls lists the session (ced70eee)"
  local d out rc=0 dg g n st
  # A directory of its own each run: brig keeps a target's approval by the
  # Brigfile's path, and an approval left by an earlier run would boot with
  # no question.
  rm -rf "$V080_DIR"
  mkdir -p "$V080_DIR"
  d="$(mktemp -d "$V080_DIR/tgt.XXXXXX")"
  mkdir -p "$d/web/app"
  echo e2e > "$d/web/app/e2e-in-app"
  echo e2e > "$d/e2e-in-root"
  printf '%s\n' 'apiVersion: brig.sh/v1alpha1' 'name: e2e' 'profiles:' '  u: { from: "builtin:ubuntu" }' 'targets:' \
    '  scratch:' '    profile: u' '    projectDir: none' '  web:' '    profile: u' '    projectDir: web/app' > "$d/Brigfile"

  out="$(cd "$d" && bto 120 brig run --target scratch -d < /dev/null 2>&1)" || rc=$?
  echo "brig run --target scratch -d, no terminal: exit $rc"; echo "$out"
  dg="$(echo "$out" | grep -o -- '--approve sha256:[0-9a-f]*' | head -n 1 | sed 's/^--approve //' || true)"
  if [ "$rc" = 8 ] && echo "$out" | gq 'is not approved to run as shown above, and there is no terminal to ask on' &&
     [ -n "$dg" ] && [ -z "$(sandboxes)" ]; then
    res check Brigfile "$G_APP" pass "exit 8, the digest $(echo "$dg" | cut -c1-19)...; nothing booted"
  else
    res check Brigfile "$G_APP" fail "exit $rc, digest [$dg]: $(echo "$out" | tail -n 3 | one_line 240); brig ls: [$(sandboxes)]"
  fi

  rc=0
  out="$(cd "$d" && bto 900 brig run --target scratch -d --approve "$dg" < /dev/null 2>&1)" || rc=$?
  echo "brig run --target scratch -d --approve: exit $rc"; echo "$out"
  g="$(v080_sh scratch "$d" 'echo PWD=$(pwd); echo PROJ=$BRIG_PROJECT; echo N=$(ls -A /work | wc -l); echo ROOT=$(test -e /work/e2e-in-root && echo yes || echo no)')"
  if [ "$rc" = 0 ] && [ "$(kv PWD "$g")" = /work ] && [ "$(kv PROJ "$g")" = /work ] && [ "$(kv N "$g" | tr -d ' ')" = 0 ] &&
     [ "$(kv ROOT "$g")" = no ]; then
    res check Brigfile "$G_NONE" pass "pwd /work, BRIG_PROJECT /work, /work empty, no host file in it"
  else
    res check Brigfile "$G_NONE" fail "run exit $rc: $(echo "$out" | grep -E 'cannot|error' | one_line 200); pwd [$(kv PWD "$g")], BRIG_PROJECT [$(kv PROJ "$g")], entries [$(kv N "$g")], host file [$(kv ROOT "$g")]"
  fi
  (cd "$d" && bto 300 brig rm --target scratch < /dev/null) || true

  rc=0
  out="$(cd "$d" && bto 120 brig run --target web -d < /dev/null 2>&1)" || true
  dg="$(echo "$out" | grep -o -- '--approve sha256:[0-9a-f]*' | head -n 1 | sed 's/^--approve //' || true)"
  out="$(cd "$d" && bto 900 brig run --target web -d --approve "$dg" < /dev/null 2>&1)" || rc=$?
  echo "brig run --target web -d --approve: exit $rc"; echo "$out"
  g="$(v080_sh web "$d" 'echo PWD=$(pwd); echo PROJ=$BRIG_PROJECT; echo APP=$(test -e e2e-in-app && echo yes || echo no); echo ROOT=$(ls /work | tr "\n" " "); echo hi > e2e-written')"
  if [ "$rc" = 0 ] && [ "$(kv PWD "$g")" = /work/app ] && [ "$(kv PROJ "$g")" = /work/app ] && [ "$(kv APP "$g")" = yes ] &&
     ! kv ROOT "$g" | gq 'e2e-in-root'; then
    res check Brigfile "$G_SUB" pass "pwd /work/app, BRIG_PROJECT /work/app, web/app's file there, /work holds [$(kv ROOT "$g")]"
  else
    res check Brigfile "$G_SUB" fail "run exit $rc; pwd [$(kv PWD "$g")], BRIG_PROJECT [$(kv PROJ "$g")], app file [$(kv APP "$g")], /work [$(kv ROOT "$g")]"
  fi

  local js ls1
  js="$(cd "$d" && bto 60 brig info --target web --json < /dev/null 2>&1 || true)"
  ls1="$(bto 60 brig ls < /dev/null 2>&1 || true)"
  echo "info --target web --json: $js"
  echo "brig ls: $ls1"
  if echo "$js" | gq '"kind": *"TargetSession"' && echo "$js" | gq '"guest": *"/work/app"' &&
     echo "$ls1" | gq '^TARGET' && echo "$ls1" | gq -E '^web +.* running '; then
    res check Brigfile "$G_INFO" pass "kind TargetSession, project /work/app; brig ls: $(echo "$ls1" | grep -E '^(TARGET|web) ' | one_line 200)"
  else
    res check Brigfile "$G_INFO" fail "info: $(echo "$js" | one_line 240); ls: $(echo "$ls1" | one_line 200)"
  fi

  mv "$d/Brigfile" "$d/Brigfile.away"
  g="$(v080_sh web "$d" 'cat e2e-written; exit 7')"
  st="$(kv EXIT "$g")"
  mv "$d/Brigfile.away" "$d/Brigfile"
  if [ "$st" = 7 ] && echo "$g" | gq -x hi && [ "$(cat "$d/web/app/e2e-written" 2> /dev/null)" = hi ]; then
    res check Brigfile "$G_SH" pass "with no Brigfile: exit 7 from the command, the file it wrote before, and that file on the host"
  else
    res check Brigfile "$G_SH" fail "with no Brigfile: exit [$st], want 7: $(echo "$g" | one_line 240); on the host: [$(cat "$d/web/app/e2e-written" 2>&1 | one_line 60)]"
  fi
  (cd "$d" && bto 300 brig rm --target web < /dev/null) || true
  for n in scratch web; do (cd "$d" && bto 120 brig rm --target "$n" < /dev/null > /dev/null 2>&1) || true; done
  rm -rf "$V080_DIR"
}

# check_v080_routes: claude-code boots under a route with request.allow rules
# beside a gcp route, each with a dummy secret. The broker answers each rule
# and refuses what matches none; the guest gets gcloud's token file, its
# own, mode 600, holding its gcp session token and no dummy.
check_v080_routes() {
  local G_RULE="The broker passes a request a rule allows, and refuses one no rule matches with 403 and the rule list (6fe249f8)"
  local G_TOKF="The guest gets gcloud's token file: CLOUDSDK_AUTH_ACCESS_TOKEN_FILE, mode 600, holding its gcp session token (71fd520d)"
  local G_SCAN="Neither route's dummy credential is anywhere the guest can read (6fe249f8, 71fd520d)"
  local all=("$G_RULE" "$G_TOKF" "$G_SCAN")
  local why n s1 s2 d1 d2 out rc=0 ref=claude-code@v08
  unset GH_TOKEN
  if ! why="$(broker_store_up)"; then
    for n in "${all[@]}"; do res check Broker "$n" skip "no secret store brig can write to on this host: $why"; done
    return 0
  fi
  echo "$why"
  s1="e2e-rules-$(rand_hex 4)"; s2="e2e-gcp-$(rand_hex 4)"
  d1="e2e-dummy-rules-$(rand_hex 16)"; d2="ya29.e2e-dummy-gcp-$(rand_hex 16)"
  # shellcheck disable=SC2064
  trap "bto 300 brig rm $ref < /dev/null > /dev/null 2>&1 || true; bto 60 brig policy detach e2e-v08 claude-code -n v08 < /dev/null > /dev/null 2>&1 || true; rm -f '$POLICY_DIR/e2e-v08.yaml'; bto 60 brig secret delete '$s1' -y < /dev/null > /dev/null 2>&1 || true; bto 60 brig secret delete '$s2' -y < /dev/null > /dev/null 2>&1 || true; broker_store_down" EXIT
  printf '%s' "$d1" | bto 60 brig secret create "$s1"
  printf '%s' "$d2" | bto 60 brig secret create "$s2"
  put_policy e2e-v08 << EOF
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: { name: e2e-v08 }
spec:
  egress:
    default: deny
  routes:
    - name: echo
      upstream: $ECHO_ORIGIN
      credential: { secretRef: { name: $s1 } }
      inject: { headers: { set: [{ name: X-E2e-Credential, value: "{value}" }] } }
      guest:
        env: { E2E_ROUTE_URL: "{route.url}", E2E_ROUTE_TOKEN: "{session.token}" }
      request:
        allow:
          rules:
            - { methods: [GET], paths: [/get] }
            - { methods: [POST], paths: [/post] }
    - name: gcp
      preset: gcp
      credential: { secretRef: { name: $s2 } }
      services:
        - name: storage
EOF
  run 60 brig policy attach e2e-v08 claude-code -n v08 < /dev/null || true
  out="$(bto 900 brig run -d "$ref" ${BROKER_RUN_ARGS[@]+"${BROKER_RUN_ARGS[@]}"} < /dev/null 2>&1)" || rc=$?
  echo "brig run -d $ref: exit $rc"; echo "$out"
  if [ "$rc" != 0 ]; then
    for n in "${all[@]}"; do res check Broker "$n" fail "brig run -d $ref exit $rc: $(echo "$out" | one_line 300)"; done
    return 0
  fi

  local r codes c_get c_post c_xpost c_xget b_xpost host_ctl
  r="$(GSH_QUIET=1 gsh "$ref" "$REQ; A=\"Authorization: Bearer \$E2E_ROUTE_TOKEN\"; req GET \"\$E2E_ROUTE_URL/get\" -H \"\$A\"; req POST \"\$E2E_ROUTE_URL/post\" -H \"\$A\" -d x=1; req POST \"\$E2E_ROUTE_URL/get\" -H \"\$A\" -d x=1; req GET \"\$E2E_ROUTE_URL/post\" -H \"\$A\"")" || true
  codes="$(printf '%s\n' "$r" | sed -n 's/^HTTP=\([0-9]*\).*/\1/p' | tr '\n' ' ')"
  c_get="$(echo "$codes" | awk '{ print $1 }')"; c_post="$(echo "$codes" | awk '{ print $2 }')"
  c_xpost="$(echo "$codes" | awk '{ print $3 }')"; c_xget="$(echo "$codes" | awk '{ print $4 }')"
  b_xpost="$(printf '%s\n' "$r" | sed -n 's/^BODY=//p' | sed -n 3p)"
  host_ctl="$(curl -sS -m 30 -o /dev/null -w '%{http_code}' "$ECHO_ORIGIN/get" 2> /dev/null || echo 000)"
  echo "GET /get $c_get, POST /post $c_post, POST /get $c_xpost, GET /post $c_xget; host control $host_ctl"
  echo "POST /get body: $b_xpost"
  if [ "$c_xpost" = 403 ] && [ "$c_xget" = 403 ] && echo "$b_xpost" | gq 'request.allow.rules' &&
     grep -q 'check=request.allow.rules' "$BROKER_DIR/audit.log" 2> /dev/null; then
    if [ "$c_get" = 200 ] && [ "$c_post" = 200 ]; then
      res check Broker "$G_RULE" pass "GET /get 200 and POST /post 200; POST /get and GET /post 403: $(echo "$b_xpost" | one_line 160); audit check=request.allow.rules"
    elif [ "$host_ctl" != 200 ]; then
      res check Broker "$G_RULE" skip "the refusals hold (POST /get and GET /post 403), but $ECHO_ORIGIN did not answer the host either ($host_ctl), so the allowed side was not measured"
    else
      res check Broker "$G_RULE" fail "the refusals hold, but an allowed request got GET /get $c_get, POST /post $c_post"
    fi
  else
    res check Broker "$G_RULE" fail "GET /get $c_get, POST /post $c_post, POST /get $c_xpost, GET /post $c_xget: $(echo "$b_xpost" | one_line 200); audit has rules: $(grep -c 'check=request.allow.rules' "$BROKER_DIR/audit.log" 2> /dev/null || echo 0)"
  fi

  local t tf tm te tl
  t="$(GSH_QUIET=1 gsh "$ref" 'echo TF=$CLOUDSDK_AUTH_ACCESS_TOKEN_FILE; echo TM=$(stat -c %a "$CLOUDSDK_AUTH_ACCESS_TOKEN_FILE" 2> /dev/null); echo TL=${#BRIG_GCP_TOKEN}; if [ -n "$BRIG_GCP_TOKEN" ] && [ "$(cat "$CLOUDSDK_AUTH_ACCESS_TOKEN_FILE" 2> /dev/null)" = "$BRIG_GCP_TOKEN" ]; then echo TE=yes; else echo TE=no; fi')" || true
  tf="$(kv TF "$t")"; tm="$(kv TM "$t")"; te="$(kv TE "$t")"; tl="$(kv TL "$t")"
  echo "token file [$tf], mode [$tm], same as BRIG_GCP_TOKEN [$te], token length [$tl]"
  if [ "$tf" = /brig/gcp/token ] && [ "$tm" = 600 ] && [ "$te" = yes ] && [ "${tl:-0}" -ge 20 ]; then
    res check Broker "$G_TOKF" pass "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE=$tf, mode $tm, holds the $tl-character BRIG_GCP_TOKEN of the exec"
  else
    res check Broker "$G_TOKF" fail "file [$tf], mode [$tm], holds BRIG_GCP_TOKEN [$te], token length [$tl]"
  fi

  local dump h1 h2
  dump="$(GSH_TIMEOUT=600 GSH_QUIET=1 gsh "$ref" "$SCAN")" || true
  h1="$(count_of "$d1" "$dump")"; h2="$(count_of "$d2" "$dump")"
  echo "scan: ${#dump} bytes; rules dummy $h1, gcp dummy $h2"
  if [ "$h1" = 0 ] && [ "$h2" = 0 ] && [ "${#dump}" -gt 1000 ]; then
    res check Broker "$G_SCAN" pass "0 hits of either dummy in ${#dump} bytes of the guest"
  else
    res check Broker "$G_SCAN" fail "rules dummy $h1 hits, gcp dummy $h2, in ${#dump} bytes"
  fi
}

# ------------------------------------------- landed by 2026-12-25

# check_v080_sandbox_size: one sandbox for two changes. A script on stdin of
# brig sh runs on plain pipes. A size flag restarts a running sandbox, and a
# setting does not. The guest's boot id tells a restart from none.
check_v080_sandbox_size() {
  local G_IN="brig sh reads a script on stdin with no guest terminal: no echo, LF, stderr apart, its exit status (1e10de8d)"
  local G_SET="BRIG_CPUS and BRIG_MEM do not restart a running sandbox (ba1548a9)"
  local G_CPU="brig run --cpus restarts a running sandbox at the new size, says so, and keeps its memory (3889f509)"
  local ref=ubuntu@size out rc=0 err="$OUT/e2e-stdin.err" cr
  local probe='echo BOOT=$(cat /proc/sys/kernel/random/boot_id); echo CPUS=$(nproc); echo MEMKB=$(awk "/^MemTotal/ { print \$2 }" /proc/meminfo)'
  out="$(bto 900 brig run -d "$ref" --cpus 1 --mem 1024 < /dev/null 2>&1)" || rc=$?
  echo "brig run -d $ref --cpus 1 --mem 1024: exit $rc: $out"
  if [ "$rc" != 0 ]; then
    for cr in "$G_IN" "$G_SET" "$G_CPU"; do res check Runtime "$cr" fail "the boot failed, exit $rc: $(echo "$out" | one_line 300)"; done
    bto 120 brig rm "$ref" < /dev/null > /dev/null 2>&1 || true
    return 0
  fi

  rc=0
  # stdout goes to a file: a command substitution would hide nothing here,
  # but the check is about its exact bytes.
  printf '%s\n' '# e2e-echo-marker' 'test -t 0 && echo IN=tty || echo IN=pipe' 'echo to-stderr >&2' 'exit 5' |
    bto 120 brig sh "$ref" > "$OUT/e2e-stdin.out" 2> "$err" || rc=$?
  cr="$(tr -cd '\r' < "$OUT/e2e-stdin.out" | wc -c | tr -d ' ')"
  echo "a script on stdin: exit $rc, $cr CRs; stdout:"; cat "$OUT/e2e-stdin.out"; echo "stderr:"; cat "$err"
  if [ "$rc" = 5 ] && [ "$(cat "$OUT/e2e-stdin.out")" = IN=pipe ] && [ "$cr" = 0 ] && grep -qx to-stderr "$err"; then
    res check CLI "$G_IN" pass "exit 5; stdout is exactly IN=pipe, no CR; to-stderr on stderr alone"
  else
    res check CLI "$G_IN" fail "exit $rc, want 5; $cr CRs; stdout [$(one_line 200 < "$OUT/e2e-stdin.out")]; stderr [$(one_line 200 < "$err")]"
  fi
  rm -f "$OUT/e2e-stdin.out" "$err"

  local g0 g1 g2 b0 b1 b2 r1=0 r2=0 o1 o2
  g0="$(gsh "$ref" "$probe")" || true
  o1="$(BRIG_CPUS=2 BRIG_MEM=2048 bto 300 brig run -d "$ref" < /dev/null 2>&1)" || r1=$?
  echo "BRIG_CPUS=2 BRIG_MEM=2048 brig run -d $ref: exit $r1: $o1"
  g1="$(gsh "$ref" "$probe")" || true
  b0="$(kv BOOT "$g0")"; b1="$(kv BOOT "$g1")"
  if [ "$r1" = 0 ] && [ -n "$b0" ] && [ "$b0" = "$b1" ] && [ "$(kv CPUS "$g1")" = 1 ]; then
    res check Runtime "$G_SET" pass "the same boot, still 1 vCPU, after a run with BRIG_CPUS=2 and BRIG_MEM=2048"
  else
    res check Runtime "$G_SET" fail "exit $r1; boot [$b0] then [$b1]; vCPUs [$(kv CPUS "$g0")] then [$(kv CPUS "$g1")]: $(echo "$o1" | one_line 200)"
  fi

  o2="$(bto 900 brig run -d "$ref" --cpus 2 < /dev/null 2>&1)" || r2=$?
  echo "brig run -d $ref --cpus 2: exit $r2: $o2"
  g2="$(gsh "$ref" "$probe")" || true
  b2="$(kv BOOT "$g2")"
  # 1024 MB asked at the first boot: the profile's own figure is above it.
  if [ "$r2" = 0 ] && [ -n "$b2" ] && [ "$b2" != "$b1" ] && [ "$(kv CPUS "$g2")" = 2 ] &&
     [ "$(kv MEMKB "$g2")" -le 1048576 ] && echo "$o2" | gq 'the running sandbox has 1 vCPUs, and this run asks for 2 vCPUs'; then
    res check Runtime "$G_CPU" pass "a new boot with 2 vCPUs and $(kv MEMKB "$g2") kB, as before: $(echo "$o2" | grep 'asks for' | one_line 160)"
  else
    res check Runtime "$G_CPU" fail "exit $r2; boot [$b1] then [$b2]; vCPUs [$(kv CPUS "$g2")], want 2; memory [$(kv MEMKB "$g2")] kB, want at most 1048576: $(echo "$o2" | one_line 240)"
  fi
  bto 300 brig rm "$ref" < /dev/null > /dev/null 2>&1 || true
}

# check_v080_rm: brig rm reaches a sandbox whose profile is not loaded, and a
# removal the runtime refuses loses nothing. The refusing runtime is the real
# hull behind a script that fails rm alone.
check_v080_rm() {
  local G_OWN="brig rm removes a recorded sandbox whose profile is not loaded, and no other verb reaches it (ce96573c, e039ca23)"
  local G_KEEP="A sandbox the runtime cannot remove keeps its session and guest home, and the next brig rm removes it (367b57cf, dcceb43e)"
  local dir="$OUT/e2e-profiles" f out rc=0 js dry r1=0 r2=0 r3=0 o1 o2 o3 home
  rm -rf "$dir"
  mkdir -p "$dir"
  f="$(v080_profile ubuntu e2e-own)"
  if [ -z "$f" ] || [ ! -f "$f" ]; then
    res check CLI "$G_OWN" fail "agent export wrote no file"
  else
    mv "$f" "$dir/e2e-own.yaml"
    out="$(BRIG_PROFILE_DIR="$dir" bto 900 brig run -d e2e-own < /dev/null 2>&1)" || rc=$?
    echo "brig run -d e2e-own from $dir: exit $rc: $out"
    js="$(bto 60 brig ls --json < /dev/null 2>&1 || true)"
    o1="$(bto 60 brig sh e2e-own -- true < /dev/null 2>&1)" || r1=$?
    dry="$(bto 60 brig rm e2e-own --dry-run < /dev/null 2>&1 || true)"
    o2="$(bto 300 brig rm e2e-own < /dev/null 2>&1)" || r2=$?
    o3="$(bto 60 brig rm e2e-own < /dev/null 2>&1)" || r3=$?
    echo "ls --json: $js"; echo "sh: exit $r1: $o1"; echo "rm --dry-run: $dry"
    echo "rm: exit $r2: $o2"; echo "rm again: exit $r3: $o3"
    if [ "$rc" = 0 ] && echo "$js" | gq '"recordedRef": *"e2e-own"' && [ "$r1" = 3 ] &&
       echo "$dry" | gq 'would remove e2e-own' && [ "$r2" = 0 ] && echo "$o2" | gq 'profile e2e-own is not loaded' &&
       [ "$r3" = 3 ] && echo "$o3" | gq 'unknown profile' && [ -z "$(sandboxes)" ]; then
      res check CLI "$G_OWN" pass "ls --json has recordedRef e2e-own; sh: exit 3; rm: exit 0, $(echo "$o2" | grep 'not loaded' | one_line 160); a second rm: exit 3"
    else
      res check CLI "$G_OWN" fail "run exit $rc; recordedRef: $(echo "$js" | grep -c recordedRef || true); sh exit $r1; rm exit $r2: $(echo "$o2" | one_line 200); again exit $r3: $(echo "$o3" | one_line 100); brig ls: [$(sandboxes)]"
    fi
    BRIG_PROFILE_DIR="$dir" bto 300 brig rm e2e-own < /dev/null > /dev/null 2>&1 || true
  fi

  # The hull brig drives: named on macOS, in the bundle on Linux.
  local real="${BRIG_RUNTIME_BIN:-}"
  is_mac || real="$BUNDLE_DIR/bin/hull"
  if [ ! -x "$real" ]; then
    res check CLI "$G_KEEP" skip "brig drives no hull on this host"
    rm -rf "$dir"
    return 0
  fi
  printf '#!/bin/sh\n[ "$1" = rm ] && { echo "e2e: rm refused" >&2; exit 1; }\nexec "%s" "$@"\n' "$real" > "$dir/hull"
  chmod +x "$dir/hull"
  rc=0; r1=0; r2=0
  out="$(bto 900 brig run -d ubuntu@keep < /dev/null 2>&1)" || rc=$?
  echo "brig run -d ubuntu@keep: exit $rc: $out"
  home="${BRIG_STATE_DIR:-$HOME/.brig}/homes/brig-ubuntu-keep"
  o1="$(BRIG_RUNTIME=hull BRIG_RUNTIME_BIN="$dir/hull" bto 300 brig rm ubuntu@keep < /dev/null 2>&1)" || r1=$?
  js="$([ -d "$home" ] && echo kept || echo gone)"
  dry="$(bto 60 brig ls < /dev/null 2>&1 || true)"
  o2="$(bto 300 brig rm ubuntu@keep < /dev/null 2>&1)" || r2=$?
  echo "rm with a hull that refuses: exit $r1: $o1"; echo "guest home: $js"; echo "ls: $dry"; echo "rm: exit $r2: $o2"
  if [ "$rc" = 0 ] && [ "$r1" = 1 ] && [ "$js" = kept ] && [ "$r2" = 0 ] && [ ! -d "$home" ] && [ -z "$(sandboxes)" ]; then
    res check CLI "$G_KEEP" pass "refused: exit 1, $(echo "$o1" | grep -v '^ ' | one_line 160), guest home kept; then rm: exit 0, sandbox and home gone"
  else
    res check CLI "$G_KEEP" fail "run exit $rc; refused rm exit $r1: $(echo "$o1" | one_line 200); guest home $js; rm exit $r2: $(echo "$o2" | one_line 160); home after: $([ -d "$home" ] && echo there || echo gone)"
  fi
  bto 300 brig rm ubuntu@keep < /dev/null > /dev/null 2>&1 || true
  rm -rf "$dir"
}

# gw_api SANDBOX: the API socket of SANDBOX's own network gateway, from its
# command line.
gw_api() {
  # shellcheck disable=SC2009
  ps -axww -o command= | grep '[n]etwork-gateway' | grep -F "$1" | sed -n 's/.* --api \([^ ]*\).*/\1/p' | head -n 1
}

# check_v080_grant: a route whose policy sets credential.grant has no secret
# in the store. The broker refuses its requests until a grant is placed on
# stdin, and again once the grant is revoked, has expired or its sandbox has
# stopped. The same sandbox carries the swap of a running gateway's egress,
# which rc26's hull did not have (#917).
check_v080_grant() {
  local G_DOC="policy check names a granted credential, and refuses a grant beside a secret or with another value (bd142e31)"
  local G_ARG="brig broker grant takes the value from stdin alone, and no refusal repeats one put on the command line (e8b654f4, dc329bad)"
  local G_GATE="A granted route is refused with grant.missing before the grant and after ungrant, and forwarded between (042e0a27)"
  local G_END="A grant ends at --expires-in, and with its sandbox (042e0a27)"
  local G_SCAN="A granted value is nowhere the guest can read, in no broker log and on no host command line (17de2109)"
  local G_SWAP="hull's gateway swaps a running sandbox's egress, and puts the base back by DELETE and at the deadline (bdd36df0, ea4691d6)"
  local boots=("$G_ARG" "$G_GATE" "$G_END" "$G_SCAN" "$G_SWAP")
  local ref=claude-code@grant sb=brig-claude-code-grant n out rc=0 ls b1 b2 val bad="" o r
  unset GH_TOKEN
  val="e2e-dummy-grant-$(rand_hex 16)"

  # grant_policy NAME CREDENTIAL
  grant_policy() {
    put_policy "$1" << YAML
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: { name: $1 }
spec:
  egress:
    default: deny
  routes:
    - name: echo
      upstream: $ECHO_ORIGIN
      credential: $2
      inject: { headers: { set: [{ name: X-E2e-Credential, value: "{value}" }] } }
      guest:
        env: { E2E_ROUTE_URL: "{route.url}", E2E_ROUTE_TOKEN: "{session.token}" }
      request: { allow: { methods: [GET], paths: [/headers] } }
YAML
  }
  grant_policy e2e-grant '{ grant: required }'
  grant_policy e2e-bad-grant-both '{ grant: required, secretRef: { name: e2e-none } }'
  grant_policy e2e-bad-grant-value '{ grant: optional }'
  # shellcheck disable=SC2064
  trap "bto 300 brig rm $ref < /dev/null > /dev/null 2>&1 || true; bto 60 brig policy detach e2e-grant claude-code -n grant < /dev/null > /dev/null 2>&1 || true; rm -f '$POLICY_DIR'/e2e-grant.yaml '$POLICY_DIR'/e2e-bad-grant-*.yaml" EXIT
  ls="$(bto 60 brig policy ls < /dev/null 2>&1 || true)"
  b1="$(echo "$ls" | grep 'e2e-bad-grant-both' || true)"
  b2="$(echo "$ls" | grep 'e2e-bad-grant-value' || true)"
  rm -f "$POLICY_DIR"/e2e-bad-grant-*.yaml
  run 60 brig policy attach e2e-grant claude-code -n grant < /dev/null || true
  out="$(bto 60 brig policy check claude-code -n grant < /dev/null 2>&1)" || rc=$?
  echo "policy ls: $b1 / $b2"; echo "policy check: exit $rc: $out"
  if [ "$rc" = 0 ] && echo "$out" | gq -E 'credential +granted at run time' &&
     echo "$b1" | gq 'credential.grant cannot be set beside credential.secretRef' &&
     echo "$b2" | gq 'credential.grant "optional" is not "required"'; then
    res check Policy "$G_DOC" pass "$(echo "$out" | grep 'granted at run time' | one_line 200); both bad documents refused"
  else
    res check Policy "$G_DOC" fail "check exit $rc: $(echo "$out" | one_line 200); beside a secret: [$(echo "$b1" | one_line 140)]; another value: [$(echo "$b2" | one_line 140)]"
  fi

  # No secret store is opened: a granted route reads none.
  rc=0
  out="$(bto 900 brig run -d "$ref" ${BROKER_RUN_ARGS[@]+"${BROKER_RUN_ARGS[@]}"} < /dev/null 2>&1)" || rc=$?
  echo "brig run -d $ref: exit $rc: $out"
  if [ "$rc" != 0 ]; then
    for n in "${boots[@]}"; do res check Broker "$n" fail "brig run -d $ref exit $rc: $(echo "$out" | one_line 300)"; done
    return 0
  fi

  # ask: the route's answer, as "<code> <granted|missing|other>".
  ask() {
    local a c b
    a="$(GSH_QUIET=1 gsh "$ref" "$REQ; req GET \"\$E2E_ROUTE_URL/headers\" -H \"Authorization: Bearer \$E2E_ROUTE_TOKEN\"")" || true
    c="$(kv HTTP "$a" | cut -c1-3)"
    b="$(kv BODY "$a")"
    if echo "$b" | gq -i '"x-e2e-credential":"\[redacted\]"'; then echo "$c granted"
    elif [ "$c" = 403 ] && echo "$b" | gq 'none is granted to it now'; then echo "$c missing"
    else echo "$c other: $(echo "$b" | one_line 160)"; fi
  }
  # place ID TTL: the grant, with the value on stdin.
  place() { printf '%s' "$val" | bto 60 brig broker grant "$sb" --route echo --id "$1" --expires-in "$2" 2>&1; }

  # A value on the command line, twice wrong, and one that is not UTF-8.
  r=0; o="$(bto 60 brig broker grant "$sb" "$val" --route echo --id g0 --expires-in 1h < /dev/null 2>&1)" || r=$?
  echo "$o" | gq -F "$val" && bad="$bad operand-repeated"; [ "$r" = 2 ] || bad="$bad operand:exit$r"
  r=0; o="$(bto 60 brig broker grant "$sb" --value="$val" --route echo --id g0 --expires-in 1h < /dev/null 2>&1)" || r=$?
  echo "$o" | gq -F "$val" && bad="$bad flag-repeated"; [ "$r" = 2 ] || bad="$bad flag:exit$r"
  r=0; o="$(bto 60 brig broker grant "$sb" --route echo --id g0 --expires-in 1h < /dev/null 2>&1)" || r=$?
  [ "$r" = 1 ] || bad="$bad empty:exit$r"
  r=0; o="$(printf 'e2e\377' | bto 60 brig broker grant "$sb" --route echo --id g0 --expires-in 1h 2>&1)" || r=$?
  { [ "$r" = 1 ] && echo "$o" | gq 'not valid UTF-8'; } || bad="$bad utf8:exit$r"
  r=0; o="$(printf x | bto 60 brig broker grant "$sb" --route echo --id g0 --expires-in 25h 2>&1)" || r=$?
  [ "$r" = 2 ] || bad="$bad ttl:exit$r"
  if [ -z "$bad" ]; then
    res check Broker "$G_ARG" pass "an operand and a --value flag: exit 2, the value not repeated; empty stdin and a byte outside UTF-8: exit 1; 25h: exit 2"
  else
    res check Broker "$G_ARG" fail "wrong:$bad; last: $(echo "$o" | one_line 200)"
  fi

  local a0 a1 a2 a3 a4 a5 p1 u1 dump h1 h2 h3
  a0="$(ask)"
  p1="$(place g1 1h)" || true
  a1="$(ask)"
  dump="$(GSH_TIMEOUT=600 GSH_QUIET=1 gsh "$ref" "$SCAN")" || true
  h1="$(count_of "$val" "$dump")"
  h2="$(count_of "$val" "$(find "$BROKER_DIR" -name '*.log' -exec cat {} + 2> /dev/null)")"
  h3="$(count_of "$val" "$(ps -axww -o command= 2> /dev/null)")"
  u1="$(bto 60 brig broker ungrant "$sb" g1 < /dev/null 2>&1 || true)"
  a2="$(ask)"
  echo "before: $a0; grant: $p1; granted: $a1; ungrant: $u1; after: $a2"
  if [ "$a0" = "403 missing" ] && [ "$a1" = "200 granted" ] && [ "$a2" = "403 missing" ] && grep -q 'check=grant.missing' "$BROKER_DIR/audit.log"; then
    res check Broker "$G_GATE" pass "before: 403; granted: 200, the upstream got the header, [redacted] on the way back; after ungrant: 403; audit check=grant.missing"
  else
    res check Broker "$G_GATE" fail "before [$a0], granted [$a1], after ungrant [$a2]; grant said: $(echo "$p1" | one_line 200)"
  fi
  if [ "$h1" = 0 ] && [ "$h2" = 0 ] && [ "$h3" = 0 ] && [ "${#dump}" -gt 1000 ]; then
    res check Broker "$G_SCAN" pass "0 hits in ${#dump} bytes of the guest, in the broker's logs and in the host's process list, with the grant live"
  else
    res check Broker "$G_SCAN" fail "guest $h1 hits in ${#dump} bytes, broker logs $h2, host process list $h3"
  fi

  place g2 20s || true
  a3="$(ask)"
  sleep 21
  a4="$(ask)"

  # The gateway's swap, before the stop below. open: whether example.com
  # answers from the guest, straight through the gateway.
  local api c1 c2 c3 s0 s1 s2 s3 s4
  open() { kv OPEN "$(gsh "$ref" 'curl -sS -m 10 -o /dev/null https://example.com 2> /dev/null && echo OPEN=yes || echo OPEN=no')"; }
  # until SECONDS: that far ahead, RFC 3339.
  until_in() { python3 -c 'import datetime,sys; print((datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=int(sys.argv[1]))).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$1"; }
  api="$(gw_api "$sb" || true)"
  if [ -z "$api" ]; then
    res check Network "$G_SWAP" skip "no hull gateway of $sb with an API socket on this host"
  else
    s0="$(open)"
    c1="$(curl -sS -m 10 --unix-socket "$api" -o /dev/null -w '%{http_code}' -X PUT -d "{\"default\":\"allow\",\"until\":\"$(until_in 300)\"}" http://gw/egress 2>&1 || true)"
    s1="$(open)"
    c2="$(curl -sS -m 10 --unix-socket "$api" -o /dev/null -w '%{http_code}' -X DELETE http://gw/egress 2>&1 || true)"
    s2="$(open)"
    c3="$(curl -sS -m 10 --unix-socket "$api" -o /dev/null -w '%{http_code}' -X PUT -d "{\"default\":\"allow\",\"until\":\"$(until_in 15)\"}" http://gw/egress 2>&1 || true)"
    s3="$(open)"
    sleep 17
    s4="$(open)"
    echo "base $s0; PUT $c1 $s1; DELETE $c2 $s2; PUT for 15 s $c3 $s3; after it $s4"
    if [ "$s0 $c1 $s1 $c2 $s2 $c3 $s3 $s4" = "no 200 yes 200 no 200 yes no" ]; then
      res check Network "$G_SWAP" pass "example.com under default: deny is closed, open after a swap to allow, closed after DELETE, open for a 15 s swap and closed after it"
    else
      res check Network "$G_SWAP" fail "example.com open: base $s0; swap (HTTP $c1) $s1; DELETE (HTTP $c2) $s2; 15 s swap (HTTP $c3) $s3; after it $s4. Want no, yes, no, yes, no"
    fi
  fi

  place g3 1h || true
  run 300 brig stop "$ref" < /dev/null || true
  bto 900 brig run -d "$ref" ${BROKER_RUN_ARGS[@]+"${BROKER_RUN_ARGS[@]}"} < /dev/null 2>&1 || true
  a5="$(ask)"
  echo "a 20 s grant: $a3, then $a4; a 1 h grant after stop and a new boot: $a5"
  if [ "$a3" = "200 granted" ] && [ "$a4" = "403 missing" ] && [ "$a5" = "403 missing" ]; then
    res check Broker "$G_END" pass "a 20 s grant: 200, then 403 after it; a 1 h grant: 403 after brig stop and a new boot"
  else
    res check Broker "$G_END" fail "a 20 s grant: [$a3] then [$a4]; after stop and a new boot: [$a5]"
  fi
}

# check_v080_old_images: once a newer version of an image boots, brig removes
# the versions it booted before under that name, and nothing else (#889). Two
# small images, pulled by digest, stand for old versions of claude-code's: one
# last booted two hours ago, and one a minute ago, which the hour of grace
# keeps. A third is in no record, as an image the user pulled. macOS only:
# brig leaves hull's images on Linux alone.
check_v080_old_images() {
  local G="A newer image that boots removes the older version brig booted, and keeps a recent one and one brig never booted (4c3f8fff, #889)"
  local state="${BRIG_STATE_DIR:-$HOME/.brig}/images.json" img refs="" t d old new mine out rc=0 list i
  for t in 1.35 1.36 1.37; do
    d="$(python3 - "$t" << 'PY'
import json, sys, urllib.request
repo = "library/busybox"
tok = json.load(urllib.request.urlopen(f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull", timeout=30))["token"]
r = urllib.request.Request(f"https://registry-1.docker.io/v2/{repo}/manifests/{sys.argv[1]}", method="HEAD", headers={
    "Authorization": "Bearer " + tok, "Accept": "application/vnd.oci.image.index.v1+json,application/vnd.docker.distribution.manifest.list.v2+json"})
print(urllib.request.urlopen(r, timeout=30).headers["Docker-Content-Digest"])
PY
)" || true
    case "$d" in sha256:*) ;; *) res check Runtime "$G" skip "Docker Hub gave no digest for busybox:$t"; return 0 ;; esac
    if ! run 300 hull pull "docker.io/library/busybox@$d" < /dev/null; then
      res check Runtime "$G" skip "hull pull of busybox:$t by digest failed"
      return 0
    fi
    refs="$refs docker.io/library/busybox@$d"
  done
  old="$(echo "$refs" | awk '{ print $1 }')"; new="$(echo "$refs" | awk '{ print $2 }')"; mine="$(echo "$refs" | awk '{ print $3 }')"
  img="$(bto 30 brig agent show claude-code --json < /dev/null | field image)"
  python3 - "$state" "$img" "$old" "$new" << 'PY'
import datetime, json, os, sys
path, img, old, new = sys.argv[1:]
now = datetime.datetime.now(datetime.timezone.utc)
stamp = lambda s: (now - datetime.timedelta(seconds=s)).strftime("%Y-%m-%dT%H:%M:%SZ")
all_ = json.load(open(path)) if os.path.exists(path) else {}
all_[img] = [{"bootRef": old, "usedAt": stamp(7200)}, {"bootRef": new, "usedAt": stamp(60)}] + (all_.get(img) or [])
os.makedirs(os.path.dirname(path), exist_ok=True)
json.dump(all_, open(path, "w"))
PY
  out="$(bto 900 brig run -d claude-code@oldimg --mem 2048 < /dev/null 2>&1)" || rc=$?
  echo "brig run -d claude-code@oldimg: exit $rc: $out"
  # The removal goes on after brig has returned.
  for i in 1 2 3 4 5 6 7 8 9 10; do
    list="$(bto 60 hull images --json < /dev/null 2>&1 || true)"
    echo "$list" | gq -F "${old#*@}" || break
    sleep 2
  done
  echo "after $i looks, hull images: $list"; echo "images.json:"; cat "$state" || true
  local h_old h_new h_mine
  h_old="$(echo "$list" | grep -cF "$old" || true)"; h_new="$(echo "$list" | grep -cF "$new" || true)"; h_mine="$(echo "$list" | grep -cF "$mine" || true)"
  if [ "$rc" = 0 ] && [ "$h_old" = 0 ] && [ "$h_new" -ge 1 ] && [ "$h_mine" -ge 1 ]; then
    res check Runtime "$G" pass "removed: the version last booted 2 h ago; kept: the one booted 1 min ago, and one not in brig's record"
  else
    res check Runtime "$G" fail "run exit $rc; in hull's store: booted 2 h ago $h_old, want 0; booted 1 min ago $h_new, want 1; not in the record $h_mine, want 1: $(echo "$out" | tail -n 2 | one_line 200)"
  fi
  bto 300 brig rm claude-code@oldimg < /dev/null > /dev/null 2>&1 || true
  for t in $refs; do bto 60 hull rmi "$t" < /dev/null > /dev/null 2>&1 || true; done
}
