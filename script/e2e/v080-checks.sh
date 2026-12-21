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
  if [ "$rc" = 0 ] && echo "$out" | grep -Eq '^brig-broker [^ ]+ \([0-9a-f]{7}, ' && [ "$rc2" = 2 ] && echo "$out2" | grep -q 'usage: brig-broker'; then
    res check Broker "$G_BVER" pass "$(echo "$out" | one_line 160); with an extra argument exit 2 and the usage"
  else
    res check Broker "$G_BVER" fail "--version exit $rc: $(echo "$out" | one_line 160); --version extra exit $rc2: $(echo "$out2" | one_line 160)"
  fi

  rc=0; rc2=0
  out="$(bto 30 brig host status < /dev/null 2>&1)" || rc=$?
  out2="$(bto 30 brig policy relax --help < /dev/null 2>&1)" || rc2=$?
  echo "brig host status: exit $rc: $out"
  echo "brig policy relax --help: exit $rc2: $out2"
  if [ "$rc" != 0 ] && echo "$out" | grep -q 'is part of Brig Enterprise, and this is Brig Community' &&
     [ "$rc2" != 0 ] && echo "$out2" | grep -q 'unknown policy subcommand "relax"'; then
    res check Enterprise "$G_ENT" pass "brig host: exit $rc, $(echo "$out" | one_line 140); brig policy relax: exit $rc2, $(echo "$out2" | one_line 120)"
  else
    res check Enterprise "$G_ENT" fail "brig host: exit $rc: $(echo "$out" | one_line 200); brig policy relax: exit $rc2: $(echo "$out2" | one_line 200)"
  fi

  rc=0; rc2=0
  out="$(BRIG_SECRET_STORE=vault bto 30 brig secret ls < /dev/null 2>&1)" || rc=$?
  out2="$(BRIG_SECRET_STORE=gcp-secret-manager BRIG_SECRET_STORE_GCP_PROJECT='' bto 30 brig secret ls < /dev/null 2>&1)" || rc2=$?
  echo "BRIG_SECRET_STORE=vault brig secret ls: exit $rc: $out"
  echo "BRIG_SECRET_STORE=gcp-secret-manager brig secret ls: exit $rc2: $out2"
  if [ "$rc" != 0 ] && echo "$out" | grep -q 'which is not a secret store: it is keyring (the default) or gcp-secret-manager' &&
     [ "$rc2" != 0 ] && echo "$out2" | grep -q 'needs BRIG_SECRET_STORE_GCP_PROJECT'; then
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
  if [ "$rc" != 0 ] && echo "$out" | grep -q -- '--aws-profile does not combine with --from-command' && [ ! -e "$f" ]; then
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
  if echo "$out" | grep -q 'allow rule  methods GET  paths /get' && echo "$out" | grep -q 'allow rule  methods POST  paths /post' &&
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
  if echo "$out" | grep -q 'brig writes the gcloud token file variable itself'; then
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
  echo "$out" | grep 'e2e-ulim-unknown' | grep -q 'unknown limit "e2elimit"' || bad_u="$bad_u unknown"
  echo "$out" | grep 'e2e-ulim-softhard' | grep -q 'soft 8192 is above hard 4096' || bad_u="$bad_u softhard"
  echo "$out" | grep 'e2e-ulim-nofile' | grep -q 'no limit is not an option for nofile' || bad_u="$bad_u nofile"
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
  echo "$out" | grep 'e2e-pspec-repo' | grep -q 'must be a GitHub owner/name' || bad_p="$bad_p repo"
  echo "$out" | grep 'e2e-pspec-ref' | grep -q 'must be a branch, tag or full commit SHA' || bad_p="$bad_p ref"
  echo "$out" | grep 'e2e-pspec-twice' | grep -q 'is listed twice' || bad_p="$bad_p twice"
  echo "$out" | grep 'e2e-pspec-noinstall' | grep -q 'plugins needs pluginInstall' || bad_p="$bad_p noinstall"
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
      abs)     echo "$out" | grep -q 'is absolute' ;;
      up)      echo "$out" | grep -q 'has a .. component' ;;
      missing) echo "$out" | grep -q 'does not exist' ;;
      file)    echo "$out" | grep -q 'is not a directory' ;;
      link)    echo "$out" | grep -q 'is a symlink to' ;;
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
  if [ "$r1" = 3 ] && echo "$o1" | grep -q 'brig run --target t' &&
     echo "$o1" | grep -Eq 'does not start it|starts it, after you approve' &&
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
  if [ "$rc" = 4 ] && echo "$out" | grep -q "hull at $d/old/hull is 0.2.0, and this brig needs hull" &&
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
  if echo "$dold" | grep -E '^ *[a-z!-]+ +runtime ' | grep -q 'older than the hull' &&
     [ -n "$ver" ] && ! echo "$ver" | grep -q 'older than'; then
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
    if [ "$rc" != 0 ] && echo "$out" | grep -q 'which only hull on macOS applies for now' && [ -z "$(sandboxes)" ]; then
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
  if echo "$out" | grep -q '^PLUGINS *bad from github.com/brig-sh/hull, installed by the profile.s own script' &&
     echo "$out" | grep -Eq '^ +good from github.com/brig-sh/brig@main, installed by the profile.s own script'; then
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
  if [ "$rc" != 0 ] && echo "$out" | grep -q 'plugin "good" needs github.com. Allow it in policy "e2e-plug-deny"' &&
     [ "$r2" != 0 ] && echo "$out2" | grep -q 'needs github.com, but the run is offline' && [ -z "$(sandboxes)" ]; then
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
  if [ "$rc" = 0 ] && echo "$out" | grep -q 'could not install plugin "bad" from' && echo "$out" | grep -q 'e2e: bad fails on purpose' &&
     echo "$out2" | grep -q 'could not install plugin "bad"' && ! echo "$out" | grep -q 'could not install plugin "good"'; then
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
  if [ "$rc" = 8 ] && echo "$out" | grep -q 'is not approved to run as shown above, and there is no terminal to ask on' &&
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
     ! kv ROOT "$g" | grep -q 'e2e-in-root'; then
    res check Brigfile "$G_SUB" pass "pwd /work/app, BRIG_PROJECT /work/app, web/app's file there, /work holds [$(kv ROOT "$g")]"
  else
    res check Brigfile "$G_SUB" fail "run exit $rc; pwd [$(kv PWD "$g")], BRIG_PROJECT [$(kv PROJ "$g")], app file [$(kv APP "$g")], /work [$(kv ROOT "$g")]"
  fi

  local js ls1
  js="$(cd "$d" && bto 60 brig info --target web --json < /dev/null 2>&1 || true)"
  ls1="$(bto 60 brig ls < /dev/null 2>&1 || true)"
  echo "info --target web --json: $js"
  echo "brig ls: $ls1"
  if echo "$js" | grep -q '"kind": *"TargetSession"' && echo "$js" | grep -q '"guest": *"/work/app"' &&
     echo "$ls1" | grep -q '^TARGET' && echo "$ls1" | grep -Eq '^web +.* running '; then
    res check Brigfile "$G_INFO" pass "kind TargetSession, project /work/app; brig ls: $(echo "$ls1" | grep -E '^(TARGET|web) ' | one_line 200)"
  else
    res check Brigfile "$G_INFO" fail "info: $(echo "$js" | one_line 240); ls: $(echo "$ls1" | one_line 200)"
  fi

  mv "$d/Brigfile" "$d/Brigfile.away"
  g="$(v080_sh web "$d" 'cat e2e-written; exit 7')"
  st="$(kv EXIT "$g")"
  mv "$d/Brigfile.away" "$d/Brigfile"
  if [ "$st" = 7 ] && echo "$g" | grep -qx hi && [ "$(cat "$d/web/app/e2e-written" 2> /dev/null)" = hi ]; then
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
  if [ "$c_xpost" = 403 ] && [ "$c_xget" = 403 ] && echo "$b_xpost" | grep -q 'request.allow.rules' &&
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
