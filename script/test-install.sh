#!/bin/sh
# Run install.sh's Linux path against stubs and check what it says about a
# brig that is already on PATH.
#
# curl serves fixtures from a scratch directory: a brig release and a runtime
# installer that only lays down a launcher and a brig for install.sh to
# replace. uname says Linux, so this runs on macOS too, and id says root for
# the node-wide case. Nothing outside the scratch directory is written.
#
# Usage: script/test-install.sh

set -eu

here="$(cd "$(dirname "$0")/.." && pwd)"

skip() { echo "SKIP: $*"; exit 0; }
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok - $*"; }

# A cosign on the base PATH makes install.sh check a signature the fixtures do
# not carry.
if PATH=/usr/bin:/bin command -v cosign > /dev/null 2>&1; then
  skip "cosign is in /usr/bin or /bin"
fi

T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/stub" "$T/root-stub" "$T/home" "$T/pkg" "$T/usrlocal/bin"

sha() {
  if command -v sha256sum > /dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# The brig release.
rel="$T/srv/brig-sh/brig/releases/download/v9.9.9"
mkdir -p "$rel"
printf '#!/bin/sh\necho brig 9.9.9\n' > "$T/pkg/brig"
printf '#!/bin/sh\nexit 0\n' > "$T/pkg/brigd"
printf '#!/bin/sh\nexit 0\n' > "$T/pkg/brig-broker"
chmod 0755 "$T/pkg/brig" "$T/pkg/brigd" "$T/pkg/brig-broker"
# release <files...>: the brig release archive, holding the files named.
release() {
  tar -C "$T/pkg" -czf "$rel/brig-9.9.9-linux-amd64.tar.gz" "$@"
  echo "$(sha "$rel/brig-9.9.9-linux-amd64.tar.gz")  brig-9.9.9-linux-amd64.tar.gz" > "$rel/checksums.txt"
}
release brig brigd brig-broker

# The runtime installer. As a user it puts a launcher in ~/.local/bin and a
# brig in the tree, as the bundle's does, with the broker of the bundle's own brig
# release and a pins.env that names both. As root it fails: the node-wide checks
# run before it.
rt="$T/srv/NOFireAI/brig-standalone-linux/releases/download/v0.0.0-test"
mkdir -p "$rt"
cat > "$rt/install.sh" <<'RT'
#!/bin/sh
set -eu
[ "$(id -u)" != 0 ] || exit 1
mkdir -p "$HOME/.local/share/brig/data/bin" "$HOME/.local/bin"
printf '#!/bin/sh\nexit 0\n' > "$HOME/.local/share/brig/data/bin/brig"
printf '#!/bin/sh\nexec "$HOME/.local/share/brig/data/bin/brig" "$@"\n' > "$HOME/.local/bin/brig"
printf '#!/bin/sh\nexit 0\n' > "$HOME/.local/share/brig/data/bin/brig-broker"
printf 'BUNDLE_VERSION=v0.0.0-test\nBRIG_VERSION=v0.0.1\nBRIG_BROKER_INSTALLED=true\n' > "$HOME/.local/share/brig/data/pins.env"
chmod 0755 "$HOME/.local/share/brig/data/bin/brig" "$HOME/.local/bin/brig" "$HOME/.local/share/brig/data/bin/brig-broker"
RT
echo "$(sha "$rt/install.sh")  install.sh" > "$rt/checksums.txt"

cat > "$T/stub/curl" <<STUB
#!/bin/sh
out=""; url=""
while [ \$# -gt 0 ]; do
  case "\$1" in
    -o) out="\$2"; shift 2 ;;
    -*) shift ;;
    *) url="\$1"; shift ;;
  esac
done
src="$T/srv/\${url#https://github.com/}"
[ -f "\$src" ] || exit 22
if [ -n "\$out" ]; then cp "\$src" "\$out"; else cat "\$src"; fi
STUB
cat > "$T/stub/uname" <<'STUB'
#!/bin/sh
case "$1" in
  -s) echo Linux ;;
  -m) echo x86_64 ;;
  *) exec /usr/bin/uname "$@" ;;
esac
STUB
cat > "$T/root-stub/id" <<'STUB'
#!/bin/sh
[ "$*" = -u ] && { echo 0; exit 0; }
exec /usr/bin/id "$@"
STUB
chmod 0755 "$T/stub"/* "$T/root-stub"/*

# The brig an earlier install left in /usr/local/bin.
printf '#!/bin/sh\necho old brig\n' > "$T/usrlocal/bin/brig"
chmod 0755 "$T/usrlocal/bin/brig"

# run_install <PATH>: install.sh with the given PATH, output in $T/out.log.
# BRIG_EDITION is unset unless $edition names one, and $runtime names a runtime
# bundle other than the stubbed one.
run_install() {
  rm -rf "${T:?}/home"
  mkdir -p "$T/home"
  set +e
  env -u XDG_DATA_HOME -u BRIG_VERSION -u BRIG_RUNTIME_VERSION -u BRIG_EDITION \
    ${edition:+"BRIG_EDITION=$edition"} \
    HOME="$T/home" PATH="$1" \
    BRIG_VERSION=v9.9.9 BRIG_RUNTIME_VERSION="${runtime:-v0.0.0-test}" \
    BRIG_INSTALL_COSIGN=0 BRIG_INSTALL_DIR="$T/usrlocal/bin" \
    sh "$here/install.sh" > "$T/out.log" 2>&1
  rc=$?
  set -e
}

base="/usr/bin:/bin:/usr/sbin:/sbin"
user_bin="$T/home/.local/bin"

# 1. A user whose PATH has /usr/local/bin first: say which brig runs, and how
#    to put ~/.local/bin first. Nothing about removing a file they cannot.
run_install "$T/stub:$T/usrlocal/bin:$user_bin:$base"
[ "$rc" = 0 ] || { cat "$T/out.log" >&2; fail "the user install failed"; }
grep -qF "\`brig\` on your PATH is $T/usrlocal/bin/brig" "$T/out.log" \
  || { cat "$T/out.log" >&2; fail "no word about the brig ahead on PATH"; }
# The literal line a user copies, so no expansion.
# shellcheck disable=SC2016
grep -qF 'export PATH="$HOME/.local/bin:$PATH"' "$T/out.log" \
  || { cat "$T/out.log" >&2; fail "no PATH line to copy"; }
if grep -q "remove it" "$T/out.log"; then
  fail "a user install was told to remove a file it does not own"
fi
ok "a user install with /usr/local/bin first gets the PATH change"
[ -x "$T/home/.local/share/brig/data/bin/brig-broker" ] \
  || { cat "$T/out.log" >&2; fail "the release's brig-broker was not installed beside brig"; }
ok "a user install puts brig-broker beside brig"
pins="$T/home/.local/share/brig/data/pins.env"
if ! grep -qx 'BRIG_VERSION=v9.9.9' "$pins" || ! grep -qx 'BRIG_BROKER_INSTALLED=true' "$pins" \
  || [ "$(grep -c '^BRIG_BROKER_INSTALLED=' "$pins")" != 1 ]; then
  cat "$pins" >&2
  fail "pins.env does not name the brig and broker installed"
fi
ok "pins.env names the brig and broker installed"

# 2. The same with ~/.local/bin off PATH altogether.
run_install "$T/stub:$T/usrlocal/bin:$base"
grep -qF "\`brig\` on your PATH is $T/usrlocal/bin/brig" "$T/out.log" \
  || { cat "$T/out.log" >&2; fail "no word about the brig on PATH"; }
ok "a user install without ~/.local/bin on PATH gets the PATH change"

# 3. ~/.local/bin already first: nothing to say.
run_install "$T/stub:$user_bin:$T/usrlocal/bin:$base"
[ "$rc" = 0 ] || { cat "$T/out.log" >&2; fail "the user install failed"; }
if grep -q -e "on your PATH is" -e "remove it" "$T/out.log"; then
  cat "$T/out.log" >&2
  fail "a user install with the right PATH was warned"
fi
ok "a user install with ~/.local/bin first is not warned"

# 4. Node-wide: the earlier brig in DEST is root's to remove.
run_install "$T/root-stub:$T/stub:$T/usrlocal/bin:$base"
grep -qF "$T/usrlocal/bin/brig is from an earlier install, and may run instead of the bundle's launcher; remove it" "$T/out.log" \
  || { cat "$T/out.log" >&2; fail "a node-wide install lost the advice to remove it"; }
ok "a node-wide install is still told to remove it"
# The runtime installer stops here, as it does on a host that needs root's
# setup first. Its own words say "run this installer again", and through this
# one that means the command the user typed.
grep -qF "run this same install command again" "$T/out.log" \
  || { cat "$T/out.log" >&2; fail "a stopped runtime install does not say to run this one again"; }
ok "a stopped runtime install says to run this install again"

# 4b. A runtime bundle whose launcher runs nerdctl is refused by name, before
#     its installer is fetched. rc24, the first one that runs hull, is not.
for old in v0.1.0-rc7 v0.1.0-rc19 v0.1.0-rc23; do
  runtime=$old run_install "$T/stub:$user_bin:$T/usrlocal/bin:$base"
  [ "$rc" != 0 ] || { cat "$T/out.log" >&2; fail "the runtime bundle $old was installed"; }
  grep -qF "the runtime bundle $old runs nerdctl, which brig no longer drives" "$T/out.log" \
    || { cat "$T/out.log" >&2; fail "the refusal of $old does not say why"; }
done
runtime=v0.1.0-rc24 run_install "$T/stub:$user_bin:$T/usrlocal/bin:$base"
if grep -qF "which brig no longer drives" "$T/out.log"; then
  cat "$T/out.log" >&2
  fail "the first runtime bundle that runs hull was refused"
fi
ok "a runtime bundle that runs nerdctl is refused"

# 5. A release from before the credential broker carries no brig-broker, and
#    still installs.
release brig brigd
run_install "$T/stub:$user_bin:$T/usrlocal/bin:$base"
[ "$rc" = 0 ] || { cat "$T/out.log" >&2; fail "a release without brig-broker did not install"; }
[ ! -e "$T/home/.local/share/brig/data/bin/brig-broker" ] \
  || fail "the bundle's brig-broker stayed beside a brig from a release that has none"
grep -qx 'BRIG_BROKER_INSTALLED=false' "$T/home/.local/share/brig/data/pins.env" \
  || { cat "$T/home/.local/share/brig/data/pins.env" >&2; fail "pins.env still names a broker"; }
ok "a release without brig-broker still installs, and leaves no broker"

# 6. BRIG_EDITION=enterprise installs the Brig Enterprise archive, and never
#    falls back to the Community one. First a release without it: the install
#    stops before the runtime installer writes anything.
release brig brigd brig-broker
ent_bin="$T/home/.local/share/brig/data/bin/brig"
edition=enterprise run_install "$T/stub:$user_bin:$T/usrlocal/bin:$base"
[ "$rc" != 0 ] || { cat "$T/out.log" >&2; fail "an enterprise install without its archive succeeded"; }
[ ! -e "$ent_bin" ] || fail "an enterprise install without its archive installed a brig"
ok "an enterprise install stops when the release has no Enterprise archive"

# The Enterprise archive, listed in the same checksums.txt.
mkdir -p "$T/pkg-ent"
printf '#!/bin/sh\necho brig 9.9.9 enterprise\n' > "$T/pkg-ent/brig"
cp "$T/pkg/brigd" "$T/pkg/brig-broker" "$T/pkg-ent/"
chmod 0755 "$T/pkg-ent/brig"
ent_archive=brig-enterprise-9.9.9-linux-amd64.tar.gz
tar -C "$T/pkg-ent" -czf "$rel/$ent_archive" brig brigd brig-broker
echo "$(sha "$rel/$ent_archive")  $ent_archive" >> "$rel/checksums.txt"
edition=enterprise run_install "$T/stub:$user_bin:$T/usrlocal/bin:$base"
[ "$rc" = 0 ] || { cat "$T/out.log" >&2; fail "the enterprise install failed"; }
grep -qF "checksum ok: $ent_archive" "$T/out.log" \
  || { cat "$T/out.log" >&2; fail "the Enterprise archive was not checked"; }
grep -q enterprise "$ent_bin" || fail "the brig installed is not the Enterprise one"
ok "BRIG_EDITION=enterprise installs the Enterprise archive, checked"

# An Enterprise archive that does not match checksums.txt is refused.
printf 'tampered\n' >> "$rel/$ent_archive"
edition=enterprise run_install "$T/stub:$user_bin:$T/usrlocal/bin:$base"
[ "$rc" != 0 ] || { cat "$T/out.log" >&2; fail "a tampered Enterprise archive installed"; }
grep -qF "checksum mismatch for $ent_archive" "$T/out.log" \
  || { cat "$T/out.log" >&2; fail "a tampered Enterprise archive was not named"; }
[ ! -e "$ent_bin" ] || fail "a tampered Enterprise archive installed a brig"
ok "a tampered Enterprise archive is refused"

# 7. Any other edition stops before anything is downloaded or written.
edition=enterprize run_install "$T/stub:$user_bin:$T/usrlocal/bin:$base"
[ "$rc" != 0 ] || { cat "$T/out.log" >&2; fail "BRIG_EDITION=enterprize installed"; }
grep -qF 'BRIG_EDITION is "enterprize", which is not an edition. Set it to community or enterprise' "$T/out.log" \
  || { cat "$T/out.log" >&2; fail "BRIG_EDITION=enterprize was not refused by name"; }
if grep -q "downloading" "$T/out.log" || [ -n "$(ls -A "$T/home")" ]; then
  cat "$T/out.log" >&2
  fail "BRIG_EDITION=enterprize downloaded or wrote something"
fi
ok "an unknown BRIG_EDITION is refused before any download"
