#!/usr/bin/env bash
# Publish the release for one channel build.
#
# This is the "Publish the channel release" step of
# .github/workflows/channel.yml. It runs in the checkout of the commit being
# built and leaves a per-build release behind for the render, tap and prune
# steps that follow.
#
# Two cases that used to fail the run without anything being wrong are handled
# here instead:
#
#   - main has moved on since this run started. A merge that changes a file
#     under .github/workflows/ makes GitHub refuse a tag whose tree carries
#     the older workflow, because GITHUB_TOKEN cannot hold the workflows
#     permission. The newer run publishes a newer build, so this build stops
#     with a notice and without failing.
#   - The tag already exists. A second push event for the same commit finds
#     the tag the first run made. If its release is published there is
#     nothing left to publish, but the steps after this one still run: the
#     casks are rendered from the release's own archives, downloaded into
#     dist/, so a tap push that failed earlier can be repaired without the
#     casks naming hashes this run's freshly signed copies would give them.
#     A draft or a bare tag left by a run that failed part way was never
#     installable, so it is removed and replaced.
#
# Usage:
#   script/channel-release.sh              publish the build in the current tree
#   script/channel-release.sh --self-test  prove the guards against a stub gh
set -euo pipefail

# publish publishes HEAD as the channel release and writes `tag=` to
# $GITHUB_OUTPUT. When it skips because main has moved on it writes nothing:
# the steps after it run only when the output names a tag.
publish() {
	local tag built tip side state
	tag="channel-$CHANNEL-$V"
	built="$(git rev-parse --short HEAD)"

	# Only main follows the tip of main. An experimental build is a named
	# ref, which is normally not the tip, so the check does not apply to it.
	if [ "$CHANNEL" = "main" ]; then
		tip="$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/main" --jq .object.sha)"
		if [ "$tip" != "$(git rev-parse HEAD)" ]; then
			echo "::notice::main has moved on to ${tip:0:7}; $built is superseded and does not publish"
			return 0
		fi
	fi

	# gh release view exits non-zero when there is no release for the tag.
	if state="$(gh release view "$tag" --json isDraft --jq .isDraft 2>/dev/null)"; then
		if [ "$state" = "false" ]; then
			# The casks hash what is in dist/, and this run built its own
			# copies: the macOS binaries are signed again in every run, so
			# their hashes are not the ones the release holds. Render from the
			# release's archives instead, which keeps the tap repair below
			# working and the casks installable.
			gh release download "$tag" --dir dist --clobber \
				--pattern 'brig-*.tar.gz' --pattern 'brig-enterprise-*.tar.gz' \
				--pattern 'checksums.txt'
			echo "::notice::$tag is already published; the casks render from its archives"
			echo "tag=$tag" >> "$GITHUB_OUTPUT"
			return 0
		fi
		echo "removing the draft release $tag left by an earlier run"
		gh release delete "$tag" --cleanup-tag --yes
	elif gh api "repos/$GITHUB_REPOSITORY/git/ref/tags/$tag" >/dev/null 2>&1; then
		echo "removing the tag $tag, which has no release"
		gh api -X DELETE "repos/$GITHUB_REPOSITORY/git/refs/tags/$tag"
	fi

	side="$(git -c user.name=brig-sh-bot -c user.email=bot@brig.sh \
		commit-tree 'HEAD^{tree}' -p HEAD \
		-m "brig $V, the $CHANNEL channel build of $built")"
	# The checkout persisted no credentials, so the push is given one.
	git push "https://x-access-token:${TOKEN}@github.com/${GITHUB_REPOSITORY}.git" \
		"$side:refs/tags/$tag"
	# Both editions, from this one build, as on a stable release.
	# checksums.txt as well as the archives: the tap's CI asks each
	# release whether it really published the sha256 its cask claims,
	# and a channel cask has to answer that the same way a stable one
	# does.
	gh release create "$tag" --draft --prerelease --verify-tag \
		--title "brig $V ($CHANNEL channel)" \
		--notes "Built from $SOURCE at $built. Not a release." \
		dist/brig-"$V"-*.tar.gz dist/brig-enterprise-"$V"-*.tar.gz \
		dist/checksums.txt
	gh release edit "$tag" --draft=false
	echo "tag=$tag" >> "$GITHUB_OUTPUT"
}

# self_test proves, against a stub gh and a local bare repository, that:
#   - a main build main has moved past exits successfully without tagging;
#   - a main build at the tip of main pushes the side commit and publishes;
#   - a tag whose release is already published exits successfully and stays;
#   - a draft release or a bare tag left by a failed run is removed and
#     replaced;
#   - an experimental build never checks the tip of main.
self_test() {
	local self tmp bad=0 repo out v built tag before
	self="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
	tmp="$(mktemp -d)" || return 1
	# The path is expanded now, not at exit, when tmp is out of scope.
	# shellcheck disable=SC2064
	trap "rm -rf '$tmp'" EXIT

	mkdir -p "$tmp/bin" "$tmp/state" "$tmp/home"
	STATE="$tmp/state"
	GH_LOG="$tmp/gh.log"
	REMOTE="$tmp/remote.git"
	git init -q --bare "$REMOTE"

	# The push URL carries a token and names github.com. Rewrite it to the
	# bare repository so the push is exercised for real.
	cat > "$tmp/gitconfig" <<EOF
[url "file://$REMOTE"]
	insteadOf = https://x-access-token:tok@github.com/test/brig.git
EOF

	# The stub answers the gh calls publish makes from files in $STATE and
	# refuses anything else. release create requires the tag to exist, as
	# the real --verify-tag does.
	cat > "$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$GH_LOG"
case "${1-} ${2-}" in
"api repos/test/brig/git/ref/heads/main")
	cat "$STATE/main-tip" ;;
"api -X")
	# gh api -X DELETE repos/test/brig/git/refs/tags/<tag>
	git -C "$REMOTE" update-ref -d "refs/tags/${4##*/}" || exit 1
	rm -f "$STATE/tag-${4##*/}" ;;
"api repos/test/brig/git/ref/tags/"*)
	if [ -f "$STATE/tag-${2##*/}" ]; then
		echo "{\"ref\":\"refs/tags/${2##*/}\"}"
	else
		echo "not found" >&2
		exit 1
	fi ;;
"release view")
	if [ -f "$STATE/release-$3" ]; then
		cat "$STATE/release-$3"
	else
		echo "release not found" >&2
		exit 1
	fi ;;
"release download")
	# gh release download <tag> --dir <dir> --clobber --pattern ...
	downloaded_tag="$3"
	dir=.
	while [ $# -gt 0 ]; do
		[ "$1" = "--dir" ] && dir="$2"
		shift
	done
	for name in $(cat "$STATE/assets-$downloaded_tag"); do
		printf 'published\n' > "$dir/$name"
	done ;;
"release create")
	git -C "$REMOTE" rev-parse -q --verify "refs/tags/$3" >/dev/null || exit 1
	rm -f "$STATE/tag-$3"
	echo true > "$STATE/release-$3" ;;
"release edit")
	echo false > "$STATE/release-$3" ;;
"release delete")
	git -C "$REMOTE" update-ref -d "refs/tags/$3"
	rm -f "$STATE/release-$3" "$STATE/tag-$3" ;;
*)
	echo "unexpected gh call: $*" >&2
	exit 1 ;;
esac
EOF
	chmod +x "$tmp/bin/gh"

	# new_repo DIR V makes a repository with one commit and the dist files
	# the publish step hands to gh release create.
	new_repo() {
		git init -q -b main "$1"
		git -C "$1" config user.name test
		git -C "$1" config user.email test@example.com
		mkdir -p "$1/dist"
		echo content > "$1/file"
		git -C "$1" add file
		git -C "$1" commit -qm initial
		echo x > "$1/dist/brig-$2-linux-amd64.tar.gz"
		echo x > "$1/dist/brig-enterprise-$2-linux-amd64.tar.gz"
		echo x > "$1/dist/checksums.txt"
	}

	# run DIR OUT CHANNEL V runs publish in DIR with the environment the
	# workflow gives it.
	run() {
		(
			cd "$1" || exit 1
			env PATH="$tmp/bin:$PATH" \
				GH_LOG="$GH_LOG" STATE="$STATE" REMOTE="$REMOTE" \
				HOME="$tmp/home" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$tmp/gitconfig" \
				GITHUB_REPOSITORY=test/brig TOKEN=tok GH_TOKEN=tok \
				GITHUB_OUTPUT="$2" CHANNEL="$3" V="$4" SOURCE="the tip of main" \
				"$self"
		)
	}

	# main_tip SHA sets the tip of main the stub gh serves.
	main_tip() { printf '%s\n' "$1" > "$STATE/main-tip"; }

	# 1. main has moved on: success, a notice, no tag and no release.
	repo="$tmp/case1"
	out="$tmp/out1"
	v="0.3.1-0.20260101000000-1111111"
	mkdir -p "$repo"
	new_repo "$repo" "$v"
	built="$(git -C "$repo" rev-parse HEAD)"
	git -C "$repo" commit -q --allow-empty -m "a newer commit on main"
	main_tip "$(git -C "$repo" rev-parse HEAD)"
	git -C "$repo" reset -q --hard "$built"
	: > "$GH_LOG"
	if ! run "$repo" "$out" main "$v" > "$tmp/log1" 2>&1; then
		echo "FAIL: main moved on: exited non-zero"
		cat "$tmp/log1"
		bad=1
	elif [ -s "$out" ]; then
		echo "FAIL: main moved on: wrote output: $(cat "$out")"
		bad=1
	elif [ -n "$(git -C "$REMOTE" tag -l)" ]; then
		echo "FAIL: main moved on: pushed a tag"
		bad=1
	elif grep -q '^release create' "$GH_LOG"; then
		echo "FAIL: main moved on: created a release"
		bad=1
	elif ! grep -q 'has moved on' "$tmp/log1"; then
		echo "FAIL: main moved on: printed no notice"
		bad=1
	fi

	# 2. main at the built commit: the side commit is tagged and published.
	repo="$tmp/case2"
	out="$tmp/out2"
	v="0.3.1-0.20260101000001-2222222"
	tag="channel-main-$v"
	mkdir -p "$repo"
	new_repo "$repo" "$v"
	built="$(git -C "$repo" rev-parse HEAD)"
	main_tip "$built"
	: > "$GH_LOG"
	if ! run "$repo" "$out" main "$v" > "$tmp/log2" 2>&1; then
		echo "FAIL: main at tip: exited non-zero"
		cat "$tmp/log2"
		bad=1
	elif ! grep -qx "tag=$tag" "$out"; then
		echo "FAIL: main at tip: output did not name $tag: $(cat "$out")"
		bad=1
	elif [ "$(git -C "$REMOTE" rev-parse -q --verify "refs/tags/$tag^{tree}" 2>/dev/null)" != "$(git -C "$repo" rev-parse 'HEAD^{tree}')" ]; then
		echo "FAIL: main at tip: the tag does not carry the built tree"
		bad=1
	elif [ "$(git -C "$REMOTE" rev-parse -q --verify "refs/tags/$tag^" 2>/dev/null)" != "$built" ]; then
		echo "FAIL: main at tip: the tag is not a side commit on the build"
		bad=1
	elif [ "$(cat "$STATE/release-$tag" 2>/dev/null)" != "false" ]; then
		echo "FAIL: main at tip: the release was not published"
		bad=1
	fi

	# 3. the tag already has a published release: success, nothing pushed or
	#    deleted, and the downstream steps still get the tag.
	repo="$tmp/case3"
	out="$tmp/out3"
	v="0.3.1-0.20260101000002-3333333"
	tag="channel-main-$v"
	mkdir -p "$repo"
	new_repo "$repo" "$v"
	built="$(git -C "$repo" rev-parse HEAD)"
	main_tip "$built"
	git -C "$repo" tag "$tag" "$built"
	git -C "$repo" push -q "$REMOTE" "refs/tags/$tag"
	before="$(git -C "$REMOTE" rev-parse "refs/tags/$tag")"
	printf 'false\n' > "$STATE/release-$tag"
	printf 'brig-%s-linux-amd64.tar.gz\nbrig-enterprise-%s-linux-amd64.tar.gz\nchecksums.txt\n' \
		"$v" "$v" > "$STATE/assets-$tag"
	: > "$GH_LOG"
	if ! run "$repo" "$out" main "$v" > "$tmp/log3" 2>&1; then
		echo "FAIL: already published: exited non-zero"
		cat "$tmp/log3"
		bad=1
	elif ! grep -qx "tag=$tag" "$out"; then
		echo "FAIL: already published: output did not name $tag: $(cat "$out")"
		bad=1
	elif [ "$(git -C "$REMOTE" rev-parse "refs/tags/$tag")" != "$before" ]; then
		echo "FAIL: already published: moved the tag"
		bad=1
	elif grep -Eq '^release (create|delete|edit)' "$GH_LOG"; then
		echo "FAIL: already published: touched the release: $(grep -E '^release (create|delete|edit)' "$GH_LOG")"
		bad=1
	elif [ "$(cat "$repo/dist/brig-$v-linux-amd64.tar.gz")" != "published" ]; then
		echo "FAIL: already published: the release's archives were not put in dist"
		bad=1
	elif [ "$(cat "$repo/dist/checksums.txt")" != "published" ]; then
		echo "FAIL: already published: checksums.txt was not replaced by the release's"
		bad=1
	fi

	# 4. a draft release left by a failed run is removed and replaced.
	repo="$tmp/case4"
	out="$tmp/out4"
	v="0.3.1-0.20260101000003-4444444"
	tag="channel-main-$v"
	mkdir -p "$repo"
	new_repo "$repo" "$v"
	built="$(git -C "$repo" rev-parse HEAD)"
	main_tip "$built"
	git -C "$repo" tag "$tag" "$built"
	git -C "$repo" push -q "$REMOTE" "refs/tags/$tag"
	printf 'true\n' > "$STATE/release-$tag"
	: > "$GH_LOG"
	if ! run "$repo" "$out" main "$v" > "$tmp/log4" 2>&1; then
		echo "FAIL: draft release: exited non-zero"
		cat "$tmp/log4"
		bad=1
	elif ! grep -qx "tag=$tag" "$out"; then
		echo "FAIL: draft release: output did not name $tag: $(cat "$out")"
		bad=1
	elif ! grep -qx "release delete $tag --cleanup-tag --yes" "$GH_LOG"; then
		echo "FAIL: draft release: the draft was not deleted"
		bad=1
	elif [ "$(git -C "$REMOTE" rev-parse -q --verify "refs/tags/$tag^" 2>/dev/null)" != "$built" ]; then
		echo "FAIL: draft release: the tag was not replaced by a side commit"
		bad=1
	elif [ "$(cat "$STATE/release-$tag" 2>/dev/null)" != "false" ]; then
		echo "FAIL: draft release: the release was not published"
		bad=1
	fi

	# 5. a tag with no release left by a failed run is removed and replaced.
	repo="$tmp/case5"
	out="$tmp/out5"
	v="0.3.1-0.20260101000004-5555555"
	tag="channel-main-$v"
	mkdir -p "$repo"
	new_repo "$repo" "$v"
	built="$(git -C "$repo" rev-parse HEAD)"
	main_tip "$built"
	git -C "$repo" tag "$tag" "$built"
	git -C "$repo" push -q "$REMOTE" "refs/tags/$tag"
	: > "$STATE/tag-$tag"
	: > "$GH_LOG"
	if ! run "$repo" "$out" main "$v" > "$tmp/log5" 2>&1; then
		echo "FAIL: bare tag: exited non-zero"
		cat "$tmp/log5"
		bad=1
	elif ! grep -qx "tag=$tag" "$out"; then
		echo "FAIL: bare tag: output did not name $tag: $(cat "$out")"
		bad=1
	elif ! grep -qx "api -X DELETE repos/test/brig/git/refs/tags/$tag" "$GH_LOG"; then
		echo "FAIL: bare tag: the tag was not deleted"
		bad=1
	elif [ "$(git -C "$REMOTE" rev-parse -q --verify "refs/tags/$tag^" 2>/dev/null)" != "$built" ]; then
		echo "FAIL: bare tag: the tag was not replaced by a side commit"
		bad=1
	fi

	# 6. an experimental build publishes wherever main is, and never asks
	#    where main is.
	repo="$tmp/case6"
	out="$tmp/out6"
	v="0.3.1-0.20260101000005-6666666"
	tag="channel-experimental-$v"
	mkdir -p "$repo"
	new_repo "$repo" "$v"
	built="$(git -C "$repo" rev-parse HEAD)"
	main_tip "0000000000000000000000000000000000000000"
	: > "$GH_LOG"
	if ! run "$repo" "$out" experimental "$v" > "$tmp/log6" 2>&1; then
		echo "FAIL: experimental: exited non-zero"
		cat "$tmp/log6"
		bad=1
	elif ! grep -qx "tag=$tag" "$out"; then
		echo "FAIL: experimental: output did not name $tag: $(cat "$out")"
		bad=1
	elif grep -q 'git/ref/heads/main' "$GH_LOG"; then
		echo "FAIL: experimental: checked the tip of main"
		bad=1
	elif [ "$(git -C "$REMOTE" rev-parse -q --verify "refs/tags/$tag^" 2>/dev/null)" != "$built" ]; then
		echo "FAIL: experimental: the tag was not pushed"
		bad=1
	fi

	if [ "$bad" -eq 0 ]; then
		echo "channel-release.sh self-test: ok"
	fi
	return "$bad"
}

case "${1-}" in
--self-test) self_test ;;
"") publish ;;
*)
	echo "usage: $0 [--self-test]" >&2
	exit 2
	;;
esac
