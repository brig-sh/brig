# shellcheck shell=bash
# The checks of what landed on main between v0.6.0 and v0.7.0: the CLI
# answers that need no boot (render-cilium, the passthrough and MCP refusals
# of policy check, the pi profile), and one boot of claude-code with an MCP
# server, which also carries the guest host name and broker revocation.
# canary-linux.sh and canary-macos.sh source this file after broker-checks.sh
# and v050-checks.sh. Written for the bash 3.2 that macOS ships.
#
# The canary supplies res, run, gsh, one_line, broker_store_up and
# broker_store_down; broker-checks.sh supplies bto, rand_hex, count_of, kv,
# put_policy, POLICY_DIR, REQ and SCAN.
#
# The MCP server is DeepWiki's public endpoint, which needs no credential.
# The policy still names a dummy secret, so the checks can look for it in the
# guest and in the broker's logs.
# Guest command text is single-quoted, so that the guest's shell expands it.
# shellcheck disable=SC2016

MCP_E2E_URL="${E2E_MCP_URL:-https://mcp.deepwiki.com/mcp}"
MCP_E2E_TOOL=read_wiki_structure
MCP_E2E_DENIED=ask_question

# mcp_policy NAME SECRET: a policy with one MCP server that allows one tool.
mcp_policy() {
  put_policy "$1" << EOF
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: $1
spec:
  mcp:
    - name: deepwiki
      transport: http
      url: $MCP_E2E_URL
      credential:
        secretRef: { name: $2 }
      inject:
        headers:
          set: [{ name: X-E2e-Key, value: "{value}" }]
      tools:
        allow: [$MCP_E2E_TOOL]
EOF
}

# ------------------------------------------------------------- no boot

# check_v070_cli: the answers of v0.7.0 that need no sandbox.
check_v070_cli() {
  local G_CNP="policy render-cilium writes a CiliumNetworkPolicy that allows the policy's host and denies the metadata range (#678)"
  local G_PT="policy check refuses a passthrough route whose upstream the egress reaches (#678)"
  local G_MCPX="policy check refuses MCP servers for an agent brig does not point at them (#748)"
  local G_PI="The pi profile is built in (#744)"
  local f out rc=0

  f="$POLICY_DIR/e2e-cnp.yaml"
  put_policy e2e-cnp << 'EOF'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: e2e-cnp
spec:
  egress:
    default: deny
    allow:
      - host: example.com
EOF
  out="$(bto 60 brig policy render-cilium "$f" < /dev/null 2>&1)" || rc=$?
  echo "policy render-cilium: exit $rc"
  echo "$out"
  if [ "$rc" = 0 ] && echo "$out" | grep -q '^kind: CiliumNetworkPolicy' &&
     echo "$out" | grep -q 'example.com' && echo "$out" | grep -q '169.254.0.0/16'; then
    res check Policy "$G_CNP" pass "exit 0: kind CiliumNetworkPolicy, example.com allowed, 169.254.0.0/16 denied"
  else
    res check Policy "$G_CNP" fail "exit $rc: $(echo "$out" | one_line 300)"
  fi

  put_policy e2e-pt << 'EOF'
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: e2e-pt
spec:
  egress:
    default: allow
  routes:
    - name: gateway
      upstream: https://llm.example.com
      passthrough: true
      guest:
        env: { E2E_GW_URL: "{route.url}" }
EOF
  run 60 brig policy attach e2e-pt claude-code -n pt < /dev/null || true
  rc=0
  out="$(bto 60 brig policy check claude-code -n pt < /dev/null 2>&1)" || rc=$?
  echo "policy check claude-code -n pt: exit $rc"
  echo "$out"
  run 60 brig policy detach e2e-pt claude-code -n pt < /dev/null || true
  if [ "$rc" != 0 ] && echo "$out" | grep -q 'passthrough'; then
    res check Policy "$G_PT" pass "exit $rc: $(echo "$out" | grep -i 'passthrough' | one_line 240)"
  else
    res check Policy "$G_PT" fail "exit $rc: $(echo "$out" | one_line 300)"
  fi

  mcp_policy e2e-mcpx e2e-none
  run 60 brig policy attach e2e-mcpx codex -n mcpx < /dev/null || true
  rc=0
  out="$(bto 60 brig policy check codex -n mcpx < /dev/null 2>&1)" || rc=$?
  echo "policy check codex -n mcpx: exit $rc"
  echo "$out"
  run 60 brig policy detach e2e-mcpx codex -n mcpx < /dev/null || true
  if [ "$rc" != 0 ] && echo "$out" | grep -q 'serves only to claude-code'; then
    res check Policy "$G_MCPX" pass "exit $rc: $(echo "$out" | grep 'claude-code' | one_line 240)"
  else
    res check Policy "$G_MCPX" fail "exit $rc: $(echo "$out" | one_line 300)"
  fi
  rm -f "$POLICY_DIR/e2e-cnp.yaml" "$POLICY_DIR/e2e-pt.yaml" "$POLICY_DIR/e2e-mcpx.yaml"

  rc=0
  out="$(bto 60 brig agent ls < /dev/null 2>&1)" || rc=$?
  if [ "$rc" = 0 ] && echo "$out" | awk '{ print $1 }' | grep -qx pi; then
    res check Profile "$G_PI" pass "brig agent ls lists pi: $(echo "$out" | awk '$1 == "pi"' | one_line 200)"
  else
    res check Profile "$G_PI" fail "exit $rc: $(echo "$out" | one_line 300)"
  fi
}

# ------------------------------------------------------------- MCP boot

# The guest side of the MCP checks. It reads the server URL from the MCP
# configuration brig writes, and prints KEY=value lines, never the token.
MCP_REQ='U=$(sed -n "s/.*\"url\": *\"\([^\"]*\)\".*/\1/p" /brig/mcp/mcp.json | head -n 1); echo URL=$U; echo TOKLEN=${#BRIG_MCP_TOKEN}; echo HOST=$(hostname)
H="-H Content-Type:application/json -H Accept:application/json,text/event-stream"
rpc() { curl -sS -m 60 -D /tmp/e2e-h -o /tmp/e2e-b -w "%{http_code}" $H ${SID:+-H "Mcp-Session-Id: $SID"} -H "Authorization: Bearer $1" -d "$2" "$U" 2> /dev/null || echo 000; }
c=$(rpc "$BRIG_MCP_TOKEN" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"e2e\",\"version\":\"0\"}}}")
SID=$(sed -n "s/^[Mm]cp-[Ss]ession-[Ii]d: *//p" /tmp/e2e-h | tr -d "\r" | head -n 1)
echo INIT=$c
rpc "$BRIG_MCP_TOKEN" "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}" > /dev/null
c=$(rpc "$BRIG_MCP_TOKEN" "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}")
echo LIST=$c; echo TOOLS=$(grep -o "\"name\":\"[a-z_]*\"" /tmp/e2e-b | sed "s/\"name\":\"\([a-z_]*\)\"/\1/" | sort -u | tr "\n" " ")
c=$(rpc "$BRIG_MCP_TOKEN" "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"'"$MCP_E2E_TOOL"'\",\"arguments\":{\"repoName\":\"golang/go\"}}}")
echo CALL=$c; echo CALLERR=$(grep -c "\"error\"" /tmp/e2e-b); echo CALLBYTES=$(wc -c < /tmp/e2e-b | tr -d " ")
c=$(rpc "$BRIG_MCP_TOKEN" "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"'"$MCP_E2E_DENIED"'\",\"arguments\":{\"repoName\":\"golang/go\",\"question\":\"x\"}}}")
echo DENY=$c; echo DENYERR=$(grep -o "\"error\":{[^}]*}" /tmp/e2e-b | head -n 1 | tr " " "_")
c=$(rpc "not-a-token" "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/list\"}"); echo BADTOK=$c
c=$(curl -sS -m 30 -o /dev/null -w "%{http_code}" $H -d "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/list\"}" "$U" 2> /dev/null || echo 000); echo NOTOK=$c'

# check_mcp: claude-code boots with an MCP server; the guest reaches it at
# brig.internal with its own token, sees only the allowed tool, and never the
# credential. The same sandbox carries the host name and the revocation
# checks.
check_mcp() {
  local G_CFG="The guest gets an MCP configuration at brig.internal and an MCP token (#710)"
  local G_LIST="The MCP server answers initialize, and tools/list shows only the allowed tool (#708)"
  local G_CALL="An allowed tool call is answered, and a tool the policy does not name is refused (#708)"
  local G_TOK="An MCP request with no token, or a forged one, is refused with 401 (#709)"
  local G_SCAN="The MCP server's credential is nowhere the guest can read (#709)"
  local G_HOST="The guest's host name is the sandbox name and an 8-hex-digit hash (#725)"
  local G_REV="brig broker revoke refuses brig sh into the sandbox, and reinstate lets it in again (#716)"
  local all=("$G_CFG" "$G_LIST" "$G_CALL" "$G_TOK" "$G_SCAN" "$G_HOST" "$G_REV")
  local why n sec dummy out rc=0 g ref=claude-code@mcp sb=brig-claude-code-mcp

  unset GH_TOKEN
  if ! why="$(broker_store_up)"; then
    for n in "${all[@]}"; do
      res check MCP "$n" skip "no secret store brig can write to on this host: $why"
    done
    return 0
  fi
  echo "$why"
  sec="e2e-mcp-$(rand_hex 4)"
  dummy="e2e-dummy-mcp-$(rand_hex 16)"
  # shellcheck disable=SC2064
  trap "bto 120 brig rm $ref < /dev/null > /dev/null 2>&1 || true; bto 60 brig broker reinstate $sb < /dev/null > /dev/null 2>&1 || true; bto 60 brig policy detach e2e-mcp claude-code -n mcp < /dev/null > /dev/null 2>&1 || true; rm -f '$POLICY_DIR/e2e-mcp.yaml'; bto 60 brig secret delete '$sec' -y < /dev/null > /dev/null 2>&1 || true; broker_store_down" EXIT
  if ! printf '%s' "$dummy" | bto 60 brig secret create "$sec"; then
    for n in "${all[@]}"; do
      res check MCP "$n" fail "brig secret create $sec failed, so nothing booted"
    done
    return 0
  fi
  mcp_policy e2e-mcp "$sec"
  run 60 brig policy attach e2e-mcp claude-code -n mcp < /dev/null || true

  out="$(bto 900 brig run -d "$ref" ${BROKER_RUN_ARGS[@]+"${BROKER_RUN_ARGS[@]}"} < /dev/null 2>&1)" || rc=$?
  echo "brig run -d $ref: exit $rc"
  echo "$out"
  if [ "$rc" != 0 ]; then
    for n in "${all[@]}"; do
      res check MCP "$n" fail "brig run -d $ref exit $rc: $(echo "$out" | one_line 300)"
    done
    return 0
  fi

  g="$(GSH_TIMEOUT=300 GSH_QUIET=1 gsh "$ref" "$MCP_REQ")" || true
  echo "$g" | grep -E '^(URL|TOKLEN|HOST|INIT|LIST|TOOLS|CALL|CALLERR|CALLBYTES|DENY|DENYERR|BADTOK|NOTOK)='
  local url toklen host init list tools call callerr callbytes deny denyerr badtok notok
  url="$(kv URL "$g")"; toklen="$(kv TOKLEN "$g")"; host="$(kv HOST "$g")"
  init="$(kv INIT "$g")"; list="$(kv LIST "$g")"; tools="$(kv TOOLS "$g")"
  call="$(kv CALL "$g")"; callerr="$(kv CALLERR "$g")"; callbytes="$(kv CALLBYTES "$g")"
  deny="$(kv DENY "$g")"; denyerr="$(kv DENYERR "$g")"; badtok="$(kv BADTOK "$g")"; notok="$(kv NOTOK "$g")"

  case "$url" in
    https://brig.internal/*/mcp/deepwiki)
      if [ "${toklen:-0}" -ge 20 ]; then
        res check MCP "$G_CFG" pass "/brig/mcp/mcp.json names $url; BRIG_MCP_TOKEN holds $toklen characters"
      else
        res check MCP "$G_CFG" fail "url $url, but BRIG_MCP_TOKEN holds ${toklen:-0} characters"
      fi ;;
    *) res check MCP "$G_CFG" fail "the MCP configuration names [$url]; token length ${toklen:-0}" ;;
  esac
  if [ "$init" = 200 ] && [ "$list" = 200 ] && [ "$(echo "$tools" | tr -d ' ')" = "$MCP_E2E_TOOL" ]; then
    res check MCP "$G_LIST" pass "initialize 200, tools/list 200 with only $MCP_E2E_TOOL"
  else
    res check MCP "$G_LIST" fail "initialize $init, tools/list $list, tools [$tools]"
  fi
  if [ "$call" = 200 ] && [ "${callerr:-1}" = 0 ] && [ "${callbytes:-0}" -gt 100 ] && [ -n "$denyerr" ]; then
    res check MCP "$G_CALL" pass "$MCP_E2E_TOOL: 200 with $callbytes bytes and no error; $MCP_E2E_DENIED: HTTP $deny, $denyerr"
  else
    res check MCP "$G_CALL" fail "$MCP_E2E_TOOL: HTTP $call, errors $callerr, $callbytes bytes; $MCP_E2E_DENIED: HTTP $deny, error [$denyerr]"
  fi
  if [ "$badtok" = 401 ] && [ "$notok" = 401 ]; then
    res check MCP "$G_TOK" pass "a forged token 401, no token 401"
  else
    res check MCP "$G_TOK" fail "a forged token $badtok, no token $notok"
  fi

  local dump hits lhits
  dump="$(GSH_TIMEOUT=600 GSH_QUIET=1 gsh "$ref" "$SCAN")" || true
  hits="$(count_of "$dummy" "$dump")"
  lhits="$(count_of "$dummy" "$(find "${BRIG_STATE_DIR:-$HOME/.brig}" -path '*broker*' -name '*.log' -exec cat {} + 2> /dev/null)")"
  echo "scan: ${#dump} bytes, dummy hits $hits; broker logs: $lhits"
  if [ "$hits" = 0 ] && [ "$lhits" = 0 ] && [ "${#dump}" -gt 1000 ]; then
    res check MCP "$G_SCAN" pass "0 hits of the dummy credential in ${#dump} bytes of the guest, and 0 in the broker's logs"
  else
    res check MCP "$G_SCAN" fail "guest hits $hits in ${#dump} bytes; broker log hits $lhits"
  fi

  if echo "$host" | grep -Eq '^claude-code-mcp-[0-9a-f]{8}$'; then
    res check Runtime "$G_HOST" pass "hostname in the guest: $host"
  else
    res check Runtime "$G_HOST" fail "hostname in the guest: [$host], want claude-code-mcp-<8 hex digits>"
  fi

  local r1=0 r2=0 r3=0 o1 o2 o3 listed
  o1="$(bto 60 brig broker revoke "$sb" --reason e2e < /dev/null 2>&1)" || r1=$?
  listed="$(bto 60 brig broker revoked < /dev/null 2>&1 || true)"
  o2="$(bto 120 brig sh "$ref" -- true < /dev/null 2>&1)" || r2=$?
  bto 60 brig broker reinstate "$sb" < /dev/null > /dev/null 2>&1 || true
  o3="$(GSH_QUIET=1 gsh "$ref" 'echo E2E_BACK=yes')" || r3=$?
  echo "revoke: exit $r1: $(echo "$o1" | one_line 200)"
  echo "revoked: $(echo "$listed" | one_line 200)"
  echo "sh while revoked: exit $r2: $(echo "$o2" | one_line 300)"
  echo "sh after reinstate: exit $r3: $(echo "$o3" | one_line 200)"
  if [ "$r1" = 0 ] && echo "$listed" | grep -q "$sb" && [ "$r2" != 0 ] && echo "$o2" | grep -qi 'revoked' &&
     echo "$o3" | grep -q 'E2E_BACK=yes'; then
    res check Broker "$G_REV" pass "revoke exit 0 and listed; brig sh while revoked exit $r2: $(echo "$o2" | grep -i revoked | one_line 200); reinstate lets brig sh in"
  else
    res check Broker "$G_REV" fail "revoke exit $r1, listed: $(echo "$listed" | grep -c "$sb"); sh while revoked exit $r2: $(echo "$o2" | one_line 200); after reinstate: $(echo "$o3" | one_line 120)"
  fi
}
