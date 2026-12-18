package egress

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/divert"
)

// scriptNFT writes an nft that keeps every script it is given, each ended by
// a line of dashes, and fails while the file it returns as broken exists.
func scriptNFT(t *testing.T) (bin, scripts, broken string) {
	t.Helper()
	dir := t.TempDir()
	bin, scripts, broken = filepath.Join(dir, "nft"), filepath.Join(dir, "scripts"), filepath.Join(dir, "broken")
	sh := "#!/bin/sh\n" +
		"s=$(cat)\n" +
		"[ -e '" + broken + "' ] && exit 1\n" +
		"printf '%s\\n----\\n' \"$s\" >> '" + scripts + "'\n" +
		"exit 0\n"
	if err := os.WriteFile(bin, []byte(sh), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin, scripts, broken
}

// tables returns the scripts that installed a table, in order.
func tables(t *testing.T, scripts string) []string {
	t.Helper()
	blob, _ := os.ReadFile(scripts)
	var out []string
	for _, s := range strings.Split(string(blob), "\n----\n") {
		if strings.HasPrefix(s, "add table inet t\n") {
			out = append(out, s)
		}
	}
	return out
}

var markRe = regexp.MustCompile(`ct mark and 0xffff0000 == (0x[0-9a-f]{4})0000`)

func markOf(script string) string {
	if m := markRe.FindStringSubmatch(script); m != nil {
		return m[1]
	}
	return ""
}

// swapRig is a resolver under a deny default that allows allowed.test, with
// its keeper and swapper on a fake nft. Its upstream answers nothing, so
// nothing it does at a revert can lean on the network.
type swapRig struct {
	s       *swapper
	r       *Resolver
	k       *tableKeeper
	scripts string
	broken  string
	logged  *syncBuffer
}

func newSwapRig(t *testing.T, base *Policy) *swapRig {
	t.Helper()
	bin, scripts, broken := scriptNFT(t)
	logged := &syncBuffer{}
	logger := log.New(logged, "", 0)
	n := Network{Bridge: "br-t", Gateway: netip.MustParseAddr("127.0.0.1"), Subnet: netip.MustParsePrefix("127.0.0.0/24")}
	r := &Resolver{Policy: base, Upstream: []string{"127.0.0.1:1"}, Pins: NFT{Bin: bin, Table: "t"}, Log: logger}
	script, err := Ruleset("t", n, base, 7)
	if err != nil {
		t.Fatal(err)
	}
	k := &tableKeeper{nft: []string{bin}, table: "t", script: script, bridge: n.Bridge, log: logger,
		pin: func(ctx context.Context) { r.RefreshHosts(ctx, RefreshInterval) }}
	// A short directory, so the socket path fits.
	dir, err := os.MkdirTemp("", "swap")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	s := &swapper{k: k, r: r, n: n, refresh: RefreshInterval, path: filepath.Join(dir, "c.api"), log: logger, mark: 7,
		lead: 20 * time.Millisecond}
	return &swapRig{s: s, r: r, k: k, scripts: scripts, broken: broken, logged: logged}
}

// serve runs the resolver with the rig's swapper until the test ends.
func (g *swapRig) serve(t *testing.T) {
	t.Helper()
	defer func(prev uint16) { dnsPort = prev }(dnsPort)
	dnsPort = 0
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- serve(ctx, g.k, g.r, nil, g.s.n, RefreshInterval, 1, 0, log.New(g.logged, "", 0), g.s)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("serve returned %v", err)
		}
	})
	g.waitLog(t, "egress resolver on ")
}

func (g *swapRig) waitLog(t *testing.T, line string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(g.logged.String(), line) {
		if time.Now().After(deadline) {
			t.Fatalf("no %q in the log:\n%s", line, g.logged.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func shortTick(t *testing.T) {
	t.Helper()
	prev := swapTick
	swapTick = 10 * time.Millisecond
	t.Cleanup(func() { swapTick = prev })
}

// soon returns a deadline between one and two seconds away, on a whole
// second. The kernel holds a deadline to the second, so a sooner one would be
// rounded down to a moment already past.
func soon() time.Time { return time.Now().Truncate(time.Second).Add(2 * time.Second) }

const (
	denyTail  = "\t\tgoto refuse\n\t}\n\tchain admit"
	allowTail = "\t\tgoto admit\n\t}\n\tchain admit"
)

// A swap puts the relaxed table in, with a mark of its own and the heartbeat
// in the same transaction, and the resolver puts the base back at the
// deadline by itself.
func TestSwapThenRevertAtTheDeadline(t *testing.T) {
	shortTick(t)
	g := newSwapRig(t, mustParse(t, "deny", []string{"host=allowed.test"}, nil))
	g.serve(t)

	until := soon()
	if err := SwapOn(g.s.path, Swap{Default: "allow", Until: until}); err != nil {
		t.Fatalf("swap: %v", err)
	}
	all := tables(t, g.scripts)
	if len(all) != 2 {
		t.Fatalf("%d tables installed after the swap, want 2", len(all))
	}
	relaxed := all[1]
	if !strings.Contains(relaxed, allowTail) {
		t.Errorf("the swap did not install the relaxed table:\n%s", relaxed)
	}
	if !strings.Contains(relaxed, strings.TrimSuffix(HeartbeatScript("t", "br-t", HeartbeatLapse), "\n")) {
		t.Errorf("the heartbeat is not in the swap's transaction, so the swap refuses every new connection for a moment:\n%s", relaxed)
	}
	if guard := fmt.Sprintf("meta time >= %d goto refuse", until.Unix()); !strings.Contains(relaxed, guard) {
		t.Errorf("the relaxed table does not hold the deadline in the kernel, so it outlives a resolver that dies:\n%s", relaxed)
	}
	if markOf(relaxed) == "" || markOf(relaxed) == markOf(all[0]) {
		t.Errorf("the swap kept the mark %s, so no connection is judged again", markOf(relaxed))
	}
	if !g.r.policy().AllowsQuery("anything.test") {
		t.Error("the resolver still answers under the base policy")
	}

	g.waitLog(t, "reached its deadline")
	all = tables(t, g.scripts)
	reverted := all[len(all)-1]
	if !strings.Contains(reverted, denyTail) {
		t.Errorf("the revert did not install the base table:\n%s", reverted)
	}
	if strings.Contains(reverted, "meta time") {
		t.Errorf("the base table has a deadline:\n%s", reverted)
	}
	if markOf(reverted) == markOf(relaxed) {
		t.Errorf("the revert kept the swap's mark %s, so a connection the swap admitted outlives it", markOf(relaxed))
	}
	if g.r.policy().AllowsQuery("anything.test") || !g.r.policy().AllowsQuery("allowed.test") {
		t.Error("the resolver does not answer under the base policy after the revert")
	}
	// The table a later install puts back is the base's.
	g.k.mu.Lock()
	again := g.k.script
	g.k.mu.Unlock()
	if !strings.Contains(again, denyTail) {
		t.Error("a table installed again after the revert would be the swap's")
	}
}

// The process that asked for the swap is killed with SIGKILL right after,
// and the upstream answers nothing. The resolver still reverts at the
// deadline.
func TestSwapRevertsWithTheAgentKilled(t *testing.T) {
	if os.Getenv("BRIG_EGRESS_SWAP_AGENT") != "" {
		return
	}
	shortTick(t)
	g := newSwapRig(t, mustParse(t, "deny", nil, nil))
	g.serve(t)

	cmd := exec.Command(os.Args[0], "-test.run=^TestSwapAgentHelper$")
	cmd.Env = append(os.Environ(), "BRIG_EGRESS_SWAP_AGENT="+g.s.path,
		"BRIG_EGRESS_SWAP_UNTIL="+soon().Format(time.RFC3339Nano))
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(out).ReadString('\n')
	if strings.TrimSpace(line) != "swapped" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("the agent did not swap: %q", line)
	}
	if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if got := tables(t, g.scripts); !strings.Contains(got[len(got)-1], allowTail) {
		t.Fatal("the agent's swap is not in force")
	}

	g.waitLog(t, "reached its deadline")
	got := tables(t, g.scripts)
	if !strings.Contains(got[len(got)-1], denyTail) {
		t.Errorf("the revert did not install the base table:\n%s", got[len(got)-1])
	}
}

// TestSwapAgentHelper is the agent of TestSwapRevertsWithTheAgentKilled. It
// swaps, says so, and waits to be killed.
func TestSwapAgentHelper(t *testing.T) {
	path := os.Getenv("BRIG_EGRESS_SWAP_AGENT")
	if path == "" {
		t.Skip("the agent of TestSwapRevertsWithTheAgentKilled")
	}
	until, err := time.Parse(time.RFC3339Nano, os.Getenv("BRIG_EGRESS_SWAP_UNTIL"))
	if err != nil {
		t.Fatal(err)
	}
	if err := SwapOn(path, Swap{Default: "allow", Until: until}); err != nil {
		fmt.Printf("failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("swapped")
	time.Sleep(time.Minute)
}

// A connection opened while relaxed is cut at the revert. The kernel judges
// it again on its next packet, because the mark changed, and the address
// it went to is in no set the base admits through. The pins the base allows
// are carried into the base's table, so what it admitted before the swap
// still reaches the same addresses.
func TestRevertCarriesOnlyWhatTheBaseAllows(t *testing.T) {
	answers := map[string]string{
		"allowed.test": "192.0.2.1", "relaxed.test": "192.0.2.2", "blocked.test": "192.0.2.3",
	}
	upstream := func(_ context.Context, _, _ string, msg []byte) ([]byte, error) {
		q, err := parseQuery(msg)
		if err != nil {
			return nil, err
		}
		return buildResponse(msg, []rr{aRecord(answers[q.name], 300)}, nil), nil
	}
	ask := func(t *testing.T, r *Resolver, name string) {
		t.Helper()
		resp := r.Answer(context.Background(), buildQuery(1, name, typeA), "udp", guest)
		if rcode(resp) != 0 {
			t.Fatalf("%s: rcode %d", name, rcode(resp))
		}
	}

	t.Run("deny default", func(t *testing.T) {
		g := newSwapRig(t, mustParse(t, "deny", []string{"host=allowed.test"}, nil))
		g.r.exchange = upstream
		ask(t, g.r, "allowed.test")
		g.s.mu.Lock()
		defer g.s.mu.Unlock()
		if err := g.s.apply(context.Background(), mustParse(t, "deny", []string{"host=allowed.test", "host=relaxed.test"}, nil), time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		ask(t, g.r, "relaxed.test")
		if err := g.s.apply(context.Background(), g.r.Policy, time.Time{}); err != nil {
			t.Fatal(err)
		}
		all := tables(t, g.scripts)
		relaxed, reverted := all[len(all)-2], all[len(all)-1]
		if !strings.Contains(reverted, "add element inet t allow_ip { 192.0.2.1 timeout ") {
			t.Errorf("the revert dropped the pin the base allows:\n%s", reverted)
		}
		if strings.Contains(reverted, "192.0.2.2") {
			t.Errorf("the revert carried the pin only the swap allowed:\n%s", reverted)
		}
		if markOf(reverted) == markOf(relaxed) {
			t.Error("the revert kept the swap's mark")
		}
	})

	// Under an allow default the base refuses by the deny pins. A name the
	// swap answered without a pin is pinned as denied at the revert.
	t.Run("allow default", func(t *testing.T) {
		g := newSwapRig(t, mustParse(t, "allow", nil, []string{"host=blocked.test"}))
		g.r.exchange = upstream
		g.s.mu.Lock()
		defer g.s.mu.Unlock()
		if err := g.s.apply(context.Background(), mustParse(t, "allow", nil, nil), time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		ask(t, g.r, "blocked.test")
		if err := g.s.apply(context.Background(), g.r.Policy, time.Time{}); err != nil {
			t.Fatal(err)
		}
		all := tables(t, g.scripts)
		if !strings.Contains(all[len(all)-1], "add element inet t deny_ip { 192.0.2.3 timeout ") {
			t.Errorf("the revert did not deny what the swap reached:\n%s", all[len(all)-1])
		}
	})
}

// A query upstream while the swap reverts is judged under the base when its
// answer comes back. Its address must not be pinned into the base's table.
func TestAQueryInFlightAcrossARevertIsJudgedAgain(t *testing.T) {
	g := newSwapRig(t, mustParse(t, "deny", nil, nil))
	g.s.mu.Lock()
	if err := g.s.apply(context.Background(), mustParse(t, "deny", []string{"host=relaxed.test"}, nil), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	g.s.mu.Unlock()
	asked, release := make(chan struct{}), make(chan struct{})
	g.r.exchange = func(_ context.Context, _, _ string, msg []byte) ([]byte, error) {
		close(asked)
		<-release
		return buildResponse(msg, []rr{aRecord("192.0.2.2", 300)}, nil), nil
	}
	got := make(chan []byte, 1)
	go func() { got <- g.r.Answer(context.Background(), buildQuery(1, "relaxed.test", typeA), "udp", guest) }()
	<-asked
	g.s.mu.Lock()
	if err := g.s.apply(context.Background(), g.r.Policy, time.Time{}); err != nil {
		t.Fatal(err)
	}
	g.s.mu.Unlock()
	close(release)
	if resp := <-got; rcode(resp) != rcodeRefused {
		t.Errorf("rcode %d, want REFUSED", rcode(resp))
	}
	if blob, _ := os.ReadFile(g.scripts); strings.Contains(string(blob[strings.LastIndex(string(blob), "add table inet t\n"):]), "192.0.2.2") {
		t.Error("the answer was pinned into the base's table")
	}
}

// A revert that fails is tried again, and until it works the heartbeat
// stops, so the table refuses new connections once the bridge lapses.
func TestAFailedRevertStopsTheHeartbeat(t *testing.T) {
	shortTick(t)
	g := newSwapRig(t, mustParse(t, "deny", nil, nil))
	g.serve(t)
	if err := SwapOn(g.s.path, Swap{Default: "allow", Until: soon()}); err != nil {
		t.Fatalf("swap: %v", err)
	}
	if err := os.WriteFile(g.broken, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	g.waitLog(t, "could not revert at the deadline")
	if err := g.k.beat(context.Background()); err != errOverdue {
		t.Errorf("the heartbeat of an overdue swap returned %v", err)
	}
	if err := os.Remove(g.broken); err != nil {
		t.Fatal(err)
	}
	g.waitLog(t, "reached its deadline")
	if err := g.k.beat(context.Background()); err != nil {
		t.Errorf("the heartbeat did not come back after the revert: %v", err)
	}
}

// The resolver reverts ahead of the kernel's deadline, so a host whose
// resolver runs has the base back before the relaxed table refuses every
// flow, the ones the base allows too.
func TestTheResolverRevertsBeforeTheKernelDeadline(t *testing.T) {
	g := newSwapRig(t, mustParse(t, "deny", nil, nil))
	g.s.lead = time.Hour
	until := func() time.Time {
		g.s.mu.Lock()
		defer g.s.mu.Unlock()
		return g.s.until
	}
	g.s.mu.Lock()
	err := g.s.apply(context.Background(), mustParse(t, "allow", nil, nil), time.Now().Add(2*time.Hour))
	g.s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	g.s.expire(context.Background())
	if until().IsZero() {
		t.Fatal("a swap more than its lead from the deadline was reverted")
	}
	g.s.mu.Lock()
	g.s.until = time.Now().Add(30 * time.Minute)
	g.s.mu.Unlock()
	g.s.expire(context.Background())
	if !until().IsZero() {
		t.Error("a swap within its lead of the deadline was not reverted")
	}
}

// A host whose nft or kernel cannot hold the deadline refuses the swap with
// a typed error, and the base stays in force: no relaxation runs there with
// nothing to end it but the resolver.
func TestSwapRefusedWithoutTheTimeMatch(t *testing.T) {
	g := newSwapRig(t, mustParse(t, "deny", nil, nil))
	sh := "#!/bin/sh\n" +
		"s=$(cat)\n" +
		"case \"$s\" in *'meta time'*) echo 'Error: syntax error, unexpected time' >&2; exit 1;; esac\n" +
		"printf '%s\\n----\\n' \"$s\" >> '" + g.scripts + "'\n"
	if err := os.WriteFile(g.k.nft[0], []byte(sh), 0o700); err != nil {
		t.Fatal(err)
	}
	g.serve(t)
	err := SwapOn(g.s.path, Swap{Default: "allow", Until: time.Now().Add(time.Hour)})
	if !errors.Is(err, ErrNoKernelDeadline) {
		t.Fatalf("swap: %v, want ErrNoKernelDeadline", err)
	}
	if !strings.Contains(err.Error(), "unexpected time") {
		t.Errorf("the refusal does not carry nft's reason: %v", err)
	}
	if n := len(tables(t, g.scripts)); n != 1 {
		t.Errorf("%d tables installed, want the boot's alone", n)
	}
	if g.r.policy().AllowsQuery("anything.test") {
		t.Error("the resolver answers under the refused relaxation")
	}
	g.s.mu.Lock()
	defer g.s.mu.Unlock()
	if !g.s.until.IsZero() {
		t.Error("the swapper holds the deadline of a refused swap")
	}
}

func TestSwapRefusesWhatItCannotApply(t *testing.T) {
	g := newSwapRig(t, mustParse(t, "deny", nil, nil))
	g.serve(t)
	future := time.Now().Add(time.Hour)
	for name, c := range map[string]any{
		"a deadline passed":   Control{Swap: &Swap{Default: "allow", Until: time.Now().Add(-time.Second)}},
		"no deadline":         Control{Swap: &Swap{Default: "allow"}},
		"a deadline too near": Control{Swap: &Swap{Default: "allow", Until: time.Now().Add(time.Millisecond)}},
		"a bad default":       Control{Swap: &Swap{Default: "maybe", Until: future}},
		"a bad rule":          Control{Swap: &Swap{Default: "deny", Allow: []string{"port=443"}, Until: future}},
		"swap and revert":     Control{Swap: &Swap{Default: "allow", Until: future}, Revert: true},
		"nothing":             Control{},
		"an unknown field":    map[string]any{"swap": map[string]any{"default": "allow", "until": future, "divert": "x"}},
	} {
		if err := askRaw(g.s.path, c); err == nil || !strings.Contains(err.Error(), "refused") {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
	if n := len(tables(t, g.scripts)); n != 1 {
		t.Errorf("%d tables installed, want the boot's alone", n)
	}
}

// askRaw sends c, whatever its type, as one request on the control socket.
func askRaw(sock string, c any) error {
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(conn).Encode(c); err != nil {
		return err
	}
	var r Reply
	if err := json.NewDecoder(conn).Decode(&r); err != nil {
		return err
	}
	if r.Error != "" {
		return errors.New("refused: " + r.Error)
	}
	return nil
}

// The sandbox booted under a deny default with an allow for the host of each
// diverted route, as wrap adds them. A swap carries no divert, so the
// resolver adds the same allows to a swap under a deny default. Without them
// the relaxation would refuse the broker's credentialed routes until it
// reverted.
func TestASwapKeepsTheDivertAllows(t *testing.T) {
	boot := []string{"host=api.example.test", "cidr=203.0.113.9/32"}
	g := newSwapRig(t, mustParse(t, "deny", boot, nil))
	g.s.n.Divert = Divert{Port: DivertPort, Routes: []divert.Route{
		{Host: "api.example.test", Port: 443},
		{Host: "203.0.113.9", Port: 8443},
		{Host: "169.254.170.2", Port: 80},
		// brig.internal, on the bridge's own address.
		{Host: g.s.n.Gateway.String(), Port: 443},
	}}
	g.r.exchange = func(_ context.Context, _, _ string, msg []byte) ([]byte, error) {
		return buildResponse(msg, []rr{aRecord("192.0.2.7", 300)}, nil), nil
	}
	ctx := context.Background()
	until := time.Now().Add(time.Hour).Truncate(time.Second)
	swap := func(t *testing.T, deny []string) string {
		t.Helper()
		if err := g.s.do(ctx, Control{Swap: &Swap{Default: "deny", Allow: []string{"host=relaxed.test"}, Deny: deny, Until: until}}); err != nil {
			t.Fatalf("swap: %v", err)
		}
		all := tables(t, g.scripts)
		return all[len(all)-1]
	}
	allowNet := func(script string) string {
		for _, l := range strings.Split(script, "\n") {
			if strings.Contains(l, "set "+setAllowNet+" ") {
				return l
			}
		}
		return ""
	}

	t.Run("allowed", func(t *testing.T) {
		relaxed := swap(t, nil)
		resp := g.r.Answer(ctx, buildQuery(1, "api.example.test", typeA), "udp", guest)
		if rcode(resp) != 0 {
			t.Fatalf("the diverted host was refused under the relaxation: rcode %d", rcode(resp))
		}
		blob, _ := os.ReadFile(g.scripts)
		if !strings.Contains(string(blob), "add element inet t "+SetAllowIP+" { 192.0.2.7 ") {
			t.Errorf("the diverted host's answer was not pinned as allowed, so the guest cannot connect:\n%s", blob)
		}
		nets := allowNet(relaxed)
		if !strings.Contains(nets, "203.0.113.9") {
			t.Errorf("the diverted address is not allowed under the relaxation: %q", nets)
		}
		if strings.Contains(nets, "169.254.") {
			t.Errorf("the link-local divert got an allow, which covers every port of it: %q", nets)
		}
		if strings.Contains(nets, g.s.n.Gateway.String()) {
			t.Errorf("brig.internal's divert got an allow the boot did not give it: %q", nets)
		}
		if guard := fmt.Sprintf("meta time >= %d goto refuse", until.Unix()); !strings.Contains(relaxed, guard) {
			t.Errorf("the kernel's deadline does not cover the swap:\n%s", relaxed)
		}
		if !g.r.policy().AllowsQuery("relaxed.test") {
			t.Error("the swap's own allow is not in force")
		}
	})

	t.Run("a deny rule wins", func(t *testing.T) {
		relaxed := swap(t, []string{"host=api.example.test", "cidr=203.0.113.9/32"})
		if resp := g.r.Answer(ctx, buildQuery(1, "api.example.test", typeA), "udp", guest); rcode(resp) != rcodeRefused {
			t.Errorf("rcode %d for a diverted host the swap denies, want REFUSED", rcode(resp))
		}
		if !strings.Contains(relaxed, "set "+setDenyNet+" ") || !strings.Contains(relaxed[strings.Index(relaxed, "set "+setDenyNet+" "):], "203.0.113.9") {
			t.Errorf("the swap's deny of the diverted address is not in the table:\n%s", relaxed)
		}
	})

	t.Run("revert", func(t *testing.T) {
		swap(t, nil)
		if err := g.s.do(ctx, Control{Revert: true}); err != nil {
			t.Fatal(err)
		}
		if g.r.policy() != g.r.Policy {
			t.Fatal("the revert did not put the base back")
		}
		if want := mustParse(t, "deny", boot, nil); !reflect.DeepEqual(g.r.Policy, want) {
			t.Errorf("the base is %+v after the swaps, want the booted %+v", g.r.Policy, want)
		}
		all := tables(t, g.scripts)
		g.s.mu.Lock()
		mark := g.s.mark
		g.s.mu.Unlock()
		want, err := Ruleset("t", g.s.n, mustParse(t, "deny", boot, nil), mark)
		if err != nil {
			t.Fatal(err)
		}
		if got := all[len(all)-1]; !strings.HasPrefix(got, want) {
			t.Errorf("the reverted table is not the booted one:\n%s\nwant:\n%s", got, want)
		}
	})
}

// A revert with no swap in force leaves the table alone. Putting the base in
// again would draw a new mark, so every connection would be judged again, and
// one whose answer's pin had expired would be cut though the base allows it.
func TestARevertWithNoSwapIsANoOp(t *testing.T) {
	g := newSwapRig(t, mustParse(t, "deny", []string{"host=allowed.test"}, nil))
	if err := g.s.do(context.Background(), Control{Revert: true}); err != nil {
		t.Fatalf("revert: %v", err)
	}
	if n := len(tables(t, g.scripts)); n != 0 {
		t.Errorf("a revert with no swap in force installed %d tables", n)
	}
	g.s.mu.Lock()
	defer g.s.mu.Unlock()
	if g.s.mark != 7 {
		t.Errorf("a revert with no swap in force changed the mark to %#x", g.s.mark)
	}
}

// A probe that fails for a reason other than the time match is not the
// lasting refusal ErrNoKernelDeadline says it is, and the next swap probes
// again. nft echoes the failing line, which names the match, whatever the
// error.
func TestAFailedProbeIsNotAMissingTimeMatch(t *testing.T) {
	for name, c := range map[string]struct {
		stderr string
		typed  bool
	}{
		"a missing table": {"Error: Could not process rule: No such file or directory\\nadd rule inet t time_probe meta time < 0 drop", false},
		"an old kernel":   {"Error: Could not process rule: Operation not supported\\nadd rule inet t time_probe meta time < 0 drop", true},
	} {
		t.Run(name, func(t *testing.T) {
			g := newSwapRig(t, mustParse(t, "deny", nil, nil))
			sh := "#!/bin/sh\n" +
				"s=$(cat)\n" +
				"case \"$s\" in *'meta time < 0'*) [ -e '" + g.broken + "' ] && { printf '" + c.stderr + "\\n' >&2; exit 1; };; esac\n" +
				"printf '%s\\n----\\n' \"$s\" >> '" + g.scripts + "'\n"
			if err := os.WriteFile(g.k.nft[0], []byte(sh), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(g.broken, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			sw := Control{Swap: &Swap{Default: "allow", Until: time.Now().Add(time.Hour)}}
			err := g.s.do(ctx, sw)
			if err == nil {
				t.Fatal("the swap went in though the probe failed")
			}
			if got := errors.Is(err, ErrNoKernelDeadline); got != c.typed {
				t.Fatalf("swap: %v, ErrNoKernelDeadline %v, want %v", err, got, c.typed)
			}
			if c.typed {
				return
			}
			if err := os.Remove(g.broken); err != nil {
				t.Fatal(err)
			}
			if err := g.s.do(ctx, sw); err != nil {
				t.Errorf("the swap after the failure passed: %v", err)
			}
		})
	}
}

// A deadline far out would render a table that never refuses, so the
// resolver refuses a swap more than a day long.
func TestSwapRefusesADeadlineTooFar(t *testing.T) {
	g := newSwapRig(t, mustParse(t, "deny", nil, nil))
	ctx := context.Background()
	err := g.s.do(ctx, Control{Swap: &Swap{Default: "allow", Until: time.Now().Add(MaxSwapSpan + time.Minute)}})
	if err == nil || !strings.Contains(err.Error(), "away") {
		t.Fatalf("swap a day and a minute out: %v, want a refusal", err)
	}
	if n := len(tables(t, g.scripts)); n != 0 {
		t.Errorf("%d tables installed for a refused swap", n)
	}
	if err := g.s.do(ctx, Control{Swap: &Swap{Default: "allow", Until: time.Now().Add(MaxSwapSpan - time.Minute)}}); err != nil {
		t.Errorf("swap just under a day out: %v", err)
	}
}

// A control socket that cannot be bound costs the sandbox its swaps, and not
// its boot: the resolver still comes up.
func TestTheResolverBootsWithoutItsControlSocket(t *testing.T) {
	g := newSwapRig(t, mustParse(t, "deny", nil, nil))
	g.s.path = filepath.Join(t.TempDir(), "missing", "c.api")
	g.serve(t)
	g.waitLog(t, "swaps are off for this sandbox")
	if _, err := os.Stat(g.s.path); err == nil {
		t.Error("a control socket exists after its listen failed")
	}
}

// A swap that brings a deny rule for a literal host has that host's address
// in deny_host before the heartbeat lets a new connection through. The pin
// goes in the transaction that installs the relaxed table, ahead of the
// heartbeat, so a guest that dials a known address of the host is refused
// from the first packet.
func TestASwapPinsItsDeniedHostsBeforeTheHeartbeat(t *testing.T) {
	g := newSwapRig(t, mustParse(t, "deny", nil, nil))
	g.r.Upstream = []string{fakeUpstream(t, "198.51.100.7")}
	g.s.mu.Lock()
	defer g.s.mu.Unlock()
	if err := g.s.apply(context.Background(), mustParse(t, "allow", nil, []string{"host=blocked.test"}), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	blob, _ := os.ReadFile(g.scripts)
	all := string(blob)
	pin := strings.Index(all, "add element inet t deny_host { 198.51.100.7 timeout ")
	beat := strings.LastIndex(all, strings.SplitN(HeartbeatScript("t", "br-t", HeartbeatLapse), "\n", 2)[0])
	if pin < 0 || beat < 0 || pin > beat {
		t.Errorf("the denied host was not in deny_host before the heartbeat (pin at %d, heartbeat at %d):\n%s", pin, beat, all)
	}
	swap := tables(t, g.scripts)
	if last := swap[len(swap)-1]; !strings.Contains(last, "deny_host { 198.51.100.7 ") {
		t.Errorf("the swap's transaction does not hold the denied host's address:\n%s", last)
	}
}

// The caller of a swap waits longer than the resolver can take to apply it.
// A caller that gave up first would report a failure while the relaxed table
// went in.
func TestTheControlTimeoutOutlastsASwap(t *testing.T) {
	if controlTimeout <= swapWorst {
		t.Errorf("controlTimeout %s is not above the %s a swap can take", controlTimeout, swapWorst)
	}
	if want := nftTimeout + upstreamTimeout + 2*nftTimeout; swapWorst < want {
		t.Errorf("swapWorst %s leaves out part of the %s a swap can take", swapWorst, want)
	}
}

// flakyListener fails its first Accepts with errs, then hands out the
// connections sent on conns, until it is closed.
type flakyListener struct {
	errs   []error
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (f *flakyListener) Accept() (net.Conn, error) {
	if len(f.errs) > 0 {
		err := f.errs[0]
		f.errs = f.errs[1:]
		return nil, err
	}
	select {
	case c := <-f.conns:
		return c, nil
	case <-f.closed:
		return nil, net.ErrClosed
	}
}

func (f *flakyListener) Close() error   { f.once.Do(func() { close(f.closed) }); return nil }
func (f *flakyListener) Addr() net.Addr { return &net.UnixAddr{Name: "flaky", Net: "unix"} }

// An Accept that fails for a while, as on EMFILE, does not stop the control
// socket. A swap or a revert asked for after it is still answered.
func TestTheControlSocketOutlivesAFailedAccept(t *testing.T) {
	g := newSwapRig(t, mustParse(t, "deny", nil, nil))
	emfile := &net.OpError{Op: "accept", Net: "unix", Err: os.NewSyscallError("accept", syscall.EMFILE)}
	ln := &flakyListener{errs: []error{emfile, emfile}, conns: make(chan net.Conn), closed: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { g.s.serve(ctx, ln); close(done) }()
	defer func() { cancel(); <-done }()

	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	select {
	case ln.conns <- server:
	case <-done:
		t.Fatal("the control socket stopped at a failed Accept")
	case <-time.After(5 * time.Second):
		t.Fatal("the control socket never accepted again")
	}
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(client).Encode(Control{Revert: true}); err != nil {
		t.Fatal(err)
	}
	var r Reply
	if err := json.NewDecoder(client).Decode(&r); err != nil || r.Error != "" {
		t.Errorf("the revert was answered %+v, %v", r, err)
	}
	if !strings.Contains(g.logged.String(), "too many open files") {
		t.Errorf("the failed Accept was not logged:\n%s", g.logged.String())
	}
}

// A table never takes a mark an earlier table of the resolver had, the
// boot's included. A revert that drew the mark of an earlier relaxation
// would let the flows that relaxation admitted skip the base's rules.
func TestASwapNeverReusesAMark(t *testing.T) {
	g := newSwapRig(t, mustParse(t, "deny", nil, nil))
	var draws [][2]byte
	g.s.random = func(b []byte) {
		copy(b, draws[0][:])
		draws = draws[1:]
	}
	g.s.mu.Lock()
	defer g.s.mu.Unlock()
	draws = [][2]byte{{0, 7}, {0, 9}}
	if err := g.s.apply(context.Background(), mustParse(t, "allow", nil, nil), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if g.s.mark != 9 {
		t.Fatalf("the swap took the mark %d, want 9 past the boot's 7", g.s.mark)
	}
	draws = [][2]byte{{0, 7}, {0, 9}, {0, 0}, {0, 11}}
	if err := g.s.apply(context.Background(), g.r.Policy, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if g.s.mark != 11 {
		t.Errorf("the revert took the mark %d, want 11 past every mark used before", g.s.mark)
	}
	if len(draws) != 0 {
		t.Errorf("%d draws left over", len(draws))
	}
	if _, err := nextMark(map[uint16]bool{}, func(b []byte) { b[0], b[1] = 0, 1 }); err != nil {
		t.Errorf("nextMark with none used: %v", err)
	}
	all := map[uint16]bool{}
	for m := 1; m <= 0xffff; m++ {
		all[uint16(m)] = true
	}
	if _, err := nextMark(all, nil); err == nil {
		t.Error("nextMark returned a mark with every mark used")
	}
}

// fillSeen makes the resolver remember maxSeen live answers to the guest's
// queries, as a guest that asked for that many wildcard names would.
func fillSeen(t *testing.T, r *Resolver) {
	t.Helper()
	for i := range maxSeen {
		r.remember(fmt.Sprintf("n%d.wild.test", i), []netip.Addr{netip.MustParseAddr("203.0.113.9")}, false)
	}
	r.memMu.Lock()
	defer r.memMu.Unlock()
	if len(r.seen) != maxSeen {
		t.Fatalf("remembered %d names, want %d", len(r.seen), maxSeen)
	}
}

// A guest that filled the resolver's memory with answers cannot keep a
// swap's new deny host out of the transaction that installs the swap. Its
// address must be in deny_host with the table and the heartbeat, or a
// connection to it would skip the deny sets for its whole life.
func TestASwapPinsItsDeniedHostsWithTheMemoryFull(t *testing.T) {
	g := newSwapRig(t, mustParse(t, "deny", nil, nil))
	g.r.Upstream = []string{fakeUpstream(t, "198.51.100.7")}
	fillSeen(t, g.r)
	g.s.mu.Lock()
	defer g.s.mu.Unlock()
	if err := g.s.apply(context.Background(), mustParse(t, "allow", nil, []string{"host=blocked.test"}), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	swap := tables(t, g.scripts)
	last := swap[len(swap)-1]
	beat := strings.SplitN(HeartbeatScript("t", "br-t", HeartbeatLapse), "\n", 2)[0]
	if !strings.Contains(last, "add element inet t deny_host { 198.51.100.7 timeout ") || !strings.Contains(last, beat) {
		t.Errorf("the swap's transaction does not hold the denied host's address and the heartbeat:\n%s", last)
	}
}

// A refresh during a swap records the literal hosts of the swap and of the
// base though the guest filled the resolver's memory first, so a later swap
// or the revert carries them. A guest's answer evicts neither.
func TestARefreshRecordsTheLiteralHostsWithTheMemoryFull(t *testing.T) {
	base := mustParse(t, "deny", []string{"host=allowed.test"}, nil)
	g := newSwapRig(t, base)
	g.r.Upstream = []string{fakeUpstream(t, "198.51.100.7")}
	fillSeen(t, g.r)
	swap := mustParse(t, "allow", nil, []string{"host=blocked.test"})
	g.r.live.Store(swap)
	g.r.RefreshHosts(context.Background(), RefreshInterval)
	// Answers that have lapsed may be evicted for a new one, a literal host's
	// entry may not.
	g.r.memMu.Lock()
	for n, e := range g.r.seen {
		if !e.literal {
			e.until = time.Time{}
			g.r.seen[n] = e
		}
	}
	g.r.memMu.Unlock()
	g.r.remember("late.wild.test", []netip.Addr{netip.MustParseAddr("203.0.113.10")}, false)

	g.r.pinMu.Lock()
	defer g.r.pinMu.Unlock()
	if got := g.r.carried("t", swap, RefreshInterval, time.Now()); !strings.Contains(got, "add element inet t deny_host { 198.51.100.7 timeout ") {
		t.Errorf("the swap's denied host is not carried:\n%s", got)
	}
	if got := g.r.carried("t", base, RefreshInterval, time.Now()); !strings.Contains(got, "add element inet t allow_host { 198.51.100.7 timeout ") {
		t.Errorf("the base's allowed host is not carried:\n%s", got)
	}
}
