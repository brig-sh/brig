package runtime

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/egress"
)

var _ EgressSwapper = (*hull)(nil)

func TestSwapOfSpellsTheRulesAndRefuses(t *testing.T) {
	until := time.Now().Add(time.Hour)
	sw, err := swapOf(Egress{Default: "deny", Allow: []Rule{{Host: "example.com"}, {CIDR: "10.0.0.0/8"}},
		Deny: []Rule{{Host: "evil.example"}}}, until)
	if err != nil {
		t.Fatal(err)
	}
	want := egress.Swap{Default: "deny", Allow: []string{"host=example.com", "cidr=10.0.0.0/8"},
		Deny: []string{"host=evil.example"}, Until: until.UTC()}
	if sw.Default != want.Default || strings.Join(sw.Allow, ",") != strings.Join(want.Allow, ",") ||
		strings.Join(sw.Deny, ",") != strings.Join(want.Deny, ",") || !sw.Until.Equal(want.Until) {
		t.Errorf("swapOf = %+v, want %+v", sw, want)
	}
	for name, e := range map[string]Egress{
		"no default": {Allow: []Rule{{Host: "example.com"}}},
		"a divert":   {Default: "allow", Divert: Divert{Socket: "/s", BrigInternal: true}},
	} {
		if _, err := swapOf(e, until); err == nil {
			t.Errorf("%s: swapOf accepted it", name)
		}
	}
	if _, err := swapOf(Egress{Default: "allow"}, time.Now().Add(-time.Second)); err == nil {
		t.Error("swapOf accepted a deadline that has passed")
	}
}

// An isolated sandbox is swapped and reverted through the gateway of its
// own.
func TestHullSwapsTheGatewayServingTheSandbox(t *testing.T) {
	const sandbox = "brig-claude-web"
	g := isolatedGatewayAt(t, sandbox)
	h := &hull{bin: "hull"}
	until := time.Now().Add(time.Hour).Truncate(time.Second)
	if err := h.SwapEgress(sandbox, Egress{Default: "allow", Deny: []Rule{{Host: "evil.example"}}}, until); err != nil {
		t.Fatal(err)
	}
	if err := h.RevertEgress(sandbox); err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	swaps := append([]string(nil), g.swaps...)
	g.mu.Unlock()
	if len(swaps) != 2 || !strings.HasPrefix(swaps[0], "PUT ") || swaps[1] != "DELETE" {
		t.Fatalf("the gateway got %q", swaps)
	}
	var sw egress.Swap
	if err := json.Unmarshal([]byte(strings.TrimPrefix(swaps[0], "PUT ")), &sw); err != nil {
		t.Fatal(err)
	}
	if sw.Default != "allow" || len(sw.Deny) != 1 || sw.Deny[0] != "host=evil.example" || !sw.Until.Equal(until) {
		t.Errorf("the gateway was asked for %+v", sw)
	}
}

// isolatedGatewayAt makes the forward endpoint reachable as the gateway of
// sandbox alone, with the network that sandbox holds recorded.
func isolatedGatewayAt(t *testing.T, sandbox string) *forwardAPI {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "brig-iso-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("BRIG_GATEWAY_DIR", dir)
	if _, err := sandboxNet(sandbox); err != nil {
		t.Fatal(err)
	}
	sock, err := isolatedSocket(sandbox)
	if err != nil {
		t.Fatal(err)
	}
	g := &forwardAPI{sock: sock}
	api, err := net.Listen("unix", gatewayAPISocket(sock))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: g, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(api) }()
	t.Cleanup(func() { _ = srv.Close() })
	qemu, err := net.Listen("unix", qemuGatewaySocket(sock))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = qemu.Close() })
	return g
}

// A sandbox on the shared network shares its gateway, and the rules on it,
// with every other sandbox there. A swap or a revert aimed at it would
// change or cancel theirs too, so hull refuses both with ErrNoSwapAPI, and
// no request reaches the gateway.
func TestHullRefusesToSwapTheSharedGateway(t *testing.T) {
	const sandbox, other = "brig-claude-web", "brig-claude-api"
	g := sharedGatewayAt(t, sandbox, 5)
	alloc, err := sharedIPs()
	if err != nil {
		t.Fatal(err)
	}
	if err := alloc.write(map[string]int{sandbox: 5, other: 6}); err != nil {
		t.Fatal(err)
	}
	h := &hull{bin: "hull"}
	err = h.SwapEgress(sandbox, Egress{Default: "allow"}, time.Now().Add(time.Hour))
	if !errors.Is(err, ErrNoSwapAPI) || !strings.Contains(err.Error(), "shared network") {
		t.Errorf("swap: %v, want ErrNoSwapAPI naming the shared network", err)
	}
	err = h.RevertEgress(other)
	if !errors.Is(err, ErrNoSwapAPI) || !strings.Contains(err.Error(), "shared network") {
		t.Errorf("revert: %v, want ErrNoSwapAPI naming the shared network", err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.swaps) != 0 {
		t.Errorf("the shared gateway got %q", g.swaps)
	}
}

// A deadline past egress.MaxSwapSpan is refused before any request reaches
// the gateway, which may be one too old to refuse it itself.
func TestAFarDeadlineReachesNoEnforcer(t *testing.T) {
	const sandbox = "brig-claude-web"
	g := sharedGatewayAt(t, sandbox, 5)
	alloc, err := sharedIPs()
	if err != nil {
		t.Fatal(err)
	}
	if err := alloc.write(map[string]int{sandbox: 5}); err != nil {
		t.Fatal(err)
	}
	h := &hull{bin: "hull"}
	until := time.Now().Add(egress.MaxSwapSpan + time.Hour)
	if err := h.SwapEgress(sandbox, Egress{Default: "allow"}, until); err == nil {
		t.Error("hull accepted a deadline more than egress.MaxSwapSpan away")
	}
	g.mu.Lock()
	swaps := append([]string(nil), g.swaps...)
	g.mu.Unlock()
	if len(swaps) != 0 {
		t.Errorf("the gateway got %q", swaps)
	}
	if _, err := swapOf(Egress{Default: "allow"}, until); err == nil {
		t.Error("swapOf accepted a deadline more than egress.MaxSwapSpan away")
	}
}

// A gateway that predates the swap answers 404, and the caller is told it
// cannot swap rather than shown the status.
func TestAGatewayWithoutTheSwapSaysSo(t *testing.T) {
	g := newFakeGateway(t, true)
	sw, err := swapOf(Egress{Default: "allow"}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := putSwap(gatewayAPISocket(g.sock), sw); !errors.Is(err, ErrNoSwapAPI) {
		t.Errorf("PUT: %v, want ErrNoSwapAPI", err)
	}
	if err := deleteSwap(gatewayAPISocket(g.sock)); !errors.Is(err, ErrNoSwapAPI) {
		t.Errorf("DELETE: %v, want ErrNoSwapAPI", err)
	}
}

// A gateway with no API socket cannot swap, and the swap says so with
// ErrNoSwapAPI, so a caller stops asking. A revert to the same gateway stays
// a plain error that a caller tries again: the gateway may come back holding
// a swap.
func TestASwapToAGatewayWithNoSocketCannotSwap(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "brig-swap-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sw, err := swapOf(Egress{Default: "allow"}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "gone.api")
	refused := filepath.Join(dir, "dead.api")
	ln, err := net.Listen("unix", refused)
	if err != nil {
		t.Fatal(err)
	}
	// Closing a unix listener removes its socket; keep the file so a dial
	// meets ECONNREFUSED rather than ENOENT.
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close()
	for _, sock := range []string{missing, refused} {
		if err := putSwap(sock, sw); !errors.Is(err, ErrNoSwapAPI) {
			t.Errorf("PUT to %s: %v, want ErrNoSwapAPI", filepath.Base(sock), err)
		}
		if err := deleteSwap(sock); err == nil || errors.Is(err, ErrNoSwapAPI) {
			t.Errorf("DELETE to %s: %v, want a plain error to try again", filepath.Base(sock), err)
		}
	}
}

// A sandbox whose own gateway does not answer is not read as one on the
// shared network, though a stale slot there names it. Its swap and its
// revert get a plain error, so a caller tries the revert again rather than
// stop as it would on ErrNoSwapAPI.
func TestHullRetriesAnIsolatedGatewayThatDoesNotAnswer(t *testing.T) {
	const sandbox = "brig-claude-web"
	for name, leave := range map[string]func(t *testing.T){
		"its socket is there": func(t *testing.T) {
			sock, err := isolatedSocket(sandbox)
			if err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			ln.(*net.UnixListener).SetUnlinkOnClose(false)
			_ = ln.Close()
		},
		"its network is recorded": func(t *testing.T) {
			if _, err := sandboxNet(sandbox); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := sharedGatewayAt(t, sandbox, 5)
			leave(t)
			h := &hull{bin: "hull"}
			err := h.SwapEgress(sandbox, Egress{Default: "allow"}, time.Now().Add(time.Hour))
			if err == nil || errors.Is(err, ErrNoSwapAPI) || !strings.Contains(err.Error(), "did not answer") {
				t.Errorf("swap: %v, want a plain error that the gateway did not answer", err)
			}
			err = h.RevertEgress(sandbox)
			if err == nil || errors.Is(err, ErrNoSwapAPI) || !strings.Contains(err.Error(), "did not answer") {
				t.Errorf("revert: %v, want a plain error that the gateway did not answer", err)
			}
			g.mu.Lock()
			defer g.mu.Unlock()
			if len(g.swaps) != 0 {
				t.Errorf("the shared gateway got %q", g.swaps)
			}
		})
	}
}

// A sandbox with no egress enforcer answers a swap and a revert with an error
// that reads as ErrNoEgressEnforcer, so the host agent can refuse it once
// instead of asking every step for a relaxation's life.
func TestSwapOfASandboxWithNoEnforcerIsRecognisable(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "brig-swap-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	scratchIsolatedDir(t)
	t.Setenv("BRIG_GATEWAY_DIR", dir)
	until := time.Now().Add(time.Hour)

	h := &hull{}
	if err := h.SwapEgress("brig-offline", Egress{Default: "allow"}, until); !errors.Is(err, ErrNoEgressEnforcer) {
		t.Errorf("hull, on no network brig owns: %v, want ErrNoEgressEnforcer", err)
	} else if !strings.Contains(err.Error(), "--network offline") {
		t.Errorf("hull: the message changed: %v", err)
	}
	if err := h.RevertEgress("brig-offline"); !errors.Is(err, ErrNoEgressEnforcer) {
		t.Errorf("hull revert, on no network brig owns: %v, want ErrNoEgressEnforcer", err)
	}
}

// A sandbox with a gateway of its own that does not answer, and no slot on
// the shared network, is not read as one with no enforcer. The host agent
// stops asking for good on ErrNoEgressEnforcer, and a revert there has to be
// asked again until the gateway answers.
func TestAnUnansweringOwnGatewayIsNotNoEnforcer(t *testing.T) {
	const sandbox = "brig-claude-web"
	dir, err := os.MkdirTemp("/tmp", "brig-own-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	scratchIsolatedDir(t)
	t.Setenv("BRIG_GATEWAY_DIR", dir)
	if _, err := sandboxNet(sandbox); err != nil {
		t.Fatal(err)
	}
	h := &hull{bin: "hull"}
	for what, err := range map[string]error{
		"swap":   h.SwapEgress(sandbox, Egress{Default: "allow"}, time.Now().Add(time.Hour)),
		"revert": h.RevertEgress(sandbox),
	} {
		if err == nil || errors.Is(err, ErrNoEgressEnforcer) || errors.Is(err, ErrNoSwapAPI) {
			t.Errorf("%s: %v, want a plain error, asked again", what, err)
		}
	}
}
