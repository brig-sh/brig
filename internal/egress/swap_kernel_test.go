//go:build linux

package egress

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestSwapCutsAFlowAtTheRevertInTheKernel runs a swap against real nftables:
// a guest namespace behind a bridge, and a server namespace beyond it. The
// base allows one server address, and the swap allows a second. A connection
// to each stays open across the revert. The one the base allows keeps
// working, and the one only the swap allowed is cut.
//
// It needs root, nft, ip and a kernel that routes, so it runs only when
// BRIG_EGRESS_KERNEL_TEST is set. It changes the network namespace it runs
// in: run it in a container or a VM of its own.
func TestSwapCutsAFlowAtTheRevertInTheKernel(t *testing.T) {
	if os.Getenv("BRIG_EGRESS_KERNEL_TEST") == "" {
		t.Skip("set BRIG_EGRESS_KERNEL_TEST, as root in a namespace of its own, to run against the kernel")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	nft := os.Getenv("BRIG_EGRESS_KERNEL_NFT")
	if nft == "" {
		nft = "nft"
	}
	sh := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	for _, step := range [][]string{
		{"ip", "netns", "add", "brigt-guest"},
		{"ip", "netns", "add", "brigt-srv"},
		{"ip", "link", "add", "br-brigt", "type", "bridge"},
		{"ip", "addr", "add", "10.77.0.1/24", "dev", "br-brigt"},
		{"ip", "link", "set", "br-brigt", "up"},
		{"ip", "link", "add", "vg0", "type", "veth", "peer", "name", "vg1"},
		{"ip", "link", "set", "vg1", "master", "br-brigt", "up"},
		{"ip", "link", "set", "vg0", "netns", "brigt-guest"},
		{"ip", "-n", "brigt-guest", "addr", "add", "10.77.0.2/24", "dev", "vg0"},
		{"ip", "-n", "brigt-guest", "link", "set", "vg0", "up"},
		{"ip", "-n", "brigt-guest", "link", "set", "lo", "up"},
		{"ip", "-n", "brigt-guest", "route", "add", "default", "via", "10.77.0.1"},
		{"ip", "link", "add", "vs0", "type", "veth", "peer", "name", "vs1"},
		{"ip", "addr", "add", "10.88.0.1/24", "dev", "vs1"},
		{"ip", "link", "set", "vs1", "up"},
		{"ip", "link", "set", "vs0", "netns", "brigt-srv"},
		{"ip", "-n", "brigt-srv", "addr", "add", "10.88.0.2/24", "dev", "vs0"},
		{"ip", "-n", "brigt-srv", "addr", "add", "10.88.0.3/24", "dev", "vs0"},
		{"ip", "-n", "brigt-srv", "link", "set", "vs0", "up"},
		{"ip", "-n", "brigt-srv", "link", "set", "lo", "up"},
		{"ip", "-n", "brigt-srv", "route", "add", "default", "via", "10.88.0.1"},
	} {
		sh(step...)
	}
	t.Cleanup(func() {
		_ = exec.Command("ip", "netns", "del", "brigt-guest").Run()
		_ = exec.Command("ip", "netns", "del", "brigt-srv").Run()
		_ = exec.Command("ip", "link", "del", "br-brigt").Run()
		_ = exec.Command("ip", "link", "del", "vs1").Run()
	})
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	srv := exec.Command("ip", "netns", "exec", "brigt-srv", os.Args[0], "-test.run=^TestKernelEchoHelper$")
	srv.Env = append(os.Environ(), "BRIG_EGRESS_ECHO=server")
	srv.Stderr = os.Stderr
	srvOut, _ := srv.StdoutPipe()
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Process.Kill(); _ = srv.Wait() })
	if line, _ := bufio.NewReader(srvOut).ReadString('\n'); strings.TrimSpace(line) != "listening" {
		t.Fatalf("the server did not start: %q", line)
	}

	cli := exec.Command("ip", "netns", "exec", "brigt-guest", os.Args[0], "-test.run=^TestKernelEchoHelper$")
	cli.Env = append(os.Environ(), "BRIG_EGRESS_ECHO=client")
	cli.Stderr = os.Stderr
	cliIn, _ := cli.StdinPipe()
	cliOut, _ := cli.StdoutPipe()
	if err := cli.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Process.Kill(); _ = cli.Wait() })
	replies := bufio.NewReader(cliOut)
	do := func(cmd string) string {
		t.Helper()
		if _, err := io.WriteString(cliIn, cmd+"\n"); err != nil {
			t.Fatal(err)
		}
		line, err := replies.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(line)
	}

	logger := log.New(os.Stderr, "", 0)
	n := Network{Bridge: "br-brigt", Gateway: netip.MustParseAddr("10.77.0.1"), Subnet: netip.MustParsePrefix("10.77.0.0/24")}
	base := mustParse(t, "deny", []string{"cidr=10.88.0.3/32"}, nil)
	r := &Resolver{Policy: base, Upstream: []string{"127.0.0.1:1"}, Pins: NFT{Bin: nft, Table: "brig_egress_kt"}, Log: logger}
	script, err := Ruleset("brig_egress_kt", n, base, 7)
	if err != nil {
		t.Fatal(err)
	}
	k := &tableKeeper{nft: []string{nft}, table: "brig_egress_kt", script: script, bridge: n.Bridge, log: logger}
	s := &swapper{k: k, r: r, n: n, refresh: 0, log: logger, mark: 7}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(func() { _ = RunNFT(context.Background(), []string{nft}, DeleteScript("brig_egress_kt")) })
	if err := k.install(ctx); err != nil {
		t.Fatal(err)
	}
	shortTick(t)
	go s.watch(ctx)

	if got := do("dial base 10.88.0.3:7777"); got != "ok" {
		t.Fatalf("the base refused the address it allows: %s", got)
	}
	if got := do("dial relaxed 10.88.0.2:7777"); got == "ok" {
		t.Fatal("the base admitted an address it does not allow")
	}

	s.mu.Lock()
	err = s.apply(ctx, mustParse(t, "deny", []string{"cidr=10.88.0.2/32", "cidr=10.88.0.3/32"}, nil), time.Now().Add(1500*time.Millisecond))
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if got := do("ping base"); got != "ok" {
		t.Fatalf("the swap cut a flow the swap allows: %s", got)
	}
	if got := do("dial relaxed 10.88.0.2:7777"); got != "ok" {
		t.Fatalf("the swap did not admit the address it allows: %s", got)
	}
	if got := do("ping relaxed"); got != "ok" {
		t.Fatalf("a flow the swap opened does not carry: %s", got)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		s.mu.Lock()
		reverted := s.until.IsZero()
		s.mu.Unlock()
		if reverted {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no revert at the deadline")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := do("ping relaxed"); got == "ok" {
		t.Error("a flow opened under the swap outlived it")
	}
	if got := do("ping base"); got != "ok" {
		t.Errorf("the revert cut a flow the base allows: %s", got)
	}
	if got := do("dial again 10.88.0.2:7777"); got == "ok" {
		t.Error("the revert still admits a new connection the base refuses")
	}
}

// TestKernelEchoHelper is the server and the guest of
// TestSwapCutsAFlowAtTheRevertInTheKernel, each in its own namespace.
func TestKernelEchoHelper(t *testing.T) {
	switch os.Getenv("BRIG_EGRESS_ECHO") {
	case "server":
		var lns []net.Listener
		for _, a := range []string{"10.88.0.2:7777", "10.88.0.3:7777"} {
			ln, err := net.Listen("tcp4", a)
			if err != nil {
				fmt.Println("failed:", err)
				os.Exit(1)
			}
			lns = append(lns, ln)
		}
		fmt.Println("listening")
		for _, ln := range lns {
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func() { _, _ = io.Copy(c, c) }()
				}
			}()
		}
		select {}
	case "client":
		conns := map[string]net.Conn{}
		in := bufio.NewScanner(os.Stdin)
		for in.Scan() {
			f := strings.Fields(in.Text())
			switch {
			case len(f) == 3 && f[0] == "dial":
				c, err := net.DialTimeout("tcp4", f[2], time.Second)
				if err != nil {
					fmt.Println("refused:", err)
					continue
				}
				conns[f[1]] = c
				fmt.Println("ok")
			case len(f) == 2 && f[0] == "ping":
				c := conns[f[1]]
				if c == nil {
					fmt.Println("no such connection")
					continue
				}
				_ = c.SetDeadline(time.Now().Add(time.Second))
				buf := make([]byte, 1)
				if _, err := c.Write([]byte("x")); err != nil {
					fmt.Println("cut:", err)
					continue
				}
				if _, err := io.ReadFull(c, buf); err != nil {
					fmt.Println("cut:", err)
					continue
				}
				fmt.Println("ok")
			default:
				fmt.Println("unknown command")
			}
		}
		os.Exit(0)
	default:
		t.Skip("the server and guest of TestSwapCutsAFlowAtTheRevertInTheKernel")
	}
}
