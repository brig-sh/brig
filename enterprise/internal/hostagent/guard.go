// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	brigruntime "github.com/brig-sh/brig/internal/runtime"
)

// The managed host's guard is a host-wide nftables table of its own. Its one
// chain sits on the forward hook, which carries the guests' traffic and not
// the host's own: the host's requests leave through the output hook, so a
// host that asks a link-local address for its own secrets keeps working. The
// table is inet, not ip, so that one table covers the forward hook whatever
// family a runtime's own tables use; its one rule matches IPv4 alone.
const (
	guardFamily = "inet"
	guardTable  = "brig_managed_guard"
	guardChain  = "forward"
	guardNet    = "169.254.0.0"
	guardLen    = 16
	nftTimeout  = 10 * time.Second
)

// nftRunner runs nft with args, feeding it stdin, and returns what it wrote
// to stdout. It is a seam: the tests replace it so that none needs root.
type nftRunner func(ctx context.Context, args []string, stdin string) ([]byte, error)

// runNFT runs the host's nft, found as brig's own nft runs find it. Its
// error carries what nft wrote to stderr, which says what it refused.
func runNFT(ctx context.Context, args []string, stdin string) ([]byte, error) {
	nft, err := brigruntime.LookSbin("nft")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, nftTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, nft, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(errb.String()); msg != "" {
			return nil, fmt.Errorf("nft: %w: %s", err, msg)
		}
		return nil, fmt.Errorf("nft: %w", err)
	}
	return out.Bytes(), nil
}

// guardScript is the one nft transaction that puts the guard in place. It
// adds the table, so that the delete never fails on a host that has none,
// deletes it with whatever it holds, and builds it again. nftables applies a
// transaction whole or not at all, so a restart never leaves a moment with no
// drop rule. A flush alone would keep the table's chains: one changed in
// place would make the add of the chain fail, and an extra one would stay,
// and the strict check would then end every agent that starts.
//
// The chain's policy is accept and its only rule is the drop: nothing in it
// accepts a packet before the drop sees it.
func guardScript() string {
	t := guardFamily + " " + guardTable
	return "add table " + t + "\n" +
		"delete table " + t + "\n" +
		"add table " + t + "\n" +
		"add chain " + t + " " + guardChain +
		" { type filter hook forward priority filter; policy accept; }\n" +
		fmt.Sprintf("add rule %s %s ip daddr %s/%d drop\n", t, guardChain, guardNet, guardLen)
}

// installGuard puts the guard in place, or replaces the one there.
func installGuard(ctx context.Context, run nftRunner) error {
	if _, err := run(ctx, []string{"-f", "-"}, guardScript()); err != nil {
		return guardError("could not install", err)
	}
	return nil
}

// guardError says what failed and what the agent needs. It does not match
// ErrNoRestart: a restart after an administrator gives the agent what it
// lacks installs the table.
func guardError(what string, err error) error {
	return fmt.Errorf("%s the nftables table %s %s: %s; the managed agent needs CAP_NET_ADMIN and the nft binary",
		what, guardFamily, guardTable, cleanReason(err))
}

// checkGuard lists the guard's table and refuses anything but what
// installGuard puts there: one table, one chain on the forward hook at the
// filter priority with policy accept, and one rule, the drop. Anything else,
// a table gone, a rule changed, a chain or rule added, is an error.
func checkGuard(ctx context.Context, run nftRunner) error {
	out, err := run(ctx, []string{"-j", "list", "table", guardFamily, guardTable}, "")
	if err != nil {
		return guardError("could not list", err)
	}
	if err := parseGuard(out); err != nil {
		return fmt.Errorf("the nftables table %s %s is not the one this agent installed: %w",
			guardFamily, guardTable, err)
	}
	return nil
}

// nftObject is one element of nft's JSON listing. Each element holds exactly
// one kind of object; a kind this table never holds is an error.
type nftObject struct {
	Metainfo json.RawMessage `json:"metainfo"`
	Table    *struct {
		Family string `json:"family"`
		Name   string `json:"name"`
	} `json:"table"`
	Chain *struct {
		Family string          `json:"family"`
		Table  string          `json:"table"`
		Name   string          `json:"name"`
		Type   string          `json:"type"`
		Hook   string          `json:"hook"`
		Prio   json.RawMessage `json:"prio"`
		Policy string          `json:"policy"`
	} `json:"chain"`
	Rule *struct {
		Family string            `json:"family"`
		Table  string            `json:"table"`
		Chain  string            `json:"chain"`
		Expr   []json.RawMessage `json:"expr"`
	} `json:"rule"`
}

// parseGuard checks nft -j's listing of the guard's table.
func parseGuard(out []byte) error {
	var doc struct {
		Nftables []json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return fmt.Errorf("nft's listing is not JSON: %w", err)
	}
	var tables, chains, rules int
	for _, raw := range doc.Nftables {
		var keys map[string]json.RawMessage
		if err := json.Unmarshal(raw, &keys); err != nil || len(keys) != 1 {
			return errors.New("nft's listing holds an element that is not one object")
		}
		var o nftObject
		if err := json.Unmarshal(raw, &o); err != nil {
			return fmt.Errorf("nft's listing: %w", err)
		}
		switch {
		case o.Metainfo != nil:
		case o.Table != nil:
			tables++
			if o.Table.Family != guardFamily || o.Table.Name != guardTable {
				return fmt.Errorf("the listing holds the table %s %s", o.Table.Family, o.Table.Name)
			}
		case o.Chain != nil:
			chains++
			c := o.Chain
			if c.Family != guardFamily || c.Table != guardTable || c.Name != guardChain ||
				c.Type != "filter" || c.Hook != "forward" || string(c.Prio) != "0" || c.Policy != "accept" {
				return fmt.Errorf("the chain %s is not a filter chain on the forward hook at priority filter with policy accept", c.Name)
			}
		case o.Rule != nil:
			rules++
			r := o.Rule
			if r.Family != guardFamily || r.Table != guardTable || r.Chain != guardChain {
				return fmt.Errorf("the listing holds a rule of the chain %s", r.Chain)
			}
			if !isGuardDrop(r.Expr) {
				return errors.New("its rule is not the drop of IPv4 traffic to 169.254.0.0/16")
			}
		default:
			return errors.New("the listing holds an object this table never holds")
		}
	}
	if tables != 1 || chains != 1 || rules != 1 {
		return fmt.Errorf("it holds %d tables, %d chains and %d rules, not one of each", tables, chains, rules)
	}
	return nil
}

// isGuardDrop reports whether expr is exactly ip daddr 169.254.0.0/16 drop:
// one match of the IPv4 destination against the prefix, then the verdict.
func isGuardDrop(expr []json.RawMessage) bool {
	if len(expr) != 2 {
		return false
	}
	var verdict map[string]json.RawMessage
	if json.Unmarshal(expr[1], &verdict) != nil || len(verdict) != 1 ||
		string(verdict["drop"]) != "null" {
		return false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(expr[0], &m) != nil || len(m) != 1 || m["match"] == nil {
		return false
	}
	var match struct {
		Op   string `json:"op"`
		Left struct {
			Payload *struct {
				Protocol string `json:"protocol"`
				Field    string `json:"field"`
			} `json:"payload"`
		} `json:"left"`
		Right struct {
			Prefix *struct {
				Addr string `json:"addr"`
				Len  int    `json:"len"`
			} `json:"prefix"`
		} `json:"right"`
	}
	dec := json.NewDecoder(bytes.NewReader(m["match"]))
	dec.DisallowUnknownFields()
	if dec.Decode(&match) != nil {
		return false
	}
	p, pre := match.Left.Payload, match.Right.Prefix
	return match.Op == "==" && p != nil && p.Protocol == "ip" && p.Field == "daddr" &&
		pre != nil && pre.Addr == guardNet && pre.Len == guardLen
}

// managedRuntimeError is why the managed agent refuses the runtime it found,
// or nil for one it serves: hull, or nerdctl run rootful. These are the
// runtimes whose sandbox networking the managed agent is built against.
// docker brig fell back to is docker: Kind names the binary driven.
func managedRuntimeError(rt sandboxRuntime, rtErr error, rootless func() bool) error {
	const supported = "a managed host supports hull and rootful nerdctl"
	if rtErr != nil {
		return noRestart{fmt.Errorf("no runtime was found (%s); %s", cleanReason(rtErr), supported)}
	}
	kind := ""
	if k, ok := rt.(interface{ Kind() string }); ok {
		kind = k.Kind()
	}
	switch {
	case kind == "hull":
		return nil
	case kind == "nerdctl" && !rootless():
		return nil
	case kind == "nerdctl":
		kind = "rootless nerdctl"
	case kind == "":
		kind = "a runtime that names no kind"
	}
	return noRestart{fmt.Errorf("the runtime here is %s; %s", kind, supported)}
}
