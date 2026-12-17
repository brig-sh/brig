// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"errors"

	"github.com/brig-sh/brig/internal/egress"
	"github.com/brig-sh/brig/internal/runtime"
)

// A relaxation reaches a sandbox only through runtime.EgressSwapper. The
// sandbox boots under the base policy, and the relaxed egress is swapped in
// until not_after. The enforcer holds that deadline and puts the base back by
// itself, so a host agent that crashed or went offline still reverts. A
// sandbox booted with the relaxed egress as its own rules would have no base
// to go back to, which is why a run never boots relaxed.

// RuntimeEgress is the relaxed egress as a runtime takes it in a swap: rules
// and a default, no divert, since the diverts stay as the sandbox booted.
func (r *Relaxation) RuntimeEgress() runtime.Egress {
	out := runtime.Egress{Default: string(r.Egress.Default)}
	for _, rule := range r.Egress.Allow {
		out.Allow = append(out.Allow, runtime.Rule{Host: rule.Host, CIDR: rule.CIDR})
	}
	for _, rule := range r.Egress.Deny {
		out.Deny = append(out.Deny, runtime.Rule{Host: rule.Host, CIDR: rule.CIDR})
	}
	return out
}

// SwapRelaxation puts r in force on sandbox until r.NotAfter through rt. A
// runtime that is no runtime.EgressSwapper cannot, and answers as an enforcer
// too old to swap does.
func SwapRelaxation(rt any, sandbox string, r *Relaxation) error {
	sw, ok := rt.(runtime.EgressSwapper)
	if !ok {
		return runtime.ErrNoSwapAPI
	}
	return sw.SwapEgress(sandbox, r.RuntimeEgress(), r.NotAfter)
}

// RevertRelaxation puts the base egress back on sandbox now.
func RevertRelaxation(rt any, sandbox string) error {
	sw, ok := rt.(runtime.EgressSwapper)
	if !ok {
		return runtime.ErrNoSwapAPI
	}
	return sw.RevertEgress(sandbox)
}

// CannotSwap reports whether err is the sandbox's enforcer saying it cannot
// hold a relaxation at all: no swap API, no deadline in the kernel, or no
// enforcer to swap (a sandbox run with --network offline, or one whose
// resolver is gone). Asking again will not help, and the sandbox stays on the
// base policy.
func CannotSwap(err error) bool {
	return errors.Is(err, runtime.ErrNoSwapAPI) || errors.Is(err, egress.ErrNoKernelDeadline) ||
		errors.Is(err, runtime.ErrNoEgressEnforcer)
}
