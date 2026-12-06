// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// agentSources are the host sources this agent reads for rec. On an
// introspection host the warden reports every broker route, refusals
// included, as broker_route, so the agent leaves its broker_decision source
// out and a refusal reaches the deployment once.
func agentSources(rec hostlease.HostRecord, stateDir, gatewayDir string) []controlroom.Source {
	var out []controlroom.Source
	for _, src := range controlroom.HostSources(stateDir, gatewayDir) {
		if rec.Introspection && src.Kind == controlroom.KindBrokerDecision {
			continue
		}
		out = append(out, src)
	}
	return out
}
