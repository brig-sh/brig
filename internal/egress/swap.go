package egress

import "time"

// A swap replaces the egress policy of a running sandbox until a deadline,
// and the enforcer puts the base policy back at that deadline by itself. See
// internal/runtime/egressswap.go for how brig asks hull's gateway for one.

// Swap is a whole egress policy, in the spelling hull's gateway takes on its
// command line ("host=<glob>" or "cidr=<cidr>"), and the deadline it holds
// until. A second swap before the deadline replaces the first, deadline and
// all. hull's gateway takes this JSON on its API.
type Swap struct {
	Default string    `json:"default"`
	Allow   []string  `json:"allow,omitempty"`
	Deny    []string  `json:"deny,omitempty"`
	Until   time.Time `json:"until"`
}

// MaxSwapSpan bounds how far away a swap's deadline may be. The runtime
// refuses a swap past it before it reaches the enforcer, so a hull gateway
// too old to check the bound itself is held to it too.
const MaxSwapSpan = 24 * time.Hour
