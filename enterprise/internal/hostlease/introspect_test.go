// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import "testing"

// A lease that grants introspect keeps it, so brig host introspection enable
// can act on it, and an unknown capability beside it is still dropped.
func TestALeaseKeepsTheIntrospectCapability(t *testing.T) {
	got := knownCapabilities([]string{"introspect", "report", "teleport", "introspect"})
	if len(got) != 2 || got[0] != CapabilityIntrospect || got[1] != CapabilityReport {
		t.Fatalf("capabilities %v, want [introspect report]", got)
	}
	if !(Lease{Capabilities: got}).Grants(CapabilityIntrospect) {
		t.Fatal("the lease does not grant introspect")
	}
}
