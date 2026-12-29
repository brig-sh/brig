// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"context"
	"testing"

	"github.com/brig-sh/brig/internal/wrap"
)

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

// The decision answers for the consent of the record it was made from, so a
// caller after PolicySource does not read the keychain again.
func TestTheDecisionHoldsTheRecordsConsent(t *testing.T) {
	for _, contain := range []string{ContainAccepted, ContainDeclined, ""} {
		t.Run("contain "+contain, func(t *testing.T) {
			e := newSourceEnv(t, true)
			reads := 0
			rec := e.rec
			rec.Contain = contain
			e.r.OpenStore = func(context.Context) (Store, error) {
				reads++
				st := NewMemoryStore()
				return st, st.Save(rec)
			}
			e.serve(t, statementMap(nil))
			if _, err := e.ask(wrap.Normal); err != nil {
				t.Fatal(err)
			}
			d := e.r.Decision()
			before := reads
			if got := d.Contain(); d.Outcome != Current || got != contain {
				t.Fatalf("outcome %s, consent %q, want current and %q", d.Outcome, got, contain)
			}
			if reads != before {
				t.Fatal("asking for the consent opened the store again")
			}
		})
	}
}

// A decision made from no record has no consent. A managed host's is one: its
// record says accepted, and no run may act on it.
func TestADecisionWithNoRecordHasNoConsent(t *testing.T) {
	if got := (Decision{}).Contain(); got != "" {
		t.Fatalf("no record: consent %q", got)
	}
	e := newSourceEnv(t, false)
	rec := e.rec
	rec.Managed, rec.Contain = true, ContainAccepted
	st, _ := e.r.OpenStore(context.Background())
	if err := st.Save(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ask(wrap.Normal); err != nil {
		t.Fatal(err)
	}
	if d := e.r.Decision(); d.Outcome != NotEnrolled || d.Lease != nil || d.Contain() != "" {
		t.Fatalf("managed host: outcome %s, lease %v, consent %q", d.Outcome, d.Lease, d.Contain())
	}
}
