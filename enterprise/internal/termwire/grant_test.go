// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termwire_test

import (
	"errors"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/termwire"
)

func writeGrant() hoststmt.TerminalGrant {
	return hoststmt.TerminalGrant{
		TerminalAttachment: hoststmt.TerminalAttachment{
			Connector: "connector", Sandbox: "sandbox", Session: "session", BootID: "boot", Attachment: "attachment",
			Role: "write", Epoch: 3,
		},
		Serial: 1, ClientShare: []byte("share"), IssuedAt: grantIssued, NotAfter: grantIssued.Add(time.Minute),
	}
}

// A grant with every fault is refused for each in turn as they are mended.
func TestGrantOrder(t *testing.T) {
	s := termwire.Session{Connector: "connector", Sandbox: "sandbox", Session: "session", BootID: "boot", LastEpoch: 3, LastWriter: "another"}
	now := grantIssued
	first := writeGrant()
	first.Connector, first.Session, first.BootID, first.Serial = "x", "x", "x", 2
	first.NotAfter = now.Add(-6 * time.Second)
	first.IssuedAt = now.Add(61 * time.Second)
	renewal, previous := first, writeGrant()
	renewal.Serial = 5
	mend := func(g *hoststmt.TerminalGrant, step int) {
		switch step {
		case 1:
			g.Connector = "connector"
		case 2:
			g.Session = "session"
		case 3:
			g.BootID = "boot"
		case 4:
			g.NotAfter = now.Add(time.Minute)
		case 5:
			g.IssuedAt = now
		case 6:
			g.Epoch = 4
		}
	}
	for step, want := range []error{
		termwire.ErrWrongConnector, termwire.ErrWrongSession, termwire.ErrWrongBoot, termwire.ErrGrantExpired,
		termwire.ErrGrantNotYetValid, termwire.ErrStaleEpoch, termwire.ErrBadRenewal,
	} {
		mend(&first, step)
		mend(&renewal, step)
		if err := termwire.CheckFirstGrant(first, s, now); !errors.Is(err, want) {
			t.Errorf("first grant: err = %v, want %v", err, want)
		}
		if err := termwire.CheckRenewal(renewal, previous, s, now); !errors.Is(err, want) {
			t.Errorf("renewal: err = %v, want %v", err, want)
		}
	}
}

// The clock, on both sides of both its bounds.
func TestGrantTimes(t *testing.T) {
	s := termwire.Session{Connector: "connector", Sandbox: "sandbox", Session: "session", BootID: "boot"}
	for at, want := range map[time.Duration]error{
		0: nil, 65 * time.Second: nil, -60 * time.Second: nil,
		65*time.Second + 1: termwire.ErrGrantExpired, time.Hour: termwire.ErrGrantExpired,
		-60*time.Second - 1: termwire.ErrGrantNotYetValid, -time.Hour: termwire.ErrGrantNotYetValid,
	} {
		if err := termwire.CheckFirstGrant(writeGrant(), s, grantIssued.Add(at)); !errors.Is(err, want) {
			t.Errorf("at issued_at%+v: err = %v, want %v", at, err, want)
		}
	}
}

func TestGrantEpoch(t *testing.T) {
	reader := writeGrant()
	reader.Role, reader.Epoch = "read", 0
	for name, tc := range map[string]struct {
		g      hoststmt.TerminalGrant
		epoch  uint64
		writer string
		want   error
	}{
		"the first writer":            {writeGrant(), 0, "", nil},
		"a higher epoch takes over":   {writeGrant(), 2, "another", nil},
		"the same writer":             {writeGrant(), 3, "attachment", nil},
		"the same epoch, another":     {writeGrant(), 3, "another", termwire.ErrStaleEpoch},
		"a lower epoch, another":      {writeGrant(), 4, "another", termwire.ErrStaleEpoch},
		"a lower epoch, the same one": {writeGrant(), 4, "attachment", termwire.ErrStaleEpoch},
		"a reader beside a writer":    {reader, 4, "another", nil},
	} {
		s := termwire.Session{Connector: "connector", Sandbox: "sandbox", Session: "session", BootID: "boot", LastEpoch: tc.epoch, LastWriter: tc.writer}
		if err := termwire.CheckFirstGrant(tc.g, s, grantIssued); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}

// The host signs the sandbox of a grant into its hello, so a grant that names
// another sandbox than the session's is refused.
func TestGrantForAnotherSandbox(t *testing.T) {
	s := termwire.Session{Connector: "connector", Sandbox: "another", Session: "session", BootID: "boot"}
	if err := termwire.CheckFirstGrant(writeGrant(), s, grantIssued); !errors.Is(err, termwire.ErrWrongSession) {
		t.Errorf("err = %v, want %v", err, termwire.ErrWrongSession)
	}
}

// A renewal changes its serial, by one, and its times. Nothing else.
func TestRenewal(t *testing.T) {
	s := termwire.Session{Connector: "connector", Sandbox: "sandbox", Session: "session", BootID: "boot", LastEpoch: 3, LastWriter: "attachment"}
	previous := writeGrant()
	previous.Serial = 7
	for name, tc := range map[string]struct {
		change func(*hoststmt.TerminalGrant)
		want   error
	}{
		"good":             {func(*hoststmt.TerminalGrant) {}, nil},
		"same serial":      {func(g *hoststmt.TerminalGrant) { g.Serial = 7 }, termwire.ErrBadRenewal},
		"skipped serial":   {func(g *hoststmt.TerminalGrant) { g.Serial = 9 }, termwire.ErrBadRenewal},
		"first grant":      {func(g *hoststmt.TerminalGrant) { g.Serial = 1 }, termwire.ErrBadRenewal},
		"sandbox":          {func(g *hoststmt.TerminalGrant) { g.Sandbox = "x" }, termwire.ErrWrongSession},
		"role":             {func(g *hoststmt.TerminalGrant) { g.Role, g.Epoch = "read", 0 }, termwire.ErrBadRenewal},
		"higher epoch":     {func(g *hoststmt.TerminalGrant) { g.Epoch = 4 }, termwire.ErrBadRenewal},
		"share":            {func(g *hoststmt.TerminalGrant) { g.ClientShare = []byte("shard") }, termwire.ErrBadRenewal},
		"another reader's": {func(g *hoststmt.TerminalGrant) { g.Attachment, g.Role, g.Epoch = "x", "read", 0 }, termwire.ErrBadRenewal},
		"another writer's": {func(g *hoststmt.TerminalGrant) { g.Attachment = "x" }, termwire.ErrStaleEpoch},
	} {
		g := previous
		g.Serial, g.IssuedAt, g.NotAfter = 8, grantIssued.Add(20*time.Second), grantIssued.Add(80*time.Second)
		tc.change(&g)
		if err := termwire.CheckRenewal(g, previous, s, grantIssued.Add(21*time.Second)); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}
