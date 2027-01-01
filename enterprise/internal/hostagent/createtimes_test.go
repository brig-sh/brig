// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// timingLine waits for the one timing line of command id and returns it without
// the log's own prefix. The line is matched whole, so anything else on it, such
// as a value of the create's environment or policy, fails the match.
func (c *createEnv) timingLine(t *testing.T, id string) string {
	t.Helper()
	if !waitFor(t, func() bool { return c.logged("create timing: command=" + id) }) {
		t.Fatalf("no timing line:\n%s", c.out)
	}
	if n := c.count("create timing:"); n != 1 {
		t.Fatalf("%d timing lines, want 1:\n%s", n, c.out)
	}
	shape := regexp.MustCompile(`create timing: command=` + regexp.QuoteMeta(id) +
		` outcome=(confirmed|failed|unfinished)( wait_ms=\d+)?( start_ms=\d+)?( ready_ms=\d+)?( post_ms=\d+)?$`)
	for line := range strings.Lines(c.out.String()) {
		if found := shape.FindString(strings.TrimRight(line, "\n")); found != "" {
			return strings.TrimPrefix(found, "create timing: command="+id+" ")
		}
	}
	t.Fatalf("the timing line holds more than an id, an outcome and stage times:\n%s", c.out)
	return ""
}

// The create waits behind a slow stop of another sandbox, boots, answers and is
// posted, with the fake clock moved a different amount in each stage.
func TestManagedCreateLogsTheTimeOfEachStage(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	c.created(t, "build-2")
	release := make(chan struct{})
	c.release = release
	c.alter = func(l *loadedSandbox) {
		c.cmu.Lock()
		req := c.loads[len(c.loads)-1]
		c.cmu.Unlock()
		start := l.start
		l.start = func() error {
			c.clock.add(200 * time.Millisecond)
			if err := start(); err != nil {
				return err
			}
			c.clock.add(300 * time.Millisecond)
			req.Answered()
			c.clock.add(400*time.Millisecond + 900*time.Microsecond)
			return nil
		}
	}
	done, cancel := c.start(t)
	now := c.clock.now()
	stop := managedStmtNamed(cid("stop"), hoststmt.ManagedStop, "build-2", now, now.Add(10*time.Minute))
	c.deliver(delivered(cid("stop"), stop, c.signer.Sign(stop)))
	// The stop holds the turn before the create is delivered.
	if !waitFor(t, func() bool { return len(c.ops()) == 1 }) {
		t.Fatalf("the stop did not run:\n%s", c.out)
	}
	create, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(create)
	// Counted once the create is queued, as signing it can outlast several
	// polls. By the third poll from here, the one that delivered it is over.
	before := c.polls()
	if !waitFor(t, func() bool { return c.polls() >= before+3 }) {
		t.Fatalf("the create was not delivered:\n%s", c.out)
	}
	c.clock.add(100 * time.Millisecond)
	close(release)
	got := c.timingLine(t, cid("c1"))
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if want := "outcome=confirmed wait_ms=100 start_ms=200 ready_ms=300 post_ms=400"; got != want {
		t.Errorf("timing line %q, want %q", got, want)
	}
}

func TestManagedCreateThatDoesNotStartLogsNoReadyStage(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	c.alter = func(l *loadedSandbox) {
		l.start = func() error {
			c.clock.add(200 * time.Millisecond)
			return errors.New("boom")
		}
	}
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(cmd)
	done, cancel := c.start(t)
	got := c.timingLine(t, cid("c1"))
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if want := "outcome=failed wait_ms=0"; got != want {
		t.Errorf("timing line %q, want %q", got, want)
	}
}

// The runtime has booted the sandbox and the guest has not answered when the
// kill comes.
func TestManagedKilledCreateLogsTheStagesItReached(t *testing.T) {
	c := newCreateEnv(t)
	c.leaseWith(policyEntry("web", 1, webSpec))
	waiting, free := c.startAndWait(t)
	done, cancel := c.start(t)
	defer free()
	cmd, _ := c.createCommand(cid("c1"), "policy:web", 1, specDigest(webSpec))
	c.deliver(cmd)
	select {
	case <-waiting:
	case <-time.After(10 * time.Second):
		t.Fatalf("the create did not start:\n%s", c.out)
	}
	c.deliver(c.kill(t, "k1"))
	got := c.timingLine(t, cid("c1"))
	cancel()
	if err := ended(t, done); err != nil {
		t.Fatal(err)
	}
	if want := "outcome=failed wait_ms=0 start_ms=0"; got != want {
		t.Errorf("timing line %q, want %q", got, want)
	}
}
