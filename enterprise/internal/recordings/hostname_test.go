// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package recordings

import (
	"context"
	"errors"
	stdos "os"
	"strings"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
)

// On an enrolled host the recording carries the enrolled host name; on a host
// that is not enrolled with the deployment it carries the OS name.
func TestRecordingHostUsesTheEnrolledName(t *testing.T) {
	d, err := nofireauth.ParseDeployment("https://my.nofire.ai")
	if err != nil {
		t.Fatal(err)
	}
	old := openHostStore
	t.Cleanup(func() { openHostStore = old })

	enrolled := hostlease.NewMemoryStore()
	if err := enrolled.Save(hostlease.HostRecord{Deployment: d.String(), Host: "laptop-01"}); err != nil {
		t.Fatal(err)
	}
	openHostStore = func(context.Context) (hostlease.Store, error) { return enrolled, nil }
	if got := recordingHost(d, nil, "os-name"); got != "laptop-01" {
		t.Fatalf("enrolled host = %q, want the record's name", got)
	}

	// Not enrolled with this deployment: the OS name stands.
	openHostStore = func(context.Context) (hostlease.Store, error) { return hostlease.NewMemoryStore(), nil }
	if got := recordingHost(d, nil, "os-name"); got != "os-name" {
		t.Fatalf("unenrolled host = %q, want the OS name", got)
	}

	// A managed host's record: the OS name stands, as with no record.
	managed := hostlease.NewMemoryStore()
	if err := managed.Save(hostlease.HostRecord{Deployment: d.String(), Host: "server-01", Managed: true}); err != nil {
		t.Fatal(err)
	}
	openHostStore = func(context.Context) (hostlease.Store, error) { return managed, nil }
	if got := recordingHost(d, nil, "os-name"); got != "os-name" {
		t.Fatalf("managed host = %q, want the OS name", got)
	}
}

// A run that made a lease decision carries the host name the decision read,
// and the keychain is not read again for it; a decision for no enrolment
// carries the OS name.
func TestRecordingHostTakesTheNameFromTheLeaseDecision(t *testing.T) {
	d, err := nofireauth.ParseDeployment("https://my.nofire.ai")
	if err != nil {
		t.Fatal(err)
	}
	old := openHostStore
	t.Cleanup(func() { openHostStore = old })
	openHostStore = func(context.Context) (hostlease.Store, error) {
		t.Error("the keychain was read for a run whose lease decision named the host")
		return nil, errors.New("not here")
	}
	dec := &hostlease.Decision{Outcome: hostlease.Current, Deployment: d.String(), Host: "laptop-01"}
	if got := recordingHost(d, dec, "os-name"); got != "laptop-01" {
		t.Errorf("host = %q, want the decision's", got)
	}
	if got := recordingHost(d, &hostlease.Decision{Outcome: hostlease.NotEnrolled}, "os-name"); got != "os-name" {
		t.Errorf("not enrolled: host = %q, want the OS name", got)
	}
}

// A host that is not enrolled reports the name it would enroll under, in lower
// case: BRIG_HOST_NAME when it is set and valid, else the OS host name.
func TestUnenrolledHostIsTheEnrollNameInLowerCase(t *testing.T) {
	t.Setenv(hostlease.EnvHostName, "Booth-Laptop")
	if got := unenrolledHost(); got != "booth-laptop" {
		t.Errorf("unenrolledHost() = %q, want booth-laptop", got)
	}

	t.Setenv(hostlease.EnvHostName, "not a valid name")
	name, err := stdos.Hostname()
	if err != nil {
		t.Skip("no OS host name on this machine")
	}
	if got := unenrolledHost(); got != strings.ToLower(name) {
		t.Errorf("unenrolledHost() with an invalid BRIG_HOST_NAME = %q, want the OS name %q in lower case", got, name)
	}
}
