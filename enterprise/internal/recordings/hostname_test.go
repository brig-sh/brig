// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package recordings

import (
	"context"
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
	if got := recordingHost(d, "os-name"); got != "laptop-01" {
		t.Fatalf("enrolled host = %q, want the record's name", got)
	}

	// Not enrolled with this deployment: the OS name stands.
	openHostStore = func(context.Context) (hostlease.Store, error) { return hostlease.NewMemoryStore(), nil }
	if got := recordingHost(d, "os-name"); got != "os-name" {
		t.Fatalf("unenrolled host = %q, want the OS name", got)
	}
}
