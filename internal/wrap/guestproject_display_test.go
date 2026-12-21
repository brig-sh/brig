package wrap

import (
	"bytes"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
)

const guestProjectRow = "PROJECT      /work (in the sandbox's root filesystem, no host directory; deleted when the sandbox stops)"

// The row says where the agent starts and that no host directory is behind
// it. Not "guest disk": the root filesystem can be a runtime's virtio-fs
// share of its own.
func TestEnvelopeNamesAGuestProject(t *testing.T) {
	c := envelopeConfig()
	c.ProjectOnGuest, c.GuestProject = true, "/work"

	out := &bytes.Buffer{}
	c.renderEnvelope(out, creds.Set{})

	if !strings.Contains(out.String(), guestProjectRow) {
		t.Errorf("the block does not carry %q:\n%s", guestProjectRow, out.String())
	}
}

func TestPlanShowsAGuestProjectInTheSandbox(t *testing.T) {
	c := bindingConfig(t, "")
	c.ProjectOnGuest, c.GuestProject = true, "/work"

	d := c.Plan()

	if d.Project == nil || d.Project.Host != "" || d.Project.Guest != "/work" || d.Project.Mode != "read-write" {
		t.Fatalf("project = %+v, want /work in the sandbox with no host", d.Project)
	}
	var rows []string
	for _, r := range c.planRows(d) {
		rows = append(rows, r.label+" "+r.value)
	}
	want := "PROJECT /work (in the sandbox's root filesystem, no host directory; deleted when the sandbox stops)"
	if !strings.Contains(strings.Join(rows, "\n"), want) {
		t.Errorf("the plan does not carry %q:\n%s", want, strings.Join(rows, "\n"))
	}
}

// The approval lists the host directories the guest reaches. A switch from
// the repository to projectDir: none takes the repository off that list, so
// the approval asks again, and /work, which is no host directory, is not
// added to it.
func TestApprovalOfAGuestProjectDropsTheRepository(t *testing.T) {
	c := approvalConfig(t)
	c.Project, c.ProjectReal, c.GuestProject = "/src/a", "/src/a", "/work/a"
	before := subjectOf(t, c)

	c.Project, c.ProjectReal = "", ""
	c.ProjectOnGuest, c.GuestProject = true, "/work"
	after := subjectOf(t, c)

	if jsonSHA256(before.Mounts) == jsonSHA256(after.Mounts) {
		t.Error("switching to projectDir: none left the approved mounts unchanged")
	}
	for _, m := range after.Mounts {
		if m.Host == "/src/a" || strings.HasPrefix(m.Guest, "/work") {
			t.Errorf("the approval of a guest project lists %+v", m)
		}
	}
}

func TestInfoJSONNamesAGuestProject(t *testing.T) {
	c := bindingConfig(t, "")
	c.Runtime = nil
	c.ProjectOnGuest, c.GuestProject = true, "/work"

	d := c.InfoData(creds.Set{})

	if d.Project == nil || d.Project.Host != "" || d.Project.Guest != "/work" {
		t.Errorf("project = %+v, want /work with no host", d.Project)
	}
}

// The temporary-home notice of a target with projectDir: none names
// no host project, since there is none, and says /work goes with the
// sandbox.
func TestTheTemporaryHomeNoticeOfAGuestTargetNamesNoProject(t *testing.T) {
	digestHost(t)
	c := approvalConfig(t)
	c.target.RmCommand = "brig rm --target fetch"
	c.Project, c.ProjectOnGuest, c.GuestProject = "", true, "/work"
	var said strings.Builder
	c.Err = &said
	c.ephemeralNotice()
	got := said.String()
	if strings.Contains(got, "is shared with it") || !strings.Contains(got, "/work") {
		t.Errorf("the notice says:\n%s", got)
	}
}
