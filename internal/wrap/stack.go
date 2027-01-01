package wrap

import (
	"context"
	"errors"
	"fmt"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/brig-sh/brig/internal/compose"
	"github.com/brig-sh/brig/internal/notice"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/stack"
)

// The compose stack of a Brigfile target: the services the project of the
// agent needs, each in a sandbox of its own.
//
// Everything here comes from the repository, so all of it is in the plan and
// under the approval. A service gets what the compose file says and nothing
// of yours: no guest home, no credential, no route to the broker, and of the
// project only the directories the file mounts, read-only.

// TargetStack is the stack of a target, as the caller resolved it.
type TargetStack struct {
	// File is the compose file, relative to the project root, and Doc its
	// bytes.
	File string
	Doc  []byte
	// Stack is the services in start order, and what of the file brig does
	// not do.
	compose.Stack
	// Policies open egress for the services, and Origins says where each came
	// from, at the same index. They hold egress rules alone.
	Policies []policy.Policy
	Origins  []string
}

// The size of a service whose file gives none. A database starts in it, and a
// file that needs more says so with mem_limit.
const (
	serviceMemMB = 1024
	serviceCPUs  = 1
)

// PlanStack is the stack as the plan shows it and the approval covers it.
type PlanStack struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	// Services are in start order.
	Services []PlanService `json:"services"`
	// Egress is what the services reach outside the stack.
	Egress   PlanEgress         `json:"egress"`
	Policies []PlanPolicyOrigin `json:"policies"`
	// NoEffect names what the file asks for and brig does not do.
	NoEffect []string `json:"noEffect"`
}

// PlanService is one service of the stack.
type PlanService struct {
	Name  string `json:"name"`
	Image string `json:"image"`
	// ImagePinned is as on PlanTarget.
	ImagePinned bool `json:"imagePinned"`
	// Command replaces the image's own. Omitted when the file gives none.
	Command []string `json:"command,omitempty"`
	// Env is names only: a value can be a password.
	Env []string `json:"env"`
	// Ports are the TCP ports the agent reaches.
	Ports  []int       `json:"ports"`
	Mounts []PlanMount `json:"mounts"`
	// Volumes are the guest directories that start empty and go away with
	// the service.
	Volumes []string   `json:"volumes"`
	Limits  PlanLimits `json:"limits"`
	// SHA256 covers all that brig takes from the file for the service, the
	// values of its variables and its health check included.
	SHA256 string `json:"sha256"`
}

// targetStack is the stack of this run, or nil.
func (c *Config) targetStack() *TargetStack {
	if c.target == nil {
		return nil
	}
	return c.target.Stack
}

// planStack is the PlanStack of this run, or nil when it has no stack.
func (c *Config) planStack() *PlanStack {
	ts := c.targetStack()
	if ts == nil {
		return nil
	}
	e := c.stackEgress()
	out := &PlanStack{File: ts.File, SHA256: sha256Hex(ts.Doc),
		Egress:   PlanEgress{Default: "deny", Allow: sortedRules(e.Allow), Deny: sortedRules(e.Deny)},
		Policies: []PlanPolicyOrigin{}, NoEffect: sortedCopy(ts.NoEffect)}
	if e.Default != "" {
		out.Egress.Default = string(e.Default)
	}
	applied := ts.Policies
	if c.egressSupplied {
		applied = nil
	}
	for i, p := range applied {
		out.Policies = append(out.Policies, PlanPolicyOrigin{Name: p.Metadata.Name, From: ts.Origins[i]})
	}
	for _, svc := range ts.Services {
		ps := PlanService{Name: svc.Name, Image: svc.Image, ImagePinned: strings.Contains(svc.Image, "@sha256:"),
			Command: svc.Command, Env: []string{}, Ports: append([]int{}, svc.Ports...), Mounts: []PlanMount{},
			Volumes: []string{}, Limits: serviceLimits(svc), SHA256: jsonSHA256(svc)}
		for _, v := range svc.Env {
			ps.Env = append(ps.Env, v.Name)
		}
		for _, m := range svc.Mounts {
			if m.Volume {
				ps.Volumes = append(ps.Volumes, m.Target)
				continue
			}
			ps.Mounts = append(ps.Mounts, PlanMount{Host: c.mountSource(m), Guest: m.Target, Mode: "read-only"})
		}
		out.Services = append(out.Services, ps)
	}
	return out
}

func serviceLimits(svc compose.Service) PlanLimits {
	l := PlanLimits{Mem: serviceMemMB, CPUs: serviceCPUs}
	if svc.MemMB > 0 {
		l.Mem = svc.MemMB
	}
	if svc.CPUs > 0 {
		l.CPUs = svc.CPUs
	}
	return l
}

// stackEgress is what the services may reach. The zero value is nothing.
//
// Under a supplied set that owns the egress of the run it is nothing. The
// agent can reach out through a service that can, so a policy of the
// Brigfile's would be a way past the set on the word of the repository, as
// its routes would be. See supplied.go.
func (c *Config) stackEgress() policy.Egress {
	if c.egressSupplied {
		return policy.Egress{}
	}
	return policy.Merge(c.targetStack().Policies)
}

func (c *Config) mountSource(m compose.Mount) string {
	return filepath.Join(c.target.Root, filepath.FromSlash(m.Source))
}

// stackSpec is the stack as internal/stack starts it, without its mounts.
func (c *Config) stackSpec() stack.Stack {
	s := stack.Stack{Name: c.VMName, Hypervisor: c.hypervisor(), Egress: runtimeEgress(c.stackEgress()),
		Notice: c.runtimeNotice()}
	for _, svc := range c.targetStack().Services {
		s.Services = append(s.Services, stack.Service{Service: svc, Run: runtime.RunSpec{Image: svc.Image,
			Pull: c.Pull, Mem: serviceMemMB, CPUs: serviceCPUs, Progress: c.runtimeOutput(), Notice: c.runtimeNotice()}})
	}
	return s
}

// stackRefusal is why this run's stack cannot start, or nil. It starts and
// writes nothing, so the plan asks it too.
func (c *Config) stackRefusal() error {
	if c.targetStack() == nil {
		return nil
	}
	if err := stack.Support(c.Runtime, c.stackSpec()); err != nil {
		return err
	}
	mounts, err := c.openMounts()
	mounts.close()
	return err
}

// serviceMountSubject words the refusals of a directory a service mounts.
var serviceMountSubject = pathSubject{
	what: "a mount of a service",
	leafWhy: "the agent can write in the project, so brig will not hand a service a directory " +
		"reached through a link",
	pathWhy: "the service would be handed a directory other than the one the compose file names",
	remedy:  "Name the real directory in the compose file",
}

// heldMounts are the open source directories of the stack's mounts, by path.
type heldMounts map[string]*heldDir

func (h heldMounts) close() {
	for _, d := range h {
		_ = d.Close()
	}
}

// openMounts opens the source of every mount and holds it. The sources are in
// the project, which the sandbox can write, so each is walked to as the
// project itself is. See projectSubject.
func (c *Config) openMounts() (heldMounts, error) {
	held := heldMounts{}
	for _, svc := range c.targetStack().Services {
		for _, m := range svc.Mounts {
			dir := c.mountSource(m)
			if m.Volume || held[dir] != nil {
				continue
			}
			// The compose reader refuses a path that leaves the project. Asked
			// again where it is opened.
			if !filepath.IsLocal(filepath.FromSlash(m.Source)) {
				return held, fmt.Errorf("service %s mounts %s, which is not inside the project", svc.Name, m.Source)
			}
			if err := c.checkMountKind(svc.Name, m); err != nil {
				return held, err
			}
			d, err := openHeldDir(dir, serviceMountSubject)
			if err != nil {
				return held, fmt.Errorf("service %s: %w", svc.Name, err)
			}
			held[dir] = d
		}
	}
	return held, nil
}

// checkMountKind refuses a source that is not there, which compose would
// create, and one that is a file, which hull does not share. A link is left to
// the walk, which says where it leads.
func (c *Config) checkMountKind(service string, m compose.Mount) error {
	root, err := openHeldDir(c.target.Root, projectSubject)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	info, err := root.root.Stat(filepath.FromSlash(m.Source))
	switch {
	case err != nil:
		if _, lerr := root.root.Lstat(filepath.FromSlash(m.Source)); lerr == nil {
			return nil
		}
		return fmt.Errorf("service %s mounts %s, which brig cannot find in the project: %w", service, m.Source, err)
	case !info.IsDir():
		return fmt.Errorf("service %s mounts the file %s, and brig mounts only directories. Put the file in a "+
			"directory of its own, and mount that at %s", service, m.Source, filepath.Dir(m.Target))
	}
	return nil
}

// startStack starts the services of this run that are not running, waits for
// them, and keeps the way to them for the sandbox's network. It does nothing
// for a run with no stack, or the second time.
//
// The caller has refused what the runtime cannot do, and has the run's
// approval.
func (c *Config) startStack() error {
	if c.targetStack() == nil || c.stackUp != nil {
		return nil
	}
	s := c.stackSpec()
	s.Assets = c.serviceAssets
	mounts, err := c.openMounts()
	defer mounts.close()
	if err != nil {
		return err
	}
	for i, svc := range c.targetStack().Services {
		var dirs []*heldDir
		for _, m := range svc.Mounts {
			if m.Volume {
				continue
			}
			held := mounts[c.mountSource(m)]
			dirs = append(dirs, held)
			s.Services[i].Run.Shares = append(s.Services[i].Run.Shares,
				runtime.Share{Host: held.dir, Guest: m.Target, ReadOnly: true})
		}
		// Asked right before the service boots, not here. An agent that is
		// already up can write in the project while this run waits for
		// another service.
		s.Services[i].Recheck = func() error {
			for _, held := range dirs {
				if err := held.verifyStillOurs(); err != nil {
					return err
				}
			}
			return nil
		}
	}
	base := c.ctx
	if base == nil {
		base = context.Background()
	}
	// Ctrl-C here ends the start and not brig, so what was started is stopped
	// again rather than left running with nothing that names it.
	ctx, stop := signal.NotifyContext(base, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	end := c.phase("starting the services of the stack")
	up, err := stack.Start(ctx, c.Runtime, s)
	end()
	if err != nil {
		if errors.Is(err, context.Canceled) && c.ended() == nil {
			return fmt.Errorf("interrupted while the stack was starting: %w", err)
		}
		return fmt.Errorf("could not start the stack of %s: %w", c.subject(), err)
	}
	c.stackUp = up
	return nil
}

// dropFreshStack stops the services again when this run started all of them
// and its sandbox did not boot: nothing else would. Their addresses go back
// too, since a session that never booted is one no rm finds.
func (c *Config) dropFreshStack() {
	if c.stackUp == nil || !c.stackUp.Fresh {
		return
	}
	// Another brig booted the sandbox while this one tried to. Its agent uses
	// the services, and they stop with that session.
	if up, err := c.Runtime.Running(c.VMName); err == nil && up {
		return
	}
	c.stackUp = nil
	if err := stack.Remove(c.Runtime, c.VMName); err != nil {
		c.warnf("%s", notice.Newf("could not stop the services of the stack: %v", err).
			Note("`%s` removes them", c.target.RmCommand))
	}
}

// serviceAssets is the kernel and the initrd a service boots, checked as the
// sandbox's own are. The image of a service is somebody else's, so it never
// boots a kernel it carries, whatever the profile says of the sandbox.
func (c *Config) serviceAssets() (runtime.BootAssets, error) {
	if c.bootAssets != nil {
		return *c.bootAssets, nil
	}
	return c.findBootAssets()
}

// findBootAssets verifies the boot bundle, finds its files and compares the
// two.
func (c *Config) findBootAssets() (runtime.BootAssets, error) {
	if err := c.verifyBootAssets(); err != nil {
		return runtime.BootAssets{}, &VerifyRefusedError{Err: err}
	}
	// The kernel and initrd are found, and fetched when missing, before the
	// summary. Inside Run the fetch came after it, and the summary spoke for
	// files not yet on disk.
	assets, err := c.resolveBootAssets()
	if err != nil {
		return runtime.BootAssets{}, fmt.Errorf("could not start the sandbox: %w", err)
	}
	// The files just resolved are the ones the runtime boots, so they are
	// the ones compared with the bundle whose signature verified above.
	if err := c.checkBootDigests(assets); err != nil {
		return runtime.BootAssets{}, &VerifyRefusedError{Err: err}
	}
	c.bootAssets = &assets
	return assets, nil
}

// bootsBundle reports whether this run boots the kernel of the boot bundle:
// its sandbox does, or a service of its stack.
func (c *Config) bootsBundle() bool { return c.Profile.GenericBoot || c.targetStack() != nil }

// StopStack stops the services of the session's stack, and what they wrote
// goes with them. It is for a sandbox that is down, and does nothing for a
// session with no stack.
func (c *Config) StopStack() error {
	if !IsProjectSandbox(c.VMName) {
		return nil
	}
	return stack.Stop(c.Runtime, c.VMName)
}

// RemoveStack is StopStack for a session that is not coming back.
func (c *Config) RemoveStack() error {
	if !IsProjectSandbox(c.VMName) {
		return nil
	}
	return stack.Remove(c.Runtime, c.VMName)
}

// stackRows are the STACK rows of the plan.
func stackRows(s *PlanStack) []envelopeRow {
	if s == nil {
		return nil
	}
	lines := []string{fmt.Sprintf("%s, %d service(s), each in a sandbox of its own", s.File, len(s.Services))}
	tags := false
	for _, svc := range s.Services {
		tags = tags || !svc.ImagePinned
		pinned := "not pinned by digest"
		if svc.ImagePinned {
			pinned = "pinned by digest"
		}
		lines = append(lines, fmt.Sprintf("service %s: %s (%s), %d MB, %d vCPUs", svc.Name, printable(svc.Image), pinned,
			svc.Limits.Mem, svc.Limits.CPUs))
		ports := make([]string, len(svc.Ports))
		for i, p := range svc.Ports {
			ports[i] = svc.Name + ":" + strconv.Itoa(p)
		}
		if len(ports) == 0 {
			lines = append(lines, "  the agent does not reach it")
		} else {
			lines = append(lines, "  the agent reaches "+strings.Join(ports, ", "))
		}
		if svc.Command != nil {
			lines = append(lines, "  command "+argsWords(svc.Command))
		}
		if len(svc.Env) > 0 {
			lines = append(lines, "  variables "+strings.Join(svc.Env, ", "))
		}
		for _, m := range svc.Mounts {
			lines = append(lines, fmt.Sprintf("  mounts %s (%s, at %s)", printable(m.Host), m.Mode, printable(m.Guest)))
		}
		for _, v := range svc.Volumes {
			lines = append(lines, "  "+printable(v)+" is a volume, and its data goes when the service stops")
		}
	}
	lines = append(lines, "egress of the services: default "+s.Egress.Default)
	for _, r := range s.Egress.Allow {
		lines = append(lines, "  allow "+ruleText(r))
	}
	for _, r := range s.Egress.Deny {
		lines = append(lines, "  deny "+ruleText(r))
	}
	for _, p := range s.Policies {
		lines = append(lines, "  policy "+p.Name+", from "+p.From)
	}
	if len(s.Egress.Allow) > 0 || s.Egress.Default != "deny" {
		lines = append(lines, "  the agent can reach what the services reach, by asking one of them")
	}
	for _, n := range s.NoEffect {
		lines = append(lines, "no effect: "+printable(n))
	}
	lines = append(lines, "brig does not check who made the image of a service")
	if tags {
		lines = append(lines, "an image named by a tag can change after you approve")
	}
	rows := make([]envelopeRow, len(lines))
	for i, line := range lines {
		rows[i] = envelopeRow{labelOnce(i, "STACK"), line}
	}
	return rows
}

// stackChanges names each part of the stack that differs between two
// approvals.
func stackChanges(was, now *PlanStack, add func(format string, a ...any)) {
	switch {
	case was == nil && now == nil:
		return
	case was == nil:
		add("the stack of %s is new", now.File)
		return
	case now == nil:
		add("the stack of %s is gone", was.File)
		return
	}
	diffKeyed(was.Services, now.Services, func(s PlanService) string { return "service " + s.Name },
		func(s PlanService) string { return jsonSHA256(s) },
		func(k string) { add("%s is new", k) }, func(k string) { add("%s is gone", k) },
		func(k string, a, b PlanService) {
			said := false
			say := func(changed bool, format string, args ...any) {
				if changed {
					add(k+" "+format, args...)
					said = true
				}
			}
			say(a.Image != b.Image, "runs the image %s, and ran %s", printable(b.Image), printable(a.Image))
			say(!slices.Equal(a.Command, b.Command), "runs the command %s, and ran %s", argsWords(b.Command), argsWords(a.Command))
			say(!slices.Equal(a.Ports, b.Ports), "is reached on the ports %v, and was on %v", b.Ports, a.Ports)
			say(!slices.Equal(a.Mounts, b.Mounts), "changed the directories of the project it mounts")
			say(a.Limits != b.Limits, "changed its size")
			say(!said, "changed its variables, its volumes, its health check or its order")
		})
	if jsonSHA256(was.Egress) != jsonSHA256(now.Egress) {
		add("the egress rules of the services")
	}
	names := func(s *PlanStack) (out []string) {
		for _, svc := range s.Services {
			out = append(out, svc.Name)
		}
		return out
	}
	a, b := names(was), names(now)
	if !slices.Equal(a, b) && slices.Equal(sortedCopy(a), sortedCopy(b)) {
		add("the order the services start in")
	}
}
