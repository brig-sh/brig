package wrap

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"

	"github.com/brig-sh/brig/internal/runtime"
)

// The instance of a sandbox: a random ID that each boot gets and the boot
// record keeps. A sandbox name repeats, since a session that is removed and
// started again has the same one, and so does a sandbox brig restarted. The ID
// does not, so a command that names it acts on the boot it means or on none.
//
// It keeps apart commands that cooperate. It is no security boundary: anything
// that runs as the user can rewrite the record, and the runtime's own command
// line replaces a sandbox without it.

// instanceRE is an instance ID as newInstance makes it.
var instanceRE = regexp.MustCompile(`^[0-9a-f]{16}$`)

func newInstance() string {
	var b [8]byte
	_, _ = rand.Read(b[:]) // never fails; see crypto/rand
	return hex.EncodeToString(b[:])
}

// ValidInstance reports whether id has the form of an instance ID. An empty
// one does not: a script whose variable is not set must not turn into a
// command with no condition.
func ValidInstance(id string) bool { return instanceRE.MatchString(id) }

// NoSandboxError is a line that names an instance of a sandbox that is not
// there. The caller maps it to the class of a name that resolves to nothing.
type NoSandboxError struct{ Err error }

func (e *NoSandboxError) Error() string { return e.Err.Error() }
func (e *NoSandboxError) Unwrap() error { return e.Err }

// BootedInstance is the instance this command booted or found, and "" when it
// did neither or the boot has no record.
func (c *Config) BootedInstance() string { return c.instance }

// NoteInstance reads the instance that is recorded now, for a command that
// reaches a running sandbox without EnsureRunning.
func (c *Config) NoteInstance() { c.instance = BootRecords()[c.VMName].Instance }

// CheckInstance refuses unless the sandbox is the boot that Instance names, and
// does nothing when Instance is empty.
//
// It asks under the shared lock. While a run boots the sandbox again, the old
// record stands beside the new guest until the runtime returns, and a look
// without the lock would take the one for the other.
func (c *Config) CheckInstance() error {
	if c.Instance == "" {
		return nil
	}
	l, err := c.lockSandbox(true, nil)
	if err != nil {
		return err
	}
	defer l.unlock()
	return c.instanceRefusal()
}

// CheckInstanceUp is CheckInstance for a command that runs something in the
// sandbox: that boot also has to be running, since a start makes another.
func (c *Config) CheckInstanceUp() error {
	if c.Instance == "" {
		return nil
	}
	l, err := c.lockSandbox(true, nil)
	if err != nil {
		return err
	}
	defer l.unlock()
	return c.instanceUp()
}

// instanceUp is CheckInstanceUp for a caller that holds the lock. A runtime
// that cannot say whether the sandbox runs is EnsureRunning's to refuse.
func (c *Config) instanceUp() error {
	if c.Instance == "" {
		return nil
	}
	if err := c.instanceRefusal(); err != nil {
		return err
	}
	if running, err := c.Runtime.Running(c.VMName); err == nil && !running {
		return c.notStarted("the sandbox is not running")
	}
	return nil
}

// instanceRefusal is CheckInstance for a caller that holds the lock.
func (c *Config) instanceRefusal() error {
	if c.Instance == "" {
		return nil
	}
	now := BootRecords()[c.VMName].Instance
	switch {
	case now == c.Instance:
		return nil
	case now != "":
		return &PreconditionError{fmt.Errorf("the sandbox %s is not instance %s: it was started again since, "+
			"as instance %s", c.VMName, c.Instance, now)}
	}
	if err := c.absent(); err != nil {
		return err
	}
	return &PreconditionError{fmt.Errorf("brig cannot tell whether the sandbox %s is instance %s: it has no "+
		"record of the boot, as when an older brig made it", c.VMName, c.Instance)}
}

// dropInstance takes the instance out of the record of the boot before this
// one, and keeps the rest of the record. recordBoot only warns when it cannot
// write the new record. The old one would then stand beside the new sandbox,
// and a line that names the old instance would act on it. So a run that cannot
// take the old instance out does not boot. The caller holds the lock.
func (c *Config) dropInstance() error {
	if BootRecords()[c.VMName].Instance == "" {
		return nil
	}
	err := updateBoots(func(all map[string]BootRecord) bool {
		rec, ok := all[c.VMName]
		if !ok || rec.Instance == "" {
			return false
		}
		rec.Instance = ""
		all[c.VMName] = rec
		return true
	})
	if err != nil {
		return fmt.Errorf("could not start the sandbox %s: brig could not clear the instance ID of the boot before, "+
			"and --instance would take the new sandbox for that one: %w", c.VMName, err)
	}
	return nil
}

// absent is a NoSandboxError when the runtime says that it has no sandbox of
// this name, and nil when it has one or cannot say.
func (c *Config) absent() error {
	if running, err := c.Runtime.Running(c.VMName); err != nil || running {
		return nil
	}
	if ex, ok := c.Runtime.(runtime.Exister); ok {
		if held, err := ex.Exists(c.VMName); err != nil || held {
			return nil
		}
	}
	return &NoSandboxError{fmt.Errorf("there is no instance %s: the runtime has no sandbox %s",
		c.Instance, c.VMName)}
}

// notStarted refuses to boot or restart the sandbox of a line that names an
// instance, since either gives it another, and is nil for any other line.
func (c *Config) notStarted(why string) error {
	if c.Instance == "" {
		return nil
	}
	if err := c.absent(); err != nil {
		return err
	}
	return &PreconditionError{fmt.Errorf("%s, and a start would give the sandbox %s another "+
		"instance than %s, so nothing was done", why, c.VMName, c.Instance)}
}
