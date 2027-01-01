package exitcode

import (
	"errors"
	"fmt"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// One error of each class maps to its own number, and anything unclassified
// falls to Failure. The point is the table and the behaviour cannot drift: this
// is the only producer of these codes for brigd, and internal/cli/exit.go is the
// other for the CLI.
func TestOfClassifiesEachErrorClass(t *testing.T) {
	// A cause wrapped one layer down, to prove Of reads the class through a wrap
	// rather than off the top-level message.
	wrapped := func(err error) error { return fmt.Errorf("while doing the thing: %w", err) }

	cases := []struct {
		name string
		err  error
		want int
	}{
		{"nil is success", nil, OK},
		{"an unclassified error is a general failure", errors.New("something broke"), Failure},
		{"a usage error", &UsageError{Err: errors.New("unknown op")}, Usage},
		{"a not-found error", &NotFoundError{Err: errors.New("no such profile")}, NotFound},
		{"a missing runtime", runtime.ErrNoRuntime, Runtime},
		{"a broken runtime", runtime.ErrBadRuntime, Runtime},
		{"a hull older than brig needs", &runtime.HullTooOldError{Bin: "/opt/homebrew/bin/hull", Have: "0.2.0"}, Runtime},
		// Reached inside the boot-asset checks, whose refusals are Verify. The
		// hull is what has to change, so it is Runtime all the same (#791).
		{"a hull that boots another bundle, inside a verify refusal",
			&wrap.VerifyRefusedError{Err: &runtime.HullBundleError{Bin: "/opt/homebrew/bin/hull"}}, Runtime},
		{"a refused verification", &wrap.VerifyRefusedError{Err: errors.New("bad signature")}, Verify},
		{"a credential failure", &creds.MissingSecretsError{}, Credentials},
		{"a run path that cannot enforce a property", capabilityRefusal(runtime.CannotEnforce), 7},
		{"a run path whose answer is unknown", capabilityRefusal(runtime.Unknown), 7},
		// The class is the type's on any run path, hull's too.
		{"a hull run path that cannot enforce a property", hullCapabilityRefusal(runtime.CannotEnforce), 7},
		{"a hull run path whose answer is unknown", hullCapabilityRefusal(runtime.Unknown), 7},
		{"a target run with no approval", &wrap.ApprovalRequiredError{Err: errors.New("approve it")}, Approval},
		{"an instance of a sandbox that is gone", &wrap.NoSandboxError{Err: errors.New("gone")}, NotFound},
		{"a session that is not as required", &wrap.PreconditionError{Err: errors.New("it exists")}, Condition},
		{"a wrapped approval refusal keeps its class",
			wrapped(&wrap.ApprovalRequiredError{Err: errors.New("approve it")}), Approval},
		{"a wrapped runtime failure keeps its class", wrapped(runtime.ErrBadRuntime), Runtime},
		{"a wrapped verify failure keeps its class",
			wrapped(&wrap.VerifyRefusedError{Err: errors.New("mismatch")}), Verify},
		{"a wrapped capability refusal keeps its class", wrapped(capabilityRefusal(runtime.CannotEnforce)), 7},
		{"a wrapped hull capability refusal keeps its class", wrapped(hullCapabilityRefusal(runtime.CannotEnforce)), 7},
		// The class is the type. A message that reads like the refusal is not one.
		{"the refusal's words without its type", errors.New(capabilityRefusal(runtime.CannotEnforce).Error()), Failure},
		{"a hull refusal's words without its type", errors.New(hullCapabilityRefusal(runtime.CannotEnforce).Error()), Failure},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Of(c.err); got != c.want {
				t.Errorf("Of(%v) = %d, want %d", c.err, got, c.want)
			}
		})
	}
}

func capabilityRefusal(state runtime.Capability) error {
	return &runtime.CapabilityError{Property: runtime.EgressPolicy,
		Path: runtime.RunPath{Runtime: "other", Backend: "runc"}, State: state,
		Why: "the container network is not filtered", Remedy: "Detach the policy"}
}

func hullCapabilityRefusal(state runtime.Capability) error {
	return &runtime.CapabilityError{Property: runtime.EgressPolicy,
		Path: runtime.RunPath{Runtime: "hull", Backend: "vz"}, State: state,
		Why: "vmnet", Remedy: "Run it on hvi"}
}

// brigd classifies the same numbers brig does, and the two agree by
// construction, so the isolation refusal is pinned here as it is in cmd/brig.
func TestAnIsolationRefusalIsClass7(t *testing.T) {
	// The class is the type's, whatever the words name: a shim that shares
	// the host kernel, and the refusal wrap gives a run with no runtime in
	// hand, whose words name no runtime at all.
	for _, c := range []struct {
		name      string
		isolation runtime.Isolation
	}{
		{"a shim that shares the host kernel", runtime.Isolation{Boundary: runtime.BoundaryContainer,
			Detail: "a runtime brig cannot name, over runc", Setting: "BRIG_RUNTIME_BIN"}},
		{"no runtime in hand", runtime.Isolation{Boundary: runtime.BoundaryUnknown,
			Detail: "no runtime, so brig cannot tell what a sandbox here would stand on"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			refusal := runtime.RequireMicroVM(c.isolation)
			if got := Of(refusal); got != Capability {
				t.Errorf("Of(refusal) = %d, want %d", got, Capability)
			}
			if got := Of(fmt.Errorf("context: %w", refusal)); got != Capability {
				t.Errorf("a wrapped refusal is %d, want %d", got, Capability)
			}
			if got := Of(errors.New(refusal.Error())); got != Failure {
				t.Errorf("the refusal's words without its type are %d, want %d", got, Failure)
			}
		})
	}
}
