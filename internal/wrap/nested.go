package wrap

import (
	"fmt"
	goruntime "runtime"

	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
)

// The guest a nested run boots runs a runtime and a second guest inside it,
// so it gets at least this much unless the run names its own with a flag
// or a setting: a guest with the 4 GiB an agent gets leaves the inner one too
// little to boot.
const (
	nestedMinMem  = 6144
	nestedMinCPUs = 4
)

// nestedRequest decides whether a run asks for a nested sandbox, and returns
// what asked, in the words the NESTED row prints. It is the one place the
// request is read, so the run, `brig info` and `brig plan` agree on it.
//
// The profile's nested: true is the only thing that asks. A session label is
// a name: claude@nested is an ordinary session of claude, and a label that
// changed the backend, the image and the limits would make a ref mean two
// things. A profile that wants a nested run says so in one place, and every
// session of it is nested.
func nestedRequest(p profile.Profile) (on bool, source string) {
	if p.Nested {
		return true, "the profile's nested: true"
	}
	return false, ""
}

// nestedHypervisor picks the backend a nested run boots on, and returns the
// profile with it in its hypervisor field when that changes, so every
// reader of the backend -- the preflight, the ISOLATION row, the spec handed
// to the runtime -- reads the same one. note says why the backend is not the
// one the run asked for, or is "".
//
// The run's own backend is kept where it nests: hvi on Linux, hvi or vz on
// macOS. hvi on macOS nests only when the hvi on the host says so, which ask
// reports. A run that did not name hvi falls back to vz there. A run that
// named hvi, or a backend brig does not nest on, is refused: on Linux that
// is every monitor but hvi, cloud-hypervisor included.
// The refusal comes back beside the profile, for backendRefusal to return:
// `brig info` still answers.
func nestedHypervisor(p profile.Profile, env Env, rt runtime.Runtime, goos string,
	ask func() runtime.NestedHost) (q profile.Profile, backend, note string, refusal error) {
	name, v, set := env.getNamed("HYPERVISOR")
	explicit := set && v != ""
	hv := p.Hypervisor
	if explicit {
		hv = v
	}
	if !runtime.NestedOnMac(rt, goos) {
		monitor, ok := runtime.NestedLinuxMonitor(hv)
		switch {
		case ok:
		case explicit:
			refusal = fmt.Errorf("a nested sandbox on Linux boots on hvi only, and %s=%s asks for %s, "+
				"which %s. Unset %s to boot on hvi", name, v, monitor, nestedLinuxWhy(monitor), name)
		default:
			refusal = fmt.Errorf("profile %s declares hypervisor: %s, which %s. Set BRIG_HYPERVISOR=hvi "+
				"for this run, or hypervisor: hvi in the profile", p.Name, p.Hypervisor, nestedLinuxWhy(monitor))
		}
		return p, monitor, "", refusal
	}
	if hv == "" {
		hv = runtime.DefaultHypervisor(rt, p.IsGUI())
		if hv == "" {
			hv = "hvi"
			if p.IsGUI() {
				hv = runtime.NestedMacFallback
			}
		}
	}
	switch hv {
	case runtime.NestedMacFallback:
		return p, hv, "", nil
	case "hvi":
		h := ask()
		if h.OK {
			return p, hv, "", nil
		}
		if explicit {
			return p, hv, "", fmt.Errorf("a nested sandbox on hvi needs an hvi that can give the guest "+
				"virtualization of its own, and this one cannot: %s. Install an hvi with nested "+
				"virtualization, or set %s=vz", h.Detail, name)
		}
		p.Hypervisor = runtime.NestedMacFallback
		return p, runtime.NestedMacFallback, "on vz: this hvi cannot nest (" + h.Detail + ")", nil
	}
	only := "only hvi and vz can give a guest virtualization of its own on macOS"
	if explicit {
		refusal = fmt.Errorf("a nested sandbox boots on hvi or vz, and %s=%s asks for another backend: %s. "+
			"Unset %s, or set it to hvi or vz", name, v, only, name)
	} else {
		refusal = fmt.Errorf("profile %s declares hypervisor: %s: %s. Set BRIG_HYPERVISOR=hvi or vz for "+
			"this run, or hypervisor: hvi in the profile", p.Name, p.Hypervisor, only)
	}
	return p, hv, "", refusal
}

// nestedLinuxWhy says why a nested run on Linux cannot boot on monitor.
// cloud-hypervisor can be asked to nest, but brig does not ask it yet, so
// its refusal says so rather than that it cannot.
func nestedLinuxWhy(monitor string) string {
	if monitor == "cloud-hypervisor" {
		return "brig does not boot nested on Linux yet"
	}
	return "does not give a guest virtualization of its own on Linux"
}

// nestedImage is the image a nested run boots, and where it came from: --image,
// then BRIG_NESTED_IMAGE, then the profile's nestedImage, and only then what
// an ordinary run would boot. The nested image comes before BRIG_IMAGE so a
// shell that sets BRIG_IMAGE for its ordinary runs does not put a nested run
// on an image with no runtime inside it.
func nestedImage(flagImage string, env Env, p profile.Profile, base Origins) (image, origin string) {
	switch {
	case flagImage != "":
		return flagImage, "flag"
	case env.String("NESTED_IMAGE", "") != "":
		return env.String("NESTED_IMAGE", ""), "env " + env.SettingName("NESTED_IMAGE")
	case p.NestedImage != "":
		return p.NestedImage, base.Image + " nestedImage"
	case env.String("IMAGE", "") != "":
		return env.String("IMAGE", ""), "env " + env.SettingName("IMAGE")
	}
	return p.Image, base.Image
}

// nestedFloor raises have to floor, unless the value was named for this
// run: explicit says a flag or a setting chose it.
func nestedFloor(have, floor int, explicit bool) (int, bool) {
	if explicit || have >= floor {
		return have, false
	}
	return floor, true
}

// nestedHostRefusal is why this host cannot give a nested sandbox's guest
// virtualization of its own, or nil. A host brig cannot read proceeds, as
// preflightHypervisor does with a version it cannot parse.
func (c *Config) nestedHostRefusal() error {
	if !c.Nested || c.NestedHost == nil {
		return nil
	}
	h := c.NestedHost()
	if !h.Known || h.OK {
		return nil
	}
	return fmt.Errorf("a nested sandbox needs a host that gives a guest virtualization of its own: %s", h.Detail)
}

// nestedRefusal is what refuses a nested run before anything starts: a
// backend the run named that cannot nest, then a host that cannot.
func (c *Config) nestedRefusal() error {
	if !c.Nested {
		return nil
	}
	if c.nestedErr != nil {
		return c.nestedErr
	}
	return c.nestedHostRefusal()
}

// nestedLine is the NESTED row, or "" for a run that is not nested.
func (c *Config) nestedLine() string {
	if !c.Nested {
		return ""
	}
	line := fmt.Sprintf("yes, on %s with nested virtualization (from %s)", c.nestedBackend, c.NestedSource)
	if c.nestedNote != "" {
		line += "; " + c.nestedNote
	}
	return line
}

// InfoNested is a nested run as data: the backend it boots on, what asked
// for it, and why the backend is not the run's own when it is not. Absent
// from a run that is not nested.
type InfoNested struct {
	Backend string `json:"backend"`
	Source  string `json:"source"`
	Reason  string `json:"reason,omitempty"`
}

func (c *Config) infoNested() *InfoNested {
	if !c.Nested {
		return nil
	}
	return &InfoNested{Backend: c.nestedBackend, Source: c.NestedSource, Reason: c.nestedNote}
}

// nestedPolicyHypervisor is the hypervisor `brig policy check` asks about for
// p: the nested backend when the profile asks for a nested run, since a run
// of it boots there, and the usual setting-then-profile otherwise.
func nestedPolicyHypervisor(p profile.Profile, env Env, rt runtime.Runtime) string {
	if on, _ := nestedRequest(p); on {
		_, backend, _, _ := nestedHypervisor(p, env, rt, goruntime.GOOS, askHvi(rt))
		return backend
	}
	return env.String("HYPERVISOR", p.Hypervisor)
}

// askHvi asks the hvi hull boots on rt whether it can nest, for
// nestedHypervisor. It is called only when a nested run on macOS would boot
// on hvi.
func askHvi(rt runtime.Runtime) func() runtime.NestedHost {
	return func() runtime.NestedHost { return runtime.HviNests(rt) }
}

// nestedBootAssets is the directory a nested run boots its kernel and initrd
// from in place of BRIG_BOOT_ASSETS: on hull on Linux, for an image that
// boots brig's kernel, what find answers, and "" anywhere else. The macOS
// guest kernel already has KVM, and an image with its own kernel boots that.
func nestedBootAssets(genericBoot, linuxHull bool, find func() (string, error)) (string, error) {
	if !genericBoot || !linuxHull {
		return "", nil
	}
	return find()
}
