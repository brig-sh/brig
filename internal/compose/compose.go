// Package compose reads the part of a compose file that brig can run: a set
// of images, each with a command, variables, ports, mounts and an order to
// start in.
//
// A compose file comes from the repository, and the agent in the sandbox can
// edit it, so this package reads it as untrusted input. It does no I/O. It
// never reads the host's environment or a .env file, because a file that
// could name a host variable could send its value to a service: a ${VAR} is
// filled from the values the caller passes, or from its own default.
//
// The subset is strict. A key brig acts on is read, a key that changes
// nothing about how a service answers is reported in Stack.NoEffect, and any
// other key is refused by name. A service that lost its entrypoint or its
// secrets without a word would fail later, for a reason the file does not
// show. Only the services a stack selects are checked, so a file may hold a
// service brig cannot run as long as the stack leaves it out.
package compose

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// MaxFileSize bounds a compose file, for the reason brigfile.MaxFileSize
// bounds a Brigfile.
const MaxFileSize = 1 << 20

// File is a compose file whose YAML was read and whose services were not yet
// checked.
type File struct {
	services map[string]node
	volumes  map[string]node
}

// Options is what a caller chooses about a stack.
type Options struct {
	// Services are the services to run. What they depend on is added. Empty
	// selects every service that has no profiles.
	Services []string
	// Env is the only source of a ${VAR} besides its default.
	Env map[string]string
	// Dir is the directory of the compose file, relative to the project root
	// and separated by /. Empty is the root. A relative mount starts there.
	Dir string
}

// Stack is the services a caller asked for, checked.
type Stack struct {
	// Services are in start order: each one after those it depends on.
	Services []Service
	// NoEffect names what the file asks for and brig does not do, in a form
	// to print, such as "services.db.restart".
	NoEffect []string
}

// Service is one service to run.
type Service struct {
	// Name is one lower-case DNS label. The other services and the agent
	// reach the service by it.
	Name string
	// Image is an image reference, not resolved.
	Image string
	// Command replaces the image's command and keeps its entrypoint. Nil
	// keeps the image's command. Empty and not nil clears it.
	Command []string
	// Env is sorted by name. A value may hold a newline.
	Env []Var
	// Ports are the TCP ports the file declares, under ports or expose, in
	// ascending order.
	Ports []int
	// DependsOn is sorted by name.
	DependsOn []Dependency
	// Health is nil when the file gives no check or turns it off.
	Health *Health
	// Mounts are in the order the file gives them.
	Mounts []Mount
	// MemMB is the memory in MB, rounded up. Zero when the file sets none.
	MemMB int
	// CPUs is a whole number of CPUs, rounded up: a VM has no part of one.
	// Zero when the file sets none.
	CPUs int
}

// Var is one environment variable of a service.
type Var struct{ Name, Value string }

// Dependency is a service that must be up before another one starts.
type Dependency struct {
	Service string
	// Healthy waits for the check of the service to pass, not only for the
	// service to start.
	Healthy bool
}

// Health is how to tell that a service is ready.
type Health struct {
	// Test is an argument list to run in the guest.
	Test []string
	// Shell says that Test is one string for the guest's /bin/sh -c.
	Shell         bool
	Interval      time.Duration
	Timeout       time.Duration
	StartPeriod   time.Duration
	StartInterval time.Duration
	Retries       int
}

// Mount is one directory or file of a service.
type Mount struct {
	// Source is a path below the project root, separated by /. It is a
	// spelling and nothing more: a link on the way may still lead out, so it
	// is to be opened through an os.Root. Empty for a volume.
	Source string
	// Volume says that this is a volume. It starts empty and goes away with
	// the service.
	Volume bool
	// Target is an absolute path in the guest.
	Target string
}

// topLevel says which keys of the file itself are read. Networks, configs and
// secrets do something only for a service that names them, and that service is
// checked on its own.
var topLevel = map[string]bool{
	"services": true, "volumes": true,
	"version": true, "name": true, "networks": true, "configs": true, "secrets": true,
}

// Parse reads the YAML of a compose file. It refuses a second document, a key
// given twice, and a top-level key it does not know. It does not check the
// services: see Select.
func Parse(blob []byte) (*File, error) {
	if len(blob) > MaxFileSize {
		return nil, fmt.Errorf("the compose file is %d bytes, more than the %d MiB limit", len(blob), MaxFileSize>>20)
	}
	root, err := parseYAML(blob)
	if err != nil {
		return nil, escaped(err)
	}
	if root.kind != mapKind {
		return nil, errors.New("the compose file is not a mapping with a services key")
	}
	for _, k := range sortedKeys(root.fields) {
		switch {
		case topLevel[k] || strings.HasPrefix(k, "x-"):
		case k == "include":
			return nil, errors.New("include: brig reads one compose file and follows no include")
		default:
			return nil, fmt.Errorf("%q is not a top-level key brig knows", k)
		}
	}
	f := &File{services: root.fields["services"].fields, volumes: root.fields["volumes"].fields}
	if root.fields["services"].kind != mapKind || len(f.services) == 0 {
		return nil, errors.New("services: at least one service is required")
	}
	if v := root.fields["volumes"]; v.kind != mapKind && v.kind != nullKind {
		return nil, errors.New("volumes: must be a mapping")
	}
	return f, nil
}

// Select checks the services opts asks for, and those they depend on, and
// returns them in start order.
func (f *File) Select(opts Options) (Stack, error) {
	names := slices.Clone(opts.Services)
	if len(names) == 0 {
		for _, name := range sortedKeys(f.services) {
			if p := f.services[name].fields["profiles"]; p.kind == nullKind || p.kind == listKind && len(p.list) == 0 {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			return Stack{}, errors.New("every service has profiles, so none runs unless the stack names it under services")
		}
	}
	sort.Strings(names)
	w := walk{file: f, opts: opts, done: map[string]Service{}}
	for _, name := range names {
		if err := w.visit(name, ""); err != nil {
			return Stack{}, err
		}
	}
	if err := w.checkTogether(); err != nil {
		return Stack{}, err
	}
	return w.stack, nil
}

// maxServices bounds a stack. Each service is a VM with an address on the
// stack's network, which has room for 29.
const maxServices = 24

// walk visits services depth first, so that each lands after what it depends
// on.
type walk struct {
	file  *File
	opts  Options
	path  []string
	done  map[string]Service
	stack Stack
	// volumes is which service mounts each named volume.
	volumes map[string]string
}

func (w *walk) visit(name, neededBy string) error {
	if _, ok := w.done[name]; ok {
		return nil
	}
	if i := slices.Index(w.path, name); i >= 0 {
		return fmt.Errorf("services depend on each other in a circle: %s", strings.Join(append(w.path[i:], name), " -> "))
	}
	n, ok := w.file.services[name]
	switch {
	case !ok && neededBy != "":
		return fmt.Errorf("services.%s.depends_on: the file has no service %q", neededBy, name)
	case !ok:
		return fmt.Errorf("the compose file has no service %q; it has %q", name, sortedKeys(w.file.services))
	}
	if err := checkServiceName(name); err != nil {
		return err
	}
	if len(w.done)+len(w.path) >= maxServices {
		return fmt.Errorf("the stack has more than %d services, and each one is a VM; name fewer under services", maxServices)
	}
	r := reader{env: w.opts.Env, dir: w.opts.Dir, volumes: w.file.volumes}
	svc, err := r.service(name, n)
	if err != nil {
		return err
	}
	w.path = append(w.path, name)
	for _, d := range svc.DependsOn {
		if err := w.visit(d.Service, name); err != nil {
			return err
		}
	}
	w.path = w.path[:len(w.path)-1]
	for _, v := range r.named {
		if w.volumes == nil {
			w.volumes = map[string]string{}
		}
		if other, taken := w.volumes[v]; taken {
			return fmt.Errorf("services.%s.volumes: volume %q is also mounted by %q; each service runs in a VM of its own, "+
				"and brig shares no volume between two", name, v, other)
		}
		w.volumes[v] = name
	}
	w.done[name] = svc
	w.stack.Services = append(w.stack.Services, svc)
	w.stack.NoEffect = append(w.stack.NoEffect, r.noEffect...)
	return nil
}

// checkTogether holds the services to what only the whole set shows.
func (w *walk) checkTogether() error {
	for _, s := range w.stack.Services {
		for _, d := range s.DependsOn {
			if d.Healthy && w.done[d.Service].Health == nil {
				return fmt.Errorf("services.%s.depends_on: waits for %q to be healthy, and %q has no healthcheck in the file",
					s.Name, d.Service, d.Service)
			}
		}
	}
	return nil
}

var serviceName = regexp.MustCompile(`^[a-z]([a-z0-9_-]{0,61}[a-z0-9])?$`)

// checkServiceName refuses a name that is not one plain label.
//
// The name becomes a DNS name in the agent's sandbox, and the file is the
// repository's. A name with a dot, such as api.example.com, would answer for
// a real host there. One that starts with a digit can be read as an address:
// a resolver takes 0x7f for one.
func checkServiceName(name string) error {
	if !serviceName.MatchString(name) || name == "localhost" {
		return fmt.Errorf("services: %q cannot be a host name in the stack; use a lower-case letter, then letters, "+
			"digits, - and _, at most 63 in all, and not localhost", name)
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
