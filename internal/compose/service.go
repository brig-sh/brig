package compose

import (
	"errors"
	"fmt"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// noEffect are the service keys brig accepts and does nothing for. None of
// them changes what the service answers to the agent.
var noEffect = map[string]bool{
	"container_name": true, "restart": true, "labels": true, "logging": true,
	"networks": true, "hostname": true, "stop_grace_period": true,
}

// refusedKeys says more about a refusal that a reader is likely to meet.
// Every key that is neither read nor in noEffect is refused, listed here or
// not.
var refusedKeys = map[string]string{
	"build":        "brig runs an image and builds none; name an image, or leave this service out of the stack",
	"entrypoint":   "brig runs the entrypoint of the image",
	"env_file":     "list the variables under environment",
	"secrets":      "brig gives a service no secret",
	"privileged":   "each service has a VM of its own and no more than that",
	"network_mode": "a service joins the network of its stack and no other",
	"extends":      "brig reads one compose file; write the service out",
}

// reader checks one service.
type reader struct {
	env     map[string]string
	dir     string
	volumes map[string]node

	where    string
	noEffect []string
	// named are the named volumes the service mounts.
	named []string
}

func (r *reader) errorf(key, format string, a ...any) error {
	return fmt.Errorf("%s.%s: %w", r.where, key, fmt.Errorf(format, a...))
}

func (r *reader) service(name string, n node) (Service, error) {
	r.where = "services." + name
	s := Service{Name: name}
	if n.kind != mapKind {
		return s, fmt.Errorf("%s: must be a mapping that holds an image", r.where)
	}
	read := map[string]func(node) error{
		"image":       func(n node) (err error) { s.Image, err = r.image(n); return },
		"command":     func(n node) (err error) { s.Command, err = r.command(n); return },
		"environment": func(n node) (err error) { s.Env, err = r.environment(n); return },
		"ports":       func(n node) error { return r.ports(n, &s) },
		"expose":      func(n node) error { return r.expose(n, &s) },
		"depends_on":  func(n node) (err error) { s.DependsOn, err = r.dependsOn(n); return },
		"healthcheck": func(n node) (err error) { s.Health, err = r.health(n); return },
		"volumes":     func(n node) (err error) { s.Mounts, err = r.mounts(n); return },
		"mem_limit":   func(n node) (err error) { s.MemMB, err = r.memory(n); return },
		"cpus":        func(n node) (err error) { s.CPUs, err = r.cpus(n); return },
		"profiles":    func(node) error { return nil },
	}
	for _, k := range sortedKeys(n.fields) {
		f, ok := read[k]
		switch {
		case ok:
			// A key with no value is a key left out, as compose has it.
			if n.fields[k].kind == nullKind {
				continue
			}
			if err := f(n.fields[k]); err != nil {
				return s, fmt.Errorf("%s.%s: %w", r.where, k, err)
			}
		case noEffect[k]:
			r.ignore(k)
		case strings.HasPrefix(k, "x-"):
		case refusedKeys[k] != "":
			return s, r.errorf(k, "brig does not support this key: %s", refusedKeys[k])
		default:
			return s, r.errorf(printable(k), "brig does not support this key")
		}
	}
	if s.Image == "" {
		return s, fmt.Errorf("%s: image is required", r.where)
	}
	slices.Sort(s.Ports)
	s.Ports = slices.Compact(s.Ports)
	if len(s.Ports) > maxPorts {
		return s, fmt.Errorf("%s: declares %d ports, and brig opens at most %d for a service", r.where, len(s.Ports), maxPorts)
	}
	return s, nil
}

func (r *reader) ignore(what string) {
	r.noEffect = append(r.noEffect, r.where+"."+what)
}

// text returns a scalar with its variables filled in.
func (r *reader) text(n node) (string, error) {
	switch n.kind {
	case stringKind:
		s, err := interpolate(n.text, r.env)
		if err == nil && strings.ContainsRune(s, 0) {
			err = errors.New("holds a NUL byte")
		}
		return s, err
	case numberKind:
		if !n.plain {
			return "", fmt.Errorf("%s is a number YAML may rewrite; quote it", n.text)
		}
		return n.text, nil
	case boolKind:
		return "", fmt.Errorf("%s is a boolean, not a string; quote it", n.text)
	case nullKind:
		return "", errors.New("has no value")
	}
	return "", errors.New("must be a single value, not a list or a mapping")
}

// word is text for a value that is printed or handed on as one argument, so
// it holds no control character.
func (r *reader) word(n node) (string, error) {
	s, err := r.text(n)
	if err == nil && strings.IndexFunc(s, unicode.IsControl) >= 0 {
		err = fmt.Errorf("%q holds a control character", s)
	}
	return s, err
}

func (r *reader) boolean(n node) (bool, error) {
	if n.kind == boolKind && (n.text == "true" || n.text == "false") {
		return n.text == "true", nil
	}
	return false, errors.New("must be true or false")
}

// image holds the reference to the rule a Brigfile's image has: the runtime
// takes it as a word on its command line, where a leading - is a flag.
func (r *reader) image(n node) (string, error) {
	s, err := r.word(n)
	if err != nil {
		return "", err
	}
	if s == "" || strings.HasPrefix(s, "-") || strings.IndexFunc(s, unicode.IsSpace) >= 0 {
		return "", fmt.Errorf("%q is not an image reference", s)
	}
	return s, nil
}

func (r *reader) command(n node) ([]string, error) {
	if n.kind != listKind {
		s, err := r.text(n)
		if err != nil {
			return nil, err
		}
		return splitCommand(s)
	}
	return r.texts(n)
}

func (r *reader) texts(n node) ([]string, error) {
	out := make([]string, 0, len(n.list))
	for i, item := range n.list {
		s, err := r.text(item)
		if err != nil {
			return nil, fmt.Errorf("item %d: %w", i+1, err)
		}
		out = append(out, s)
	}
	return out, nil
}

// splitCommand splits a command given as one string into arguments, by the
// quoting rules of a shell and none of its other rules. No shell runs it, so
// an operator is refused: the program would get a && as an argument.
func splitCommand(s string) ([]string, error) {
	args := []string{}
	var b strings.Builder
	var quote rune
	started, escaped := false, false
	for _, c := range s {
		switch {
		case escaped:
			// Inside double quotes a backslash escapes only these.
			if quote == '"' && !strings.ContainsRune("\"\\$`\n", c) {
				b.WriteByte('\\')
			}
			b.WriteRune(c)
			escaped = false
		case c == '\\' && quote != '\'':
			escaped, started = true, true
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				b.WriteRune(c)
			}
		case c == '\'' || c == '"':
			quote, started = c, true
		case unicode.IsSpace(c):
			if started {
				args = append(args, b.String())
				b.Reset()
				started = false
			}
		case strings.ContainsRune("|&;<>()`", c):
			return nil, fmt.Errorf("holds an unquoted %q, and no shell runs a command; write it as a list that starts "+
				"with a shell, such as [sh, -c, \"...\"]", c)
		default:
			b.WriteRune(c)
			started = true
		}
	}
	if quote != 0 || escaped {
		return nil, errors.New("ends inside a quote or after a backslash")
	}
	if started {
		args = append(args, b.String())
	}
	return args, nil
}

func (r *reader) environment(n node) ([]Var, error) {
	values := map[string]string{}
	set := func(name string, value *string) error {
		if !variableName(name) {
			return fmt.Errorf("%q is not a variable name", name)
		}
		if _, twice := values[name]; twice {
			return fmt.Errorf("%s is given twice", name)
		}
		if value == nil {
			// Compose takes a variable with no value from the environment it
			// runs in. Here that is the stack's env and nothing of the host.
			v, err := lookup(name, r.env, false)
			if err != nil {
				return err
			}
			value = &v
		}
		values[name] = *value
		return nil
	}
	switch n.kind {
	case mapKind:
		for _, k := range sortedKeys(n.fields) {
			var value *string
			if n.fields[k].kind != nullKind {
				v, err := r.text(n.fields[k])
				if err != nil {
					return nil, fmt.Errorf("%s: %w", printable(k), err)
				}
				value = &v
			}
			if err := set(k, value); err != nil {
				return nil, err
			}
		}
	case listKind:
		items, err := r.texts(n)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			name, v, ok := strings.Cut(item, "=")
			value := &v
			if !ok {
				value = nil
			}
			if err := set(name, value); err != nil {
				return nil, err
			}
		}
	default:
		return nil, errors.New("must be a mapping or a list of NAME=value")
	}
	out := make([]Var, 0, len(values))
	for _, name := range sortedKeys(values) {
		out = append(out, Var{Name: name, Value: values[name]})
	}
	return out, nil
}

// variableName takes the dots and dashes that some images use, which a shell
// would not.
func variableName(s string) bool {
	first := variable(s)
	return first != "" && strings.Trim(s[len(first):],
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") == ""
}

// maxPorts bounds the ports of one service. Each one is a rule on the
// agent's gateway, and a range such as 1-65535 is one short line.
const maxPorts = 64

// ports reads the container's half of each entry. The host's half is not
// published, so it is reported as having no effect.
func (r *reader) ports(n node, s *Service) error {
	if n.kind != listKind {
		return errors.New("must be a list")
	}
	host := false
	for i, item := range n.list {
		guest, published, err := r.port(item)
		if err == nil {
			err = addPorts(guest, s)
		}
		if err != nil {
			return fmt.Errorf("item %d: %w", i+1, err)
		}
		host = host || published
	}
	if host {
		r.ignore("ports: the host's half, since brig publishes no port of a service on the host")
	}
	return nil
}

func (r *reader) port(n node) (guest string, published bool, err error) {
	if n.kind != mapKind {
		s, err := r.word(n)
		if err != nil {
			return "", false, err
		}
		i := strings.LastIndexByte(s, ':')
		return s[i+1:], i >= 0, nil
	}
	protocol := "tcp"
	for _, k := range sortedKeys(n.fields) {
		switch k {
		case "target":
			guest, err = r.word(n.fields[k])
		case "protocol":
			protocol, err = r.word(n.fields[k])
		case "published", "host_ip", "mode":
			published = true
		case "name", "app_protocol":
		default:
			err = errors.New("brig does not support this key")
		}
		if err != nil {
			return "", false, fmt.Errorf("%s: %w", printable(k), err)
		}
	}
	return guest + "/" + protocol, published, nil
}

func (r *reader) expose(n node, s *Service) error {
	if n.kind != listKind {
		return errors.New("must be a list")
	}
	for i, item := range n.list {
		p, err := r.word(item)
		if err == nil {
			err = addPorts(p, s)
		}
		if err != nil {
			return fmt.Errorf("item %d: %w", i+1, err)
		}
	}
	return nil
}

// addPorts reads a port or a range of them, with an optional /tcp.
func addPorts(s string, to *Service) error {
	ports, protocol, ok := strings.Cut(s, "/")
	if ok && protocol != "tcp" {
		return fmt.Errorf("%q is not a TCP port, and the agent reaches a service over TCP only", s)
	}
	low, high, ranged := strings.Cut(ports, "-")
	first, err := portNumber(low)
	if err != nil {
		return err
	}
	last := first
	if ranged {
		if last, err = portNumber(high); err != nil {
			return err
		}
	}
	if last < first || last-first >= maxPorts {
		return fmt.Errorf("%q is not a range of 1 to %d ports", ports, maxPorts)
	}
	for p := first; p <= last; p++ {
		to.Ports = append(to.Ports, p)
	}
	return nil
}

func portNumber(s string) (int, error) {
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != s {
		return 0, fmt.Errorf("%q is not a port between 1 and 65535", s)
	}
	return p, nil
}

func (r *reader) dependsOn(n node) ([]Dependency, error) {
	var out []Dependency
	switch n.kind {
	case listKind:
		names, err := r.texts(n)
		if err != nil {
			return nil, err
		}
		slices.Sort(names)
		for _, name := range slices.Compact(names) {
			out = append(out, Dependency{Service: name})
		}
	case mapKind:
		for _, name := range sortedKeys(n.fields) {
			d, err := r.dependency(name, n.fields[name])
			if err != nil {
				return nil, fmt.Errorf("%s: %w", printable(name), err)
			}
			out = append(out, d)
		}
	default:
		return nil, errors.New("must be a list or a mapping of services")
	}
	return out, nil
}

func (r *reader) dependency(name string, n node) (Dependency, error) {
	d := Dependency{Service: name}
	if n.kind != mapKind && n.kind != nullKind {
		return d, errors.New("must be a mapping")
	}
	for _, k := range sortedKeys(n.fields) {
		v := n.fields[k]
		switch k {
		case "condition":
			s, err := r.word(v)
			switch {
			case err != nil:
				return d, fmt.Errorf("condition: %w", err)
			case s == "service_started":
			case s == "service_healthy":
				d.Healthy = true
			case s == "service_completed_successfully":
				return d, errors.New("condition: brig keeps every service of a stack running, so it waits for none to finish")
			default:
				return d, fmt.Errorf("condition: %q is not a condition", s)
			}
		case "required":
			if must, err := r.boolean(v); err != nil || !must {
				return d, errors.New("required: must be true; brig starts every service that another one names")
			}
		case "restart":
			r.ignore("depends_on." + name + ".restart")
		default:
			return d, fmt.Errorf("%s: brig does not support this key", printable(k))
		}
	}
	return d, nil
}

// health reads a check with the defaults compose gives one.
func (r *reader) health(n node) (*Health, error) {
	if n.kind != mapKind {
		return nil, errors.New("must be a mapping")
	}
	h := &Health{Interval: 30 * time.Second, Timeout: 30 * time.Second, StartInterval: 5 * time.Second, Retries: 3}
	times := map[string]*time.Duration{"interval": &h.Interval, "timeout": &h.Timeout,
		"start_period": &h.StartPeriod, "start_interval": &h.StartInterval}
	off := false
	for _, k := range sortedKeys(n.fields) {
		v := n.fields[k]
		var err error
		switch {
		case k == "test":
			var none bool
			none, err = r.healthTest(v, h)
			off = off || none
		case k == "disable":
			var disabled bool
			disabled, err = r.boolean(v)
			off = off || disabled
		case k == "retries":
			var s string
			if s, err = r.word(v); err == nil {
				if h.Retries, err = strconv.Atoi(s); err != nil || h.Retries < 1 {
					err = fmt.Errorf("%q is not a number above zero", s)
				}
			}
		case times[k] != nil:
			*times[k], err = r.duration(v, k == "start_period")
		default:
			err = errors.New("brig does not support this key")
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", printable(k), err)
		}
	}
	switch {
	case off:
		return nil, nil
	case len(h.Test) == 0:
		return nil, errors.New("test is required; brig does not read the check an image may carry")
	}
	return h, nil
}

func (r *reader) healthTest(n node, h *Health) (none bool, err error) {
	if n.kind != listKind {
		s, err := r.text(n)
		if err != nil {
			return false, err
		}
		if strings.TrimSpace(s) == "" {
			return false, errors.New("is empty")
		}
		h.Test, h.Shell = []string{s}, true
		return false, nil
	}
	args, err := r.texts(n)
	if err != nil {
		return false, err
	}
	switch {
	case len(args) == 1 && args[0] == "NONE":
		return true, nil
	case len(args) >= 2 && args[0] == "CMD":
		h.Test = args[1:]
		return false, nil
	case len(args) == 2 && args[0] == "CMD-SHELL":
		h.Test, h.Shell = args[1:], true
		return false, nil
	}
	return false, errors.New("a list starts with CMD, or is CMD-SHELL and one string, or is NONE")
}

func (r *reader) duration(n node, zero bool) (time.Duration, error) {
	s, err := r.word(n)
	if err != nil {
		return 0, err
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 || d == 0 && !zero {
		return 0, fmt.Errorf("%q is not a duration such as 10s or 1m30s", s)
	}
	return d, nil
}

// memory reads a size as docker does: k, m and g are powers of 1024, and a
// number with no unit is bytes.
func (r *reader) memory(n node) (int, error) {
	s, err := r.word(n)
	if err != nil {
		return 0, err
	}
	lower := strings.ToLower(s)
	number := strings.TrimRight(lower, "bkmg")
	unit := map[string]int64{"": 1, "b": 1, "k": 1 << 10, "kb": 1 << 10, "m": 1 << 20, "mb": 1 << 20,
		"g": 1 << 30, "gb": 1 << 30}[lower[len(number):]]
	v, err := strconv.ParseInt(number, 10, 64)
	if err != nil || unit == 0 || v < 1 || v > (1<<40)/unit {
		return 0, fmt.Errorf("%q is not a memory size such as 512m or 1g, up to 1024g", s)
	}
	return int((v*unit + 1<<20 - 1) >> 20), nil
}

// maxCPUs is more than any host brig runs on gives a guest.
const maxCPUs = 256

func (r *reader) cpus(n node) (int, error) {
	s, err := r.word(n)
	if err != nil {
		return 0, err
	}
	v, err := strconv.ParseFloat(s, 64)
	// Written so that NaN, which ParseFloat takes, fails it.
	if err != nil || !(v > 0 && v <= maxCPUs) {
		return 0, fmt.Errorf("%q is not a number of CPUs above zero and up to %d", s, maxCPUs)
	}
	return int(math.Ceil(v)), nil
}

func (r *reader) mounts(n node) ([]Mount, error) {
	if n.kind != listKind {
		return nil, errors.New("must be a list")
	}
	var out []Mount
	targets := map[string]bool{}
	for i, item := range n.list {
		m, err := r.mount(item)
		if err == nil && targets[m.Target] {
			err = fmt.Errorf("%q is mounted twice", m.Target)
		}
		if err != nil {
			return nil, fmt.Errorf("item %d: %w", i+1, err)
		}
		targets[m.Target] = true
		out = append(out, m)
	}
	return out, volumesApart(out)
}

// volumesApart refuses a volume inside a directory of the project. Nothing is
// mounted for a volume: the service writes to the directory its image has at
// that path. Inside a mount that is the project's own directory, read-only, so
// the service would fail on its first write, far from the cause.
func volumesApart(mounts []Mount) error {
	for _, v := range mounts {
		for _, m := range mounts {
			if v.Volume && !m.Volume && strings.HasPrefix(v.Target, m.Target+"/") {
				return fmt.Errorf("volume %q is inside %q, where %q of the project is mounted read-only, so the service "+
					"could not write to it; brig does not support a volume there", v.Target, m.Target, m.Source)
			}
		}
	}
	return nil
}

// mount reads one entry. A directory of the project is always mounted
// read-only, so an entry that asks for no less is reported.
func (r *reader) mount(n node) (Mount, error) {
	var source, target string
	readOnly, bind := false, false
	if n.kind == mapKind {
		kind := ""
		for _, k := range sortedKeys(n.fields) {
			var err error
			switch k {
			case "type":
				kind, err = r.word(n.fields[k])
			case "source":
				source, err = r.word(n.fields[k])
			case "target":
				target, err = r.word(n.fields[k])
			case "read_only":
				readOnly, err = r.boolean(n.fields[k])
			default:
				err = errors.New("brig does not support this key")
			}
			if err != nil {
				return Mount{}, fmt.Errorf("%s: %w", printable(k), err)
			}
		}
		if kind != "bind" && kind != "volume" {
			return Mount{}, fmt.Errorf("type: %q is not bind or volume", kind)
		}
		bind = kind == "bind"
	} else {
		s, err := r.word(n)
		if err != nil {
			return Mount{}, err
		}
		parts := strings.Split(s, ":")
		switch len(parts) {
		case 1:
			target = parts[0]
		case 3:
			for _, o := range strings.Split(parts[2], ",") {
				switch o {
				case "ro":
					readOnly = true
				case "rw", "z", "Z", "cached", "delegated", "consistent":
				default:
					return Mount{}, fmt.Errorf("brig does not support the mount option %q", o)
				}
			}
			fallthrough
		case 2:
			source, target = parts[0], parts[1]
			if source == "" {
				return Mount{}, fmt.Errorf("%q names no source", s)
			}
		default:
			return Mount{}, fmt.Errorf("%q is not source:target or source:target:options", s)
		}
		// Compose's own rule for telling a path from the name of a volume.
		bind = strings.HasPrefix(source, ".") || strings.HasPrefix(source, "/") || strings.HasPrefix(source, "~")
	}
	if !path.IsAbs(target) || path.Clean(target) == "/" {
		return Mount{}, fmt.Errorf("%q is not an absolute path in the service", target)
	}
	m := Mount{Target: path.Clean(target), Volume: !bind}
	// The runtime takes a mount as host:guest, so a colon would start
	// another field.
	if strings.Contains(m.Target, ":") {
		return Mount{}, fmt.Errorf("%q holds a colon", target)
	}
	if !bind {
		return m, r.volume(source, readOnly)
	}
	var err error
	if m.Source, err = r.source(source); err != nil {
		return Mount{}, err
	}
	if !readOnly {
		r.ignore("volumes: write access to " + m.Source + ", which is mounted read-only")
	}
	return m, nil
}

// volume checks a named volume, or an anonymous one when name is empty.
func (r *reader) volume(name string, readOnly bool) error {
	if readOnly {
		return errors.New("a volume starts empty, so a read-only one holds nothing")
	}
	if name == "" {
		return nil
	}
	n, ok := r.volumes[name]
	if !ok {
		return fmt.Errorf("volume %q is not declared under volumes; a path of the project starts with ./", name)
	}
	if n.kind != mapKind && n.kind != nullKind {
		return fmt.Errorf("volumes.%s: must be a mapping", name)
	}
	for _, k := range sortedKeys(n.fields) {
		if k != "name" && k != "labels" && !strings.HasPrefix(k, "x-") {
			return fmt.Errorf("volumes.%s.%s: brig does not support this key; a volume of a stack is an empty one "+
				"that goes away with it", name, printable(k))
		}
	}
	if slices.Contains(r.named, name) {
		return fmt.Errorf("volume %q is mounted twice", name)
	}
	r.named = append(r.named, name)
	return nil
}

// source returns a mount's source relative to the project root, and refuses
// one that is outside it. The root itself is refused too: a service gets the
// files the stack names, and not the project.
func (r *reader) source(s string) (string, error) {
	switch {
	case s == "":
		return "", errors.New("names no source")
	case strings.HasPrefix(s, "/"), strings.HasPrefix(s, "~"):
		return "", fmt.Errorf("%q is a path of the host; a service mounts only what is in the project", s)
	case strings.ContainsAny(s, `\:`):
		return "", fmt.Errorf("%q holds a backslash or a colon", s)
	}
	p := path.Join(r.dir, s)
	if p == ".." || strings.HasPrefix(p, "../") {
		return "", fmt.Errorf("%q leaves the project; a service mounts only what is in it", s)
	}
	if p == "." {
		return "", fmt.Errorf("%q is the whole project; mount the directory the service needs", s)
	}
	return p, nil
}

// printable quotes a key that would not be safe to print as it is.
func printable(k string) string {
	if k == "" || strings.IndexFunc(k, func(c rune) bool { return !unicode.IsPrint(c) }) >= 0 {
		return strconv.Quote(k)
	}
	return k
}
