package compose

import (
	"fmt"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"
)

func load(doc string, opts Options) (Stack, error) {
	f, err := Parse([]byte(doc))
	if err != nil {
		return Stack{}, err
	}
	return f.Select(opts)
}

func mustLoad(t *testing.T, doc string, opts Options) Stack {
	t.Helper()
	s, err := load(doc, opts)
	if err != nil {
		t.Fatalf("%v\n%s", err, doc)
	}
	return s
}

// one is a file with one service that has an image and body, each line of
// body being a key of the service.
func one(body string) string {
	return "services:\n  db:\n    image: postgres:17\n    " + strings.ReplaceAll(body, "\n", "\n    ") + "\n"
}

func names(s Stack) []string {
	var out []string
	for _, svc := range s.Services {
		out = append(out, svc.Name)
	}
	return out
}

func wantErr(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted, want an error with %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not say %q", err, want)
	}
}

func TestReadsAService(t *testing.T) {
	s := mustLoad(t, `
name: shop
x-common: &env {TZ: UTC}
volumes:
  data:
services:
  db:
    image: postgres:${PG:-17}-alpine
    command: postgres -c 'max_connections=20'
    environment:
      <<: *env
      POSTGRES_PASSWORD: throwaway
      PORT: 5432
    ports: ["127.0.0.1:15432:5432"]
    expose: [9187, "9000-9001/tcp"]
    volumes:
      - data:/var/lib/postgresql/data
      - ../sql:/docker-entrypoint-initdb.d:ro
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U postgres"]
      interval: 2s
      retries: 10
    mem_limit: 600m
    cpus: 1.5
    restart: always
  web:
    image: nginx
    depends_on: {db: {condition: service_healthy}}
`, Options{Dir: "deploy"})
	want := Stack{
		Services: []Service{{
			Name: "db", Image: "postgres:17-alpine",
			Command: []string{"postgres", "-c", "max_connections=20"},
			Env:     []Var{{"PORT", "5432"}, {"POSTGRES_PASSWORD", "throwaway"}, {"TZ", "UTC"}},
			Ports:   []int{5432, 9000, 9001, 9187},
			Health: &Health{Test: []string{"pg_isready -U postgres"}, Shell: true, Interval: 2 * time.Second,
				Timeout: 30 * time.Second, StartInterval: 5 * time.Second, Retries: 10},
			Mounts: []Mount{{Volume: true, Target: "/var/lib/postgresql/data"},
				{Source: "sql", Target: "/docker-entrypoint-initdb.d"}},
			MemMB: 600, CPUs: 2,
		}, {Name: "web", Image: "nginx", DependsOn: []Dependency{{Service: "db", Healthy: true}}}},
		NoEffect: []string{
			"services.db.ports: the host's half, since brig publishes no port of a service on the host",
			"services.db.restart",
		},
	}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("got  %+v\nwant %+v", s, want)
	}
}

// A variable of the host's environment must not reach a service. The value is
// in this process's environment and nowhere else, so any read of it shows.
func TestNeverReadsTheHostEnvironment(t *testing.T) {
	t.Setenv("BRIG_TEST_HOST_SECRET", "from-the-host")
	for _, body := range []string{
		"environment: {A: \"${BRIG_TEST_HOST_SECRET}\"}",
		"environment: {A: $BRIG_TEST_HOST_SECRET}",
		"environment: [BRIG_TEST_HOST_SECRET]",
		"environment: {BRIG_TEST_HOST_SECRET: }",
		"command: [\"${BRIG_TEST_HOST_SECRET}\"]",
	} {
		_, err := load(one(body), Options{})
		wantErr(t, err, "BRIG_TEST_HOST_SECRET is not set")
	}
	s := mustLoad(t, one(`environment: {A: "${BRIG_TEST_HOST_SECRET:-default}"}`), Options{})
	if got := s.Services[0].Env[0].Value; got != "default" {
		t.Fatalf("A = %q, want the default", got)
	}
}

func TestInterpolate(t *testing.T) {
	env := map[string]string{"A": "a", "EMPTY": ""}
	for in, want := range map[string]string{
		"x$A.y":                "xa.y",
		"${A}b":                "ab",
		"$$A $${A}":            "$A ${A}",
		"${NO:-d}${NO-e}":      "de",
		"${EMPTY:-d}":          "d",
		"${EMPTY-d}|":          "|",
		"${A:-${NO}}":          "a", // the default is not used, so NO need not be set
		"${NO:-${A}-${B:-c}}":  "a-c",
		"${A:+yes}${NO:+${X}}": "yes",
		"${EMPTY+set}":         "set",
		"${A:?needed}":         "a",
		"${A:-}}":              "a}",
		"{json: }":             "{json: }",
	} {
		got, err := interpolate(in, env)
		if err != nil || got != want {
			t.Errorf("interpolate(%q) = %q, %v, want %q", in, got, err, want)
		}
	}
	for in, want := range map[string]string{
		"$NO":              "NO is not set",
		"${NO}":            "NO is not set",
		"${NO:?set it}":    "set it",
		"${EMPTY:?set it}": "set it",
		"${NO:?\x1b[2Jx}":  `"\x1b[2Jx"`,
		"${A":              "not closed",
		"${A:-b":           "not closed",
		"${A/x/y}":         "a form other than",
		"${}":              "variable name",
		"cost $5":          "write $$",
		"end$":             "write $$",
		strings.Repeat("${NO:-", 20) + strings.Repeat("}", 20): "nests more than",
	} {
		if got, err := interpolate(in, env); err == nil {
			t.Errorf("interpolate(%q) = %q, want an error", in, got)
		} else if !strings.Contains(err.Error(), want) {
			t.Errorf("interpolate(%q): %q does not say %q", in, err, want)
		}
	}
}

// Negative: no error puts a control character of the file on the terminal. The
// file is read, and its errors printed, before anybody approved it.
func TestNoErrorHoldsAControlCharacter(t *testing.T) {
	const esc = `\e[2J\nbrig: approved`
	values := []string{`"` + esc + `"`, `["` + esc + `"]`, `{"` + esc + `": "` + esc + `"}`, `[{"` + esc + `": 1}]`,
		`!!int "` + esc + `"`, `[!!bool "` + esc + `"]`, `{!!float "` + esc + `": 1}`,
		`"${X:?` + esc + `}"`, `["${X:?` + esc + `}"]`, `"${X:-` + esc + `}"`, `["A=${X:?` + esc + `}"]`}
	docs := []string{`"` + esc + `": 1`, "services: {\"" + esc + "\": {image: x}}", "services: {db: {image: \x1b[2J}}",
		"services: {db: {image: x, \"" + esc + "\": 1, \"" + esc + "\": 2}}"}
	for _, v := range values {
		docs = append(docs, "services: {db: {image: "+v+"}}", "services: {db: {image: x}}\nvolumes: {a: "+v+"}")
		for _, k := range []string{"command", "environment", "ports", "expose", "depends_on", "healthcheck", "volumes",
			"mem_limit", "cpus", "profiles", "build"} {
			docs = append(docs, "services: {db: {image: x, "+k+": "+v+"}}")
		}
		for _, k := range []string{"test", "interval", "retries", "disable"} {
			docs = append(docs, "services: {db: {image: x, healthcheck: {"+k+": "+v+"}}}")
		}
	}
	refused := 0
	for _, doc := range docs {
		if _, err := load(doc, Options{}); err != nil {
			refused++
			checkPrintable(t, doc, err)
		}
	}
	if refused < len(docs)/2 {
		t.Errorf("only %d of %d files were refused", refused, len(docs))
	}
	// The parser's own lines stay apart.
	_, err := load("services: {db: {image: x, image: y}}\nservices: {}", Options{})
	wantErr(t, err, "unmarshal errors:\n  line ")
}

// checkPrintable fails for an error with a character that is not safe to
// print, or with a line of its own that the file wrote.
func checkPrintable(t *testing.T, doc string, err error) {
	t.Helper()
	for i, line := range strings.Split(err.Error(), "\n") {
		if strings.IndexFunc(line, func(c rune) bool { return !unicode.IsPrint(c) }) >= 0 || i > 0 && !strings.HasPrefix(line, "  ") {
			t.Errorf("%q: the error is %q", doc, err)
		}
	}
}

// Each key brig does not support is refused by its path, whatever its value.
func TestRefusesKeysByName(t *testing.T) {
	for _, k := range []string{"build", "entrypoint", "env_file", "secrets", "configs", "privileged", "network_mode",
		"devices", "cap_add", "extends", "user", "pid", "ipc", "security_opt", "tmpfs", "deploy", "Image", "volumes_from",
		"extra_hosts", "dns", "links", "init", "working_dir", "sysctls"} {
		_, err := load(one(k+": x"), Options{})
		wantErr(t, err, "services.db."+k)
	}
	_, err := load("services: {db: {image: x, \"a\\x1b[2J\": 1}}", Options{})
	wantErr(t, err, `\x1b`)
	for doc, want := range map[string]string{
		"include: [a.yaml]\nservices: {db: {image: x}}": "include",
		"service: {db: {image: x}}":                     `"service"`,
		"services: {}":                                  "at least one",
		"services: [db]":                                "at least one",
		"[a]":                                           "not a mapping",
		"":                                              "not a mapping",
		"services: {db: {image: x}}\n---\nservices: {}": "more than one YAML document",
		"services: {db: {image: x}, db: {image: y}}":    "already set",
		"services: {db: {image: x, image: y}}":          "already set",
		"services: {db: }":                              "must be a mapping",
		"services: {db: {command: x}}":                  "image is required",
	} {
		_, err := load(doc, Options{})
		wantErr(t, err, want)
	}
}

func TestReportsWhatHasNoEffect(t *testing.T) {
	for _, k := range sortedKeys(noEffect) {
		s := mustLoad(t, one(k+": x"), Options{})
		if !slices.Equal(s.NoEffect, []string{"services.db." + k}) {
			t.Errorf("%s: reported %q", k, s.NoEffect)
		}
	}
}

func TestOnlySelectedServicesAreChecked(t *testing.T) {
	doc := `
services:
  app: {build: ., depends_on: [db]}
  db: {image: postgres, depends_on: [init]}
  init: {image: busybox, profiles: [setup]}
  debug: {image: busybox, profiles: [debug]}
`
	if got := names(mustLoad(t, doc, Options{Services: []string{"db"}})); !slices.Equal(got, []string{"init", "db"}) {
		t.Fatalf("got %q, want the dependency first and nothing else", got)
	}
	_, err := load(doc, Options{})
	wantErr(t, err, "services.app.build")
	_, err = load(doc, Options{Services: []string{"nope"}})
	wantErr(t, err, `no service "nope"`)

	doc = "services: {a: {image: x}, b: {image: x, profiles: [p]}, c: {image: x, profiles: []}}"
	if got := names(mustLoad(t, doc, Options{})); !slices.Equal(got, []string{"a", "c"}) {
		t.Fatalf("got %q, want only the services with no profile", got)
	}
	_, err = load("services: {b: {image: x, profiles: [p]}}", Options{})
	wantErr(t, err, "every service has profiles")
}

func TestDependencies(t *testing.T) {
	for doc, want := range map[string]string{
		"services: {a: {image: x, depends_on: [b]}, b: {image: x, depends_on: [a]}}":                             "a -> b -> a",
		"services: {a: {image: x, depends_on: [a]}}":                                                             "a -> a",
		"services: {a: {image: x, depends_on: [b]}}":                                                             `no service "b"`,
		"services: {a: {image: x, depends_on: {b: {condition: service_healthy}}}, b: {image: x}}":                "no healthcheck",
		"services: {a: {image: x, depends_on: {b: {condition: service_completed_successfully}}}, b: {image: x}}": "waits for none to finish",
		"services: {a: {image: x, depends_on: {b: {required: false}}}, b: {image: x}}":                           "must be true",
	} {
		_, err := load(doc, Options{})
		wantErr(t, err, want)
	}
	var b strings.Builder
	b.WriteString("services:\n")
	for i := range maxServices + 1 {
		fmt.Fprintf(&b, "  s%d: {image: x}\n", i)
	}
	_, err := load(b.String(), Options{})
	wantErr(t, err, "more than 24 services")
}

// The name answers DNS in the agent's sandbox, so one that is a public host
// name or reads as an address must not pass.
func TestServiceNamesAreOneLabel(t *testing.T) {
	for _, name := range []string{"api.anthropic.com", "brig.internal", "localhost", "DB", "1", "0x7f", "-a", "a-", "a b",
		"\"\"", strings.Repeat("a", 64)} {
		_, err := load("services: {"+name+": {image: x}}", Options{})
		wantErr(t, err, "cannot be a host name")
	}
	for _, name := range []string{"db", "y", "on", "my_db-2"} {
		mustLoad(t, "services: {"+name+": {image: x}}", Options{})
	}
}

func TestMountsStayInTheProject(t *testing.T) {
	for _, dir := range []string{"", "deploy/dev"} {
		for _, src := range []string{"/etc", "/var/run/docker.sock", "~/.ssh", "~", "../../../x", "./a/../../../../x",
			"${UP}/x", "..\\x"} {
			_, err := load(one("volumes: ['"+src+":/x']"), Options{Dir: dir, Env: map[string]string{"UP": "../../.."}})
			if err == nil {
				t.Errorf("dir %q: mounted %q", dir, src)
			}
			_, err = load(one("volumes: [{type: bind, source: '"+src+"', target: /x}]"),
				Options{Dir: dir, Env: map[string]string{"UP": "../../.."}})
			if err == nil {
				t.Errorf("dir %q: mounted %q in the long form", dir, src)
			}
		}
	}
	for body, want := range map[string]string{
		"volumes: ['.:/x']":                                          "whole project",
		"volumes: ['./a/..:/x']":                                     "whole project",
		"volumes: ['data:/x']":                                       "not declared",
		"volumes: ['./a:x']":                                         "not an absolute path",
		"volumes: ['./a:/']":                                         "not an absolute path",
		"volumes: ['./a:/x/..']":                                     "not an absolute path",
		"volumes: ['./a:/x', './b:/x/']":                             "mounted twice",
		"volumes: ['./a:/x:shared']":                                 `option "shared"`,
		"volumes: ['./a:/x:ro:z']":                                   "is not source:target",
		"volumes: [':/x']":                                           "names no source",
		"volumes: [{type: tmpfs, target: /x}]":                       "not bind or volume",
		"volumes: [{type: bind, target: /x}]":                        "names no source",
		"volumes: [{type: bind, source: ./a, target: '/x:/y'}]":      "colon",
		"volumes: [{type: bind, source: ./a, target: /x, bind: {}}]": "bind: brig does not support",
	} {
		_, err := load(one(body), Options{})
		wantErr(t, err, want)
	}
	s := mustLoad(t, one("volumes: ['../a/./b:/x/']"), Options{Dir: "deploy"})
	if m := s.Services[0].Mounts[0]; m != (Mount{Source: "a/b", Target: "/x"}) {
		t.Fatalf("got %+v", m)
	}
	if len(s.NoEffect) != 1 || !strings.Contains(s.NoEffect[0], "read-only") {
		t.Fatalf("a writable mount is mounted read-only without a word: %q", s.NoEffect)
	}
}

func TestVolumes(t *testing.T) {
	const two = "services: {a: {image: x, volumes: ['v:/x']}, b: {image: x, volumes: ['v:/x']}}\n"
	_, err := load("volumes: {v: }\n"+two, Options{})
	wantErr(t, err, `also mounted by "a"`)
	for _, v := range []string{"{external: true}", "{driver: nfs}", "{driver_opts: {device: /etc}}"} {
		_, err := load("volumes: {v: "+v+"}\n"+two, Options{Services: []string{"a"}})
		wantErr(t, err, "does not support this key")
	}
	s := mustLoad(t, one("volumes: [/scratch]"), Options{})
	if m := s.Services[0].Mounts[0]; m != (Mount{Volume: true, Target: "/scratch"}) {
		t.Fatalf("got %+v", m)
	}
}

// A volume inside a mount would be the project's directory, read-only, while
// the plan calls it a volume.
func TestAVolumeInsideAMountIsRefused(t *testing.T) {
	for _, body := range []string{
		"volumes: ['./web:/app', /app/node_modules]",
		"volumes: [/app/node_modules, './web:/app']",
		"volumes: ['./web:/app/', /app/./a/b/]",
		"volumes: ['./web:/app', 'v:/app/node_modules']",
		"volumes: [{type: bind, source: ./web, target: /app}, {type: volume, target: /app/node_modules}]",
	} {
		_, err := load("volumes: {v: }\n"+one(body), Options{})
		wantErr(t, err, `inside "/app", where "web" of the project`)
	}
	_, err := load(one("volumes: ['./web:/app', /app/node_modules]"), Options{})
	wantErr(t, err, `volume "/app/node_modules"`)

	// A name that only starts the same is another directory, and a mount
	// inside a volume hides nothing that the service writes.
	for _, body := range []string{
		"volumes: ['./web:/app', /app2]",
		"volumes: ['./web:/app/conf', /app]",
		"volumes: [/app, /app/cache]",
		"volumes: ['./web:/app', './conf:/app/conf']",
	} {
		if s := mustLoad(t, one(body), Options{}); len(s.Services[0].Mounts) != 2 {
			t.Errorf("%s: got %+v", body, s.Services[0].Mounts)
		}
	}
}

func TestScalars(t *testing.T) {
	for body, want := range map[string]string{
		"environment: {A: 0600}":               "0600 is a number YAML may rewrite; quote it",
		"environment: {A: 1.10}":               "quote it",
		"environment: {A: yes}":                "yes is a boolean",
		"environment: {A: [1]}":                "single value",
		"environment: [A=1, A=2]":              "given twice",
		"environment: ['=x']":                  "not a variable name",
		"environment: {'A B': x}":              "not a variable name",
		"environment: {A: \"\\0\"}":            "NUL",
		"environment: x":                       "must be a mapping or a list",
		"ports: ['0']":                         "not a port",
		"ports: ['080']":                       "not a port",
		"ports: ['80/udp']":                    "over TCP only",
		"ports: ['1-65535']":                   "not a range",
		"ports: ['90-80']":                     "not a range",
		"ports: ['1-60', '101-160']":           "at most 64",
		"ports: [{published: 80}]":             "not a port",
		"ports: [{target: 53, protocol: udp}]": "over TCP only",
		"ports: 80":                            "must be a list",
		"command: a && b":                      "no shell runs a command",
		"command: a 'b":                        "inside a quote",
		"command: {a: b}":                      "single value",
		"mem_limit: 1t":                        "not a memory size",
		"mem_limit: -1":                        "not a memory size",
		"mem_limit: 9999999999g":               "not a memory size",
		"mem_limit: \"1\\u0130\"":              "not a memory size",
		"cpus: 0":                              "not a number of CPUs",
		"cpus: NaN":                            "not a number of CPUs",
		"healthcheck: {interval: 5s}":          "test is required",
		"healthcheck: {test: [curl, x]}":       "starts with CMD",
		"healthcheck: {test: x, interval: 5}":  "not a duration",
		"healthcheck: {test: x, interval: 0s}": "not a duration",
		"healthcheck: {test: x, retries: 0}":   "above zero",
	} {
		_, err := load(one(body), Options{})
		wantErr(t, err, want)
	}
	for _, image := range []string{"--privileged", "''", "a b", "\"a\\nb\"", "17", "${EMPTY}"} {
		_, err := load("services: {db: {image: "+image+"}}", Options{Env: map[string]string{"EMPTY": ""}})
		if image == "17" {
			if err != nil {
				t.Errorf("image 17: %v", err)
			}
			continue
		}
		wantErr(t, err, "")
	}
}

func TestCommandKeepsNilApartFromEmpty(t *testing.T) {
	for body, want := range map[string][]string{
		"command:":    nil,
		"command: []": {},
		"command: ''": {},
		"command: a \"b c\" d\\ e '' \"\\x\\\"\"": {"a", "b c", "d e", "", `\x"`},
		"command: [sh, -c, 'a && b']":             {"sh", "-c", "a && b"},
	} {
		got := mustLoad(t, one(body), Options{}).Services[0].Command
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %#v, want %#v", body, got, want)
		}
	}
}

func TestHealthcheckTurnedOff(t *testing.T) {
	for _, body := range []string{"healthcheck: {disable: true}", "healthcheck: {test: [NONE]}"} {
		if h := mustLoad(t, one(body), Options{}).Services[0].Health; h != nil {
			t.Errorf("%s: %+v", body, h)
		}
	}
}

// docker keeps the key written in the mapping wherever the << stands. The
// YAML library keeps the last one.
func TestMerge(t *testing.T) {
	const anchors = "x-a: &a {A: a, B: a}\nx-b: &b {A: b, C: b}\n"
	for env, want := range map[string]string{
		"{<<: *a, A: own}":              "[{A own} {B a}]",
		"{A: own, <<: *a}":              "[{A own} {B a}]",
		"{<<: [*a, *b]}":                "[{A a} {B a} {C b}]",
		"\n      A: own\n      << : *a": "[{A own} {B a}]",
	} {
		s := mustLoad(t, anchors+one("environment: "+strings.TrimPrefix(env, " ")), Options{})
		if got := fmt.Sprint(s.Services[0].Env); got != want {
			t.Errorf("%s: got %s, want %s", env, got, want)
		}
	}
	_, err := load(one("environment: {<<: 1}"), Options{})
	wantErr(t, err, "merge requires map")
	_, err = load(one("command:\n- |\n  x\n  <<: y"), Options{})
	wantErr(t, err, "cannot tell from a YAML merge")
}

func TestBoundsTheFile(t *testing.T) {
	_, err := Parse(make([]byte, MaxFileSize+1))
	wantErr(t, err, "limit")
	_, err = Parse([]byte("services: " + strings.Repeat("[", 40) + strings.Repeat("]", 40)))
	wantErr(t, err, "levels")

	bomb := "x0: &x0 [a,a,a,a,a,a,a,a,a,a]\n"
	for i := 1; i < 12; i++ {
		bomb += fmt.Sprintf("x%d: &x%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*x%d,", i-1), 10), ","))
	}
	start := time.Now()
	if _, err := Parse([]byte(bomb)); err == nil {
		t.Fatal("an alias bomb was read")
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("refusing an alias bomb took %s", d)
	}
}

// The shape a repository's file has: a service it builds, beside the images a
// stack can run.
func TestReadsARealisticFile(t *testing.T) {
	const doc = `
x-logging: &log {driver: json-file}
services:
  app:
    build: .
    depends_on:
      postgres: {condition: service_healthy}
  postgres:
    image: postgres:${PG_VERSION:-17}-alpine
    restart: unless-stopped
    logging: *log
    environment: [POSTGRES_USER=app, POSTGRES_PASSWORD=app]
    ports: ["${PG_PORT:-5432}:5432"]
    volumes:
      - pg:/var/lib/postgresql/data
      - ./testdata/init.sql:/docker-entrypoint-initdb.d/init.sql:ro
    healthcheck:
      test: [CMD-SHELL, "pg_isready -U $${POSTGRES_USER}"]
      interval: 5s
  minio:
    image: minio/minio:latest
    command: server /data --console-address ":9001"
    ports: ["9000:9000", "9001:9001"]
volumes:
  pg:
`
	s := mustLoad(t, doc, Options{Services: []string{"postgres", "minio"}})
	if got := names(s); !slices.Equal(got, []string{"minio", "postgres"}) {
		t.Fatalf("services %q", got)
	}
	minio, pg := s.Services[0], s.Services[1]
	if want := []string{"server", "/data", "--console-address", ":9001"}; !slices.Equal(minio.Command, want) {
		t.Errorf("command %q, want %q", minio.Command, want)
	}
	if want := []int{9000, 9001}; !slices.Equal(minio.Ports, want) {
		t.Errorf("ports %v, want %v", minio.Ports, want)
	}
	if pg.Image != "postgres:17-alpine" || !slices.Equal(pg.Ports, []int{5432}) {
		t.Errorf("image %q, ports %v", pg.Image, pg.Ports)
	}
	// $$ is for the shell in the guest, which has the variable.
	if want := "pg_isready -U ${POSTGRES_USER}"; pg.Health == nil || pg.Health.Test[0] != want {
		t.Errorf("health %+v, want the test %q", pg.Health, want)
	}
	if len(pg.Mounts) != 2 || pg.Mounts[1].Source != "testdata/init.sql" {
		t.Errorf("mounts %+v", pg.Mounts)
	}
	_, err := load(doc, Options{})
	wantErr(t, err, "services.app.build")
}

// The package says that it does no I/O. What it imports is what shows that.
func TestImportsNothingThatReachesTheHost(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", `{{join .Imports " "}}`, ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	imports := strings.Fields(string(out))
	if !slices.Contains(imports, "strings") {
		t.Fatalf("go list read nothing useful: %q", imports)
	}
	for _, imp := range imports {
		if imp == "os" || imp == "net" || imp == "syscall" || strings.HasPrefix(imp, "os/") ||
			strings.HasPrefix(imp, "net/") || strings.HasPrefix(imp, "github.com/brig-sh/") {
			t.Errorf("internal/compose imports %s", imp)
		}
	}
}

// Whatever a file says, what Select returns must be safe to hand on.
func FuzzSelect(f *testing.F) {
	f.Add(one("volumes: ['./a:/x']\nports: ['1:80']"), "deploy")
	f.Add(one("environment: {<<: {A: b}, C: '${D:-e}'}\nmem_limit: 1g"), "")
	f.Add("services: {a: {image: x, depends_on: [b]}, b: {image: '${I:-y}'}}", "")
	f.Add(one("command: !!int \"\\e[2J\"\nports: ['${P:?\\e}']"), "")
	f.Fuzz(func(t *testing.T, doc, dir string) {
		if dir != "" && dir != "deploy" {
			dir = "deploy"
		}
		s, err := load(doc, Options{Dir: dir})
		if err != nil {
			checkPrintable(t, doc, err)
			return
		}
		seen := map[string]bool{}
		for _, svc := range s.Services {
			for _, d := range svc.DependsOn {
				if !seen[d.Service] {
					t.Errorf("%s starts before %s", svc.Name, d.Service)
				}
			}
			seen[svc.Name] = true
			if !serviceName.MatchString(svc.Name) || svc.Image == "" || svc.Image[0] == '-' {
				t.Errorf("service %q, image %q", svc.Name, svc.Image)
			}
			for _, p := range svc.Ports {
				if p < 1 || p > 65535 {
					t.Errorf("port %d", p)
				}
			}
			for _, m := range svc.Mounts {
				if m.Volume != (m.Source == "") || strings.HasPrefix(m.Source, "/") || m.Source == "." ||
					slices.Contains(strings.Split(m.Source, "/"), "..") || !strings.HasPrefix(m.Target, "/") {
					t.Errorf("mount %+v", m)
				}
			}
		}
	})
}
