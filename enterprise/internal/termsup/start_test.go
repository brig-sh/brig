// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termsup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/execsup"
)

func startID(n int) string { return fmt.Sprintf("0f8fad5b-d9cb-469f-a165-%012d", n) }

func shJob(id, script string) Job {
	return Job{Session: testID, BootID: strings.Repeat("0a", 16), Generation: 1, StartID: id,
		Cols: 80, Rows: 24, Argv: []string{"sh", "-c", script}}
}

func TestStartRefusesAJobItCannotCarry(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	for name, change := range map[string]func(*Job){
		"a session that is no UUID": func(j *Job) { j.Session = "s" },
		"a boot id in upper case":   func(j *Job) { j.BootID = strings.Repeat("AB", 16) },
		"a short boot id":           func(j *Job) { j.BootID = "ab" },
		"a negative generation":     func(j *Job) { j.Generation = -1 },
		"a start id that is a path": func(j *Job) { j.StartID = "../" + testID },
		"no columns":                func(j *Job) { j.Cols = 0 },
		"no rows":                   func(j *Job) { j.Rows = 0 },
		"no command":                func(j *Job) { j.Argv = nil },
		"an argument not in UTF-8":  func(j *Job) { j.Argv = []string{"echo", "caf\xe9"} },
		"a name with =":             func(j *Job) { j.Env = []execsup.Var{{Name: "A=B"}} },
		"a value not in UTF-8":      func(j *Job) { j.Env = []execsup.Var{{Name: "A", Value: execsup.NewValue("\xff")}} },
	} {
		job := shJob(startID(1), "true")
		change(&job)
		if _, err := Start(dir, job, []string{"/nonexistent"}); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if _, err := Start("s", shJob(startID(1), "true"), []string{"/nonexistent"}); err == nil {
		t.Error("a relative directory was taken")
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("a refused job left its directory behind")
	}
}

func TestAJobSurvivesThePipe(t *testing.T) {
	want := shJob(startID(1), "echo \"$A\"")
	want.Env = []execsup.Var{{Name: "A", Value: execsup.NewValue("one\ntwo")}, {Name: "B", Value: execsup.NewValue("")}}
	blob, err := encodeJob(want)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := readJob(strings.NewReader(string(blob))); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("the job arrived as %+v, %v", got, err)
	}
}

// Starts take turns, so one supervisor is launched, and what it is recorded as
// is there before it has the job. This one is a script that reads the job and
// serves nothing.
func TestStartLaunchesOneSupervisor(t *testing.T) {
	t.Parallel()
	// A short path, as a socket's is bounded.
	base, err := os.MkdirTemp("", "ts")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	dir, launched := filepath.Join(base, "s"), filepath.Join(base, "launched")
	argv := []string{"sh", "-c", "echo x >> " + launched + "; cat > /dev/null; exec sleep 30"}
	job := shJob(startID(1), "true")
	pids := make(chan int)
	const n = 20
	for range n {
		go func() {
			st, err := Start(dir, job, argv)
			if err != nil || st.Status != Starting || st.StartID != job.StartID {
				t.Errorf("Start = %+v, %v", st, err)
			}
			pids <- st.PID
		}()
	}
	pid := <-pids
	for range n - 1 {
		if p := <-pids; p != pid {
			t.Errorf("two starts name the supervisors %d and %d", pid, p)
		}
	}
	if pid <= 1 {
		t.Fatal("no supervisor")
	}
	defer func() { _ = syscall.Kill(pid, syscall.SIGKILL) }()
	if _, err := Start(dir, shJob(startID(2), "true"), argv); !errors.Is(err, ErrRunning) {
		t.Errorf("another start id: %v, want ErrRunning", err)
	}
	if fi, err := os.Lstat(filepath.Join(dir, socketName)); err != nil || fi.Mode() != os.ModeSocket|0o600 {
		t.Errorf("the socket: %v, %v", fi, err)
	}
	deadline := time.Now().Add(20 * time.Second)
	b, _ := os.ReadFile(launched)
	for ; len(b) == 0 && time.Now().Before(deadline); b, _ = os.ReadFile(launched) {
		time.Sleep(5 * time.Millisecond)
	}
	if string(b) != "x\n" {
		t.Errorf("the supervisors that were launched wrote %q, want one line", b)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	st, err := Inspect(dir)
	for ; err == nil && st.Status != Lost && time.Now().Before(deadline); st, err = Inspect(dir) {
		time.Sleep(5 * time.Millisecond)
	}
	if err != nil || st.Status != Lost {
		t.Errorf("after the supervisor was killed: %+v, %v", st, err)
	}
}
