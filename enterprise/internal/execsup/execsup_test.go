// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package execsup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/proc"
)

// The test binary is the supervisor, and the launcher that starts one, when
// its first argument names either.
const (
	superviseArg = "execsup-supervise"
	launchArg    = "execsup-launch"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case superviseArg:
			os.Exit(supervise(os.Args[2:]))
		case launchArg:
			// dir and script: start a supervisor and exit at once.
			if Start(os.Args[2], Job{Script: os.Args[3]}, supervisorArgv(os.Args[2], time.Second, MaxSpool, os.DevNull)) != nil {
				os.Exit(1)
			}
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

// supervise runs Run with args dir, grace in ms, spool cap and a probe file,
// where it first writes its own argv and environment.
func supervise(args []string) int {
	ms, _ := strconv.Atoi(args[1])
	killGrace = time.Duration(ms) * time.Millisecond
	spoolCap, _ = strconv.ParseInt(args[2], 10, 64)
	_ = os.WriteFile(args[3], []byte(strings.Join(append(os.Args, os.Environ()...), "\n")), 0o600)
	if err := Run(context.Background(), args[0], os.Stdin, shellExec); err != nil {
		return 1
	}
	return 0
}

func supervisorArgv(dir string, grace time.Duration, spool int64, probe string) []string {
	exe, _ := os.Executable()
	return []string{exe, superviseArg, dir, strconv.FormatInt(grace.Milliseconds(), 10), strconv.FormatInt(spool, 10), probe}
}

// shellExec is the fake runtime: the job runs as a local process. An argv
// that starts with ignore-ctx runs the rest deaf to cancellation.
func shellExec(ctx context.Context, job Job, out *os.File) (int, error) {
	argv := job.Argv
	if job.Script != "" {
		argv = []string{"sh", "-c", job.Script}
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	if argv[0] == "ignore-ctx" {
		cmd = exec.Command(argv[1], argv[2:]...)
	}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	for _, v := range job.Env {
		cmd.Env = append(cmd.Env, v.Name+"="+v.Value.Reveal())
	}
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	return 0, err
}

type run struct {
	dir, probe string
}

func start(t *testing.T, job Job, grace time.Duration, spool int64) run {
	t.Helper()
	base := t.TempDir()
	r := run{filepath.Join(base, "job"), filepath.Join(base, "probe")}
	if err := Start(r.dir, job, supervisorArgv(r.dir, grace, spool, r.probe)); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r run) wait(t *testing.T) Outcome {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		st, err := Inspect(r.dir)
		if err != nil {
			t.Fatal(err)
		}
		switch st.Status {
		case Finished:
			return st.Outcome
		case Lost:
			t.Fatal("the supervisor was lost")
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the command did not finish")
	return Outcome{}
}

func (r run) output(t *testing.T) string {
	t.Helper()
	b, _, err := ReadOutput(r.dir, 0, 2*MaxSpool)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRunSpoolsOutputAndExitCode(t *testing.T) {
	r := start(t, Job{Script: "echo out; echo err >&2; exit 3"}, time.Second, MaxSpool)
	o := r.wait(t)
	if o.ExitCode != 3 || o.TimedOut || o.Killed || o.Truncated || o.Failure != "" || o.EndedAt.Before(o.StartedAt) {
		t.Errorf("outcome %+v", o)
	}
	if got := r.output(t); got != "out\nerr\n" {
		t.Errorf("output %q", got)
	}
	b, next, err := ReadOutput(r.dir, 4, 100)
	if string(b) != "err\n" || next != 8 || err != nil {
		t.Errorf("ReadOutput from 4 = %q, %d, %v", b, next, err)
	}
	modes := map[string]os.FileMode{"": 0o700 | os.ModeDir, pidName: 0o600, exitName: 0o600, outName: 0o600}
	for name, want := range modes {
		if fi, err := os.Stat(filepath.Join(r.dir, name)); err != nil || fi.Mode() != want {
			t.Errorf("%q: %v, %v, want mode %v", name, fi.Mode(), err, want)
		}
	}
	if err := Start(r.dir, Job{Script: "true"}, supervisorArgv(r.dir, time.Second, MaxSpool, os.DevNull)); !errors.Is(err, ErrUsed) {
		t.Errorf("a second Start on a finished directory: %v", err)
	}
}

// A value split across two writes and one with a newline are masked; a
// 3-byte value is left alone.
func TestRunMasksValues(t *testing.T) {
	job := Job{
		Script: `printf 'a %.6s' "$TOKEN"; sleep 0.2; printf '%s b\n' "${TOKEN#??????}"; printf '%s\n' "$NL" "$SHORT"`,
		Env:    []Var{{"TOKEN", NewValue("s3cr3t-value")}, {"NL", NewValue("one\ntwo")}, {"SHORT", NewValue("abc")}},
	}
	r := start(t, job, time.Second, MaxSpool)
	if o := r.wait(t); o.ExitCode != 0 {
		t.Errorf("outcome %+v", o)
	}
	if got, want := r.output(t), "a [masked] b\n[masked]\nabc\n"; got != want {
		t.Errorf("output %q, want %q", got, want)
	}
}

// A command can spool as much as the Control Room keeps of one stream, past
// the 16 MiB that was once the cap.
func TestRunSpoolsUpToTheStreamCap(t *testing.T) {
	if MaxSpool != 64<<20 {
		t.Errorf("MaxSpool = %d, want 64 MiB", MaxSpool)
	}
	const printed = 17 << 20
	r := start(t, Job{Script: fmt.Sprintf("head -c %d /dev/zero", printed), Timeout: 20 * time.Second}, time.Second, MaxSpool)
	if o := r.wait(t); o.ExitCode != 0 || o.TimedOut || o.Truncated {
		t.Errorf("outcome %+v", o)
	}
	if got := len(r.output(t)); got != printed {
		t.Errorf("spool holds %d bytes, want %d", got, printed)
	}
}

// Past the cap the supervisor keeps draining, so the command finishes
// normally, and records the truncation.
func TestRunCapsTheSpool(t *testing.T) {
	r := start(t, Job{Script: "head -c 262144 /dev/zero; echo done", Timeout: 20 * time.Second}, time.Second, 4096)
	o := r.wait(t)
	if o.ExitCode != 0 || o.TimedOut || !o.Truncated {
		t.Errorf("outcome %+v", o)
	}
	if got := len(r.output(t)); got != 4096 {
		t.Errorf("spool holds %d bytes, want 4096", got)
	}
}

func TestRunTimesOut(t *testing.T) {
	r := start(t, Job{Script: "exec sleep 10", Timeout: 200 * time.Millisecond}, 5*time.Second, MaxSpool)
	if o := r.wait(t); !o.TimedOut || o.Killed || o.ExitCode != 124 {
		t.Errorf("outcome %+v", o)
	}
}

// A command that ignores the cancellation is given up on after the grace,
// and a process a finished command left holding the pipe is not waited for.
func TestRunStopsWaitingAfterTheGrace(t *testing.T) {
	began := time.Now()
	deaf := start(t, Job{Argv: []string{"ignore-ctx", "sleep", "5"}, Timeout: 100 * time.Millisecond}, 200*time.Millisecond, MaxSpool)
	left := start(t, Job{Script: "sleep 5 & echo left"}, 200*time.Millisecond, MaxSpool)
	if o := deaf.wait(t); !o.TimedOut || o.ExitCode != 124 {
		t.Errorf("deaf to cancellation: %+v", o)
	}
	if o := left.wait(t); o.TimedOut || o.ExitCode != 0 || left.output(t) != "left\n" {
		t.Errorf("left a process behind: %+v, output %q", o, left.output(t))
	}
	if d := time.Since(began); d > 4*time.Second {
		t.Errorf("the supervisors waited %v for processes they gave up on", d)
	}
}

// Stop sends SIGTERM to a running supervisor, which records killed, and is a
// no-op once it has finished.
func TestStopKillsARunningCommand(t *testing.T) {
	r := start(t, Job{Script: "echo started; exec sleep 10"}, 5*time.Second, MaxSpool)
	for deadline := time.Now().Add(10 * time.Second); r.output(t) == "" && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	if st, err := Inspect(r.dir); st.Status != Running || err != nil {
		t.Fatalf("Inspect = %+v, %v", st, err)
	}
	if err := Stop(r.dir); err != nil {
		t.Fatal(err)
	}
	if o := r.wait(t); !o.Killed || o.TimedOut || o.ExitCode != 143 {
		t.Errorf("outcome %+v", o)
	}
	if err := Stop(r.dir); err != nil {
		t.Errorf("Stop on a finished command: %v", err)
	}
}

// The supervisor runs on after the process that started it has exited.
func TestSupervisorOutlivesItsLauncher(t *testing.T) {
	tmp := t.TempDir()
	r, release := run{dir: filepath.Join(tmp, "job")}, filepath.Join(tmp, "release")
	exe, _ := os.Executable()
	// The command waits for the test and not for a time: the launcher can take
	// a second to exit, as a -race binary does. It gives up after 20 s.
	script := fmt.Sprintf(`i=0; until [ -e '%s' ] || [ $i -ge 400 ]; do sleep 0.05; i=$((i+1)); done; echo survived`, release)
	if out, err := exec.Command(exe, launchArg, r.dir, script).CombinedOutput(); err != nil {
		t.Fatalf("launcher: %v %s", err, out)
	}
	if st, err := Inspect(r.dir); st.Status != Running || err != nil {
		t.Fatalf("after the launcher exited, Inspect = %+v, %v", st, err)
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if o := r.wait(t); o.ExitCode != 0 || r.output(t) != "survived\n" {
		t.Errorf("outcome %+v, output %q", o, r.output(t))
	}
}

// A pid file names a process that is alive with the recorded start time
// (running), one that has exited, or a live process that reuses the pid with
// another start time (both lost).
func TestInspectTellsARecordedPidFromAReusedOne(t *testing.T) {
	gone := exec.Command("true")
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	selfStart, err := proc.StartTime(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		pid  string
		want Status
	}{
		{"", Lost},
		{strconv.Itoa(os.Getpid()) + " " + selfStart, Running},
		{strconv.Itoa(os.Getpid()) + " 1", Lost},
		{strconv.Itoa(gone.Process.Pid) + " " + selfStart, Lost},
	} {
		dir := filepath.Join(t.TempDir(), "job")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if tc.pid != "" {
			if err := os.WriteFile(filepath.Join(dir, pidName), []byte(tc.pid+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if st, err := Inspect(dir); st.Status != tc.want || err != nil {
			t.Errorf("pid %q: Inspect = %+v, %v, want %s", tc.pid, st, err, tc.want)
		}
		if tc.want == Lost {
			if err := Stop(dir); err != nil {
				t.Errorf("pid %q: Stop = %v", tc.pid, err)
			}
		}
	}
}

// A supervisor that ends without an outcome is lost, also while the agent
// that started it lives on, which must reap it.
func TestInspectFindsALostSupervisor(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "job")
	if err := Start(dir, Job{Script: "true"}, []string{"sh", "-c", "cat >/dev/null"}); err != nil {
		t.Fatal(err)
	}
	st, err := Inspect(dir)
	for deadline := time.Now().Add(5 * time.Second); st.Status != Lost && err == nil && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
		st, err = Inspect(dir)
	}
	if st.Status != Lost || err != nil {
		t.Errorf("Inspect = %+v, %v, want lost", st, err)
	}
}

// A symlink, a directory open to others, and one that has held a command are
// refused before anything is launched, and nothing is written through them.
func TestStartRefusesADirectory(t *testing.T) {
	base := t.TempDir()
	mkdir := func(name string, mode os.FileMode, file string) string {
		d := filepath.Join(base, name)
		if err := os.Mkdir(d, 0o700); err != nil || os.Chmod(d, mode) != nil {
			t.Fatal(err)
		}
		if file != "" {
			_ = os.WriteFile(filepath.Join(d, file), []byte("1 1\n"), 0o600)
		}
		return d
	}
	target, link := mkdir("target", 0o700, ""), filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{link, mkdir("wide", 0o750, ""), mkdir("used", 0o700, pidName), mkdir("done", 0o700, exitName)} {
		probe := filepath.Join(base, "probe")
		if err := Start(dir, Job{Script: "true"}, supervisorArgv(dir, time.Second, MaxSpool, probe)); err == nil {
			t.Errorf("Start in %s succeeded", filepath.Base(dir))
		}
		if _, err := os.Stat(probe); err == nil {
			t.Errorf("Start in %s launched a supervisor", filepath.Base(dir))
		}
	}
	if entries, _ := os.ReadDir(target); len(entries) != 0 {
		t.Errorf("the symlink's target holds %d files", len(entries))
	}
}

// No value is put anywhere but the pipe: not in the supervisor's argv, not in
// its environment where the agent's own holds it under another name, not in
// any file of the directory, any returned error, or the printed, logged or
// marshalled job. A name the runtime reads for itself is the one place a value
// the agent's environment held stays (TestLaunchEnvKeepsWhatTheRuntimeReads).
func TestNoValueIsPutOutsideThePipe(t *testing.T) {
	secret := fmt.Sprintf("tok-%d-%d", os.Getpid(), time.Now().UnixNano())
	t.Setenv("AGENT_HELD", secret)
	env := []Var{{"TOKEN", NewValue(secret)}}
	r := start(t, Job{Script: `echo "$TOKEN"; exit 2`, Env: env}, time.Second, MaxSpool)
	r.wait(t)
	failed := start(t, Job{Argv: []string{"/nonexistent/command"}, Env: env}, time.Second, MaxSpool)
	if o := failed.wait(t); o.Failure != failNotStarted || o.ExitCode != -1 {
		t.Errorf("a command that could not start: %+v", o)
	}

	var seen []string
	for _, rr := range []run{r, failed} {
		b, err := os.ReadFile(rr.probe)
		if err != nil {
			t.Fatal(err)
		}
		seen = append(seen, "probe: "+string(b))
		entries, _ := os.ReadDir(rr.dir)
		for _, e := range entries {
			b, _ := os.ReadFile(filepath.Join(rr.dir, e.Name()))
			seen = append(seen, e.Name()+": "+string(b))
		}
	}
	bad := Job{Script: "x", Argv: []string{"y"}, Env: env}
	seen = append(seen, "Start: "+Start(t.TempDir(), bad, []string{"true"}).Error())
	seen = append(seen, "Run: "+Run(context.Background(), t.TempDir(), strings.NewReader(`{"env":[{"name":"T","value":"`+secret+`"}],"x":`), shellExec).Error())
	var wire bytes.Buffer
	_ = writeJob(&wire, Job{Script: "true", Env: env})
	seen = append(seen, "Run unclaimed: "+Run(context.Background(), t.TempDir(), &wire, shellExec).Error())
	_, err := json.Marshal(bad)
	seen = append(seen, "Marshal: "+err.Error())
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("job", "job", bad, "value", env[0].Value)
	seen = append(seen, fmt.Sprintf("%v %+v %#v %s %q %x", bad, bad, bad, env[0].Value, env[0].Value, env[0].Value), logged.String())
	for _, s := range seen {
		if strings.Contains(s, secret) {
			t.Errorf("a value leaked: %q", s)
		}
	}
}

// Of several Starts at once on one directory, one runs the command and the
// rest are told the directory is used. None publishes another's pid.
func TestConcurrentStartsRunTheCommandOnce(t *testing.T) {
	r := run{dir: filepath.Join(t.TempDir(), "job")}
	errs := make(chan error)
	const n = 8
	for range n {
		go func() {
			errs <- Start(r.dir, Job{Script: "echo once"}, supervisorArgv(r.dir, time.Second, MaxSpool, os.DevNull))
		}()
	}
	started := 0
	for range n {
		if err := <-errs; err == nil {
			started++
		} else if !errors.Is(err, ErrUsed) {
			t.Errorf("a Start that lost: %v, want ErrUsed", err)
		}
	}
	if started != 1 {
		t.Fatalf("%d Starts succeeded, want 1", started)
	}
	if o := r.wait(t); o.ExitCode != 0 || r.output(t) != "once\n" {
		t.Errorf("outcome %+v, output %q", o, r.output(t))
	}
}

// termReader sends this process SIGTERM when it is first read, which is the
// moment the supervisor reads its job.
type termReader struct {
	io.Reader
	sent bool
}

func (r *termReader) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		time.Sleep(50 * time.Millisecond) // for the signal to be delivered
	}
	return r.Reader.Read(p)
}

// A Stop that comes before the job is read is recorded as a command that was
// not started, neither lost nor killed. Uncaught, the SIGTERM would end this
// test binary.
func TestStopBeforeTheJobIsReadIsRecorded(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "job")
	root, err := openDir(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := claim(root, os.Getpid()); err != nil {
		t.Fatal(err)
	}
	var pipe bytes.Buffer
	if err := writeJob(&pipe, Job{Script: "echo ran"}); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), dir, &termReader{Reader: &pipe}, func(context.Context, Job, *os.File) (int, error) {
		t.Error("the command was started after the stop")
		return 0, nil
	}); err != nil {
		t.Fatal(err)
	}
	st, err := Inspect(dir)
	if o := st.Outcome; err != nil || st.Status != Finished || o.Killed || o.Failure != failNotStarted || o.ExitCode != -1 {
		t.Errorf("Inspect = %+v, %v; want finished, not started, -1", st, err)
	}
	if out, _, _ := ReadOutput(dir, 0, 100); len(out) != 0 {
		t.Errorf("the command ran: %q", out)
	}
}

// A Stop that comes while the ExecFunc still prepares the command, which it
// then does not start, is recorded as a command that was not started too.
func TestStopBeforeTheCommandStartsIsNotRecordedAsKilled(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "job")
	root, err := openDir(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := claim(root, os.Getpid()); err != nil {
		t.Fatal(err)
	}
	var pipe bytes.Buffer
	if err := writeJob(&pipe, Job{Script: "echo ran"}); err != nil {
		t.Fatal(err)
	}
	// Run's ctx stands in for the stop: it ends the command as SIGTERM does.
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	if err := Run(ctx, dir, &pipe, func(ectx context.Context, job Job, out *os.File) (int, error) {
		stop()
		<-ectx.Done()
		return shellExec(ectx, job, out)
	}); err != nil {
		t.Fatal(err)
	}
	st, err := Inspect(dir)
	if o := st.Outcome; err != nil || st.Status != Finished || o.Killed || o.Failure != failNotStarted || o.ExitCode != -1 {
		t.Errorf("Inspect = %+v, %v; want finished, not started, -1", st, err)
	}
}

// A timeout that comes before the command starts is recorded as not started,
// as a stop then is, and not as a timeout of a command that ran.
func TestTimeoutBeforeTheCommandStartsIsNotRecordedAsTimedOut(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "job")
	root, err := openDir(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := claim(root, os.Getpid()); err != nil {
		t.Fatal(err)
	}
	var pipe bytes.Buffer
	if err := writeJob(&pipe, Job{Script: "echo ran", Timeout: 10 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), dir, &pipe, func(ectx context.Context, job Job, out *os.File) (int, error) {
		// The timeout fires while the runtime is being prepared.
		<-ectx.Done()
		return shellExec(ectx, job, out)
	}); err != nil {
		t.Fatal(err)
	}
	st, err := Inspect(dir)
	if o := st.Outcome; err != nil || st.Status != Finished || o.TimedOut || o.Failure != failNotStarted || o.ExitCode != -1 {
		t.Errorf("Inspect = %+v, %v; want finished, not started, -1", st, err)
	}
}

// runPreStart runs a job under Run in this process, with before ahead of it,
// and returns the outcome and whether the command was started.
func runPreStart(t *testing.T, before PreStart) (Outcome, bool) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "job")
	root, err := openDir(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := claim(root, os.Getpid()); err != nil {
		t.Fatal(err)
	}
	var pipe bytes.Buffer
	if err := writeJob(&pipe, Job{Script: "echo ran"}); err != nil {
		t.Fatal(err)
	}
	ran := false
	if err := Run(context.Background(), dir, &pipe, func(context.Context, Job, *os.File) (int, error) {
		ran = true
		return 0, nil
	}, before); err != nil {
		t.Fatal(err)
	}
	st, err := Inspect(dir)
	if err != nil || st.Status != Finished {
		t.Fatalf("Inspect = %+v, %v; want finished", st, err)
	}
	return st.Outcome, ran
}

// A Stop's SIGTERM that comes during a PreStart is caught, ends its context,
// and is recorded as a command that was not started.
func TestASigtermDuringAPreStartIsRecordedAsNotStarted(t *testing.T) {
	cancelled := false
	o, ran := runPreStart(t, func(ctx context.Context) error {
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			cancelled = true
			return context.Cause(ctx)
		case <-time.After(2 * time.Second):
			return errors.New("the signal did not end the context")
		}
	})
	if !cancelled {
		t.Error("the stop did not end the PreStart's context")
	}
	if ran || o.Killed || o.TimedOut || o.ExitCode != -1 || o.Failure != failNotStarted {
		t.Errorf("outcome %+v, ran %v; want not started", o, ran)
	}
}

// A PreStart that fails keeps the command from starting, and says why.
func TestAFailedPreStartIsRecordedWithItsReason(t *testing.T) {
	o, ran := runPreStart(t, func(context.Context) error { return errors.New("not now") })
	if ran || o.ExitCode != -1 || o.Failure != failNotStarted+": not now" {
		t.Errorf("outcome %+v, ran %v; want not started, with the reason", o, ran)
	}
}

// Start refuses what would only fail, or change, inside the supervisor.
func TestStartRefusesAJobItCannotCarry(t *testing.T) {
	abs := filepath.Join(t.TempDir(), "job")
	used := filepath.Join(t.TempDir(), "used")
	if err := os.Mkdir(used, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(used, outName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		dir  string
		job  Job
		want string
	}{
		"a relative directory":     {"job", Job{Script: "true"}, "absolute"},
		"only an old spool":        {used, Job{Script: "true"}, "already holds"},
		"an argument not in UTF-8": {abs, Job{Argv: []string{"echo", "caf\xe9"}}, "UTF-8"},
		"a script not in UTF-8":    {abs, Job{Script: "echo \xff"}, "UTF-8"},
		"a value not in UTF-8":     {abs, Job{Script: "true", Env: []Var{{"A", NewValue("ab\xffcdef")}}}, "UTF-8"},
	} {
		if err := Start(tc.dir, tc.job, []string{"/nonexistent"}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q in it", name, err, tc.want)
		}
	}
	if _, err := os.Stat(abs); err == nil {
		t.Error("a refused job left its directory behind")
	}
}

// A lost command that never began is told from one that did, so a caller may
// start the first again elsewhere.
func TestInspectSaysWhetherALostCommandBegan(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "job")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if st, err := Inspect(dir); err != nil || st.Status != Lost || st.Began {
		t.Errorf("before the spool is opened: %+v, %v", st, err)
	}
	if err := os.WriteFile(filepath.Join(dir, outName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := Inspect(dir); err != nil || st.Status != Lost || !st.Began {
		t.Errorf("after it is: %+v, %v", st, err)
	}
}

// The outcome is whichever of the timeout and the stop came first: the other,
// landing in the grace the first began, does not change it.
func TestTheFirstOfTimeoutAndStopIsRecorded(t *testing.T) {
	for _, tc := range []struct {
		name      string
		stopFirst bool
		timedOut  bool
		code      int
	}{
		{"stop after the timeout", false, true, 124},
		{"timeout after the stop", true, false, 143},
	} {
		dir := filepath.Join(t.TempDir(), "job")
		root, err := openDir(dir, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := claim(root, os.Getpid()); err != nil {
			t.Fatal(err)
		}
		root.Close()
		var pipe bytes.Buffer
		if err := writeJob(&pipe, Job{Script: "true", Timeout: 20 * time.Millisecond}); err != nil {
			t.Fatal(err)
		}
		// Run's ctx stands in for the stop: it ends the command as SIGTERM does.
		ctx, stop := context.WithCancel(context.Background())
		err = Run(ctx, dir, &pipe, func(ectx context.Context, _ Job, _ *os.File) (int, error) {
			if tc.stopFirst {
				stop()
				<-ectx.Done()
				// Return only once the timeout is due as well.
				deadline, _ := ectx.Deadline()
				time.Sleep(time.Until(deadline) + time.Millisecond)
			} else {
				<-ectx.Done()
				stop()
			}
			return 0, nil
		})
		stop()
		if err != nil {
			t.Fatal(err)
		}
		st, err := Inspect(dir)
		if o := st.Outcome; err != nil || o.TimedOut != tc.timedOut || o.Killed == tc.timedOut || o.ExitCode != tc.code {
			t.Errorf("%s: Inspect = %+v, %v", tc.name, st, err)
		}
	}
}
