package injector

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const fakeGrantValue = "fake-granted-value-for-the-injector-tests"

// A grant request that ends up in a log line or an error does not carry the
// credential there: however it is printed, the value is left out.
func TestAGrantRequestIsPrintedWithoutItsValue(t *testing.T) {
	g := GrantRequest{GrantID: "g-1", Value: fakeGrantValue, ExpiresAt: time.Unix(1700000000, 0)}
	wrapped := struct{ Request GrantRequest }{g}
	for _, s := range []string{
		fmt.Sprint(g), fmt.Sprintf("%v", g), fmt.Sprintf("%+v", g), fmt.Sprintf("%#v", g), fmt.Sprintf("%s", g),
		fmt.Sprintf("%v", &g), fmt.Sprintf("%+v", wrapped), fmt.Sprintf("%#v", wrapped),
		fmt.Errorf("grant %v failed", g).Error(),
	} {
		if strings.Contains(s, fakeGrantValue) {
			t.Errorf("a printed grant request holds its value: %q", s)
		}
		if !strings.Contains(s, "g-1") {
			t.Errorf("a printed grant request does not name the grant: %q", s)
		}
	}
}

// A grant whose sandbox, target or id is not a plain name is refused before
// anything is sent, so the value does not leave the process for a request
// that names another path, and the refusal does not repeat an id that may
// be the value put in the wrong field.
func TestAGrantIsCheckedBeforeItIsSent(t *testing.T) {
	// No broker listens here: a call that was sent would be ErrNotRunning.
	// The directory is a short one, as for every socket test of the package:
	// under t.TempDir() the path is longer than a unix socket path may be on
	// macOS, the dial fails with EINVAL instead of finding no socket, and the
	// last check below fails on every run there.
	dir, err := os.MkdirTemp("", "brk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	c := Client{Socket: filepath.Join(dir, "none.sock")}
	g := GrantRequest{GrantID: "g-1", Value: fakeGrantValue, ExpiresAt: time.Now().Add(time.Hour)}
	bad := g
	bad.GrantID = fakeGrantValue + "/../x"
	for name, call := range map[string]func() error{
		"sandbox with a slash": func() error { _, err := c.GrantRoute("a/b", "inventory", g); return err },
		"route with a slash":   func() error { _, err := c.GrantRoute("brig-a", "a/b", g); return err },
		"route with a query":   func() error { _, err := c.GrantRoute("brig-a", "a?b", g); return err },
		"no route":             func() error { _, err := c.GrantRoute("brig-a", "", g); return err },
		"server with a slash":  func() error { _, err := c.GrantMCP("brig-a", "a/b", g); return err },
		"id with a slash":      func() error { _, err := c.GrantRoute("brig-a", "inventory", bad); return err },
		"ungrant with a slash": func() error { _, err := c.Ungrant("brig-a", "a/b"); return err },
		"ungrant of dots":      func() error { _, err := c.Ungrant("brig-a", ".."); return err },
		"ungrant of a value":   func() error { _, err := c.Ungrant("brig-a", fakeGrantValue+" "); return err },
	} {
		err := call()
		if err == nil || errors.Is(err, ErrNotRunning) {
			t.Errorf("%s: %v, want a refusal before the call", name, err)
			continue
		}
		if strings.Contains(err.Error(), fakeGrantValue) {
			t.Errorf("%s: the refusal repeats the value: %v", name, err)
		}
	}
	// A well-formed grant is sent, and finds no broker.
	if _, err := c.GrantRoute("brig-a", "inventory", g); !errors.Is(err, ErrNotRunning) {
		t.Errorf("a well-formed grant = %v, want ErrNotRunning", err)
	}
}
