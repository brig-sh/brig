package wrap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// testKey is a fixed key, so a test can compare two host names.
var testKey = bytes.Repeat([]byte{0x5a}, hostnameKeyLen)

func TestSandboxHostnameIsTheNameAndAHash(t *testing.T) {
	got := sandboxHostname(testKey, "brig-claude-code-refactor", "/Users/u/.brig/homes/brig-claude-code-refactor")
	if !regexp.MustCompile(`^claude-code-refactor-[0-9a-f]{8}$`).MatchString(got) {
		t.Fatalf("sandboxHostname = %q, want claude-code-refactor-<8 hex>", got)
	}
	if again := sandboxHostname(testKey, "brig-claude-code-refactor", "/Users/u/.brig/homes/brig-claude-code-refactor"); again != got {
		t.Errorf("the same sandbox got %q, then %q", got, again)
	}
	if other := sandboxHostname(testKey, "brig-claude-code-refactor", "/Users/u/other/home"); other == got {
		t.Errorf("another workspace got the same host name %q", got)
	}
}

func TestSandboxHostnameIsOneDNSLabel(t *testing.T) {
	for _, name := range []string{
		"brig-claude",
		"My.Sandbox:1",
		"brig-" + strings.Repeat("x", 100),
		"brig-" + strings.Repeat("a-", 40),
		"---",
		"brig-",
	} {
		got := sandboxHostname(testKey, name, "/w")
		if !dnsLabel.MatchString(got) {
			t.Errorf("sandboxHostname(%q) = %q, not one DNS label", name, got)
		}
	}
	if got := sandboxHostname(testKey, "My.Sandbox:1", "/w"); !strings.HasPrefix(got, "my-sandbox-1-") {
		t.Errorf("sandboxHostname(My.Sandbox:1) = %q, want my-sandbox-1-<hash>", got)
	}
	// A name with nothing left of it would leave the hash alone, which can be
	// all digits.
	for _, name := range []string{"brig-", "---", "brig-.:"} {
		if got := sandboxHostname(testKey, name, "/w"); !regexp.MustCompile(`^brig-[0-9a-f]{8}$`).MatchString(got) {
			t.Errorf("sandboxHostname(%q) = %q, want brig-<8 hex>", name, got)
		}
	}
}

// The guest knows its sandbox name, and the home path has a predictable
// shape. A guest that hashes a guessed home must not find the hash in its
// host name, and another host's key gives another name.
func TestSandboxHostnameDoesNotRevealTheHome(t *testing.T) {
	const vm, home = "brig-claude-code-refactor", "/Users/alice/.brig/homes/brig-claude-code-refactor"
	got := sandboxHostname(testKey, vm, home)
	guess := sha256.Sum256([]byte(vm + "\x00" + home))
	if strings.HasSuffix(got, "-"+hex.EncodeToString(guess[:])[:hostnameHashLen]) {
		t.Errorf("host name %q carries the unkeyed hash of the home", got)
	}
	other := bytes.Repeat([]byte{0xa5}, hostnameKeyLen)
	if sandboxHostname(other, vm, home) == got {
		t.Errorf("two keys gave the same host name %q", got)
	}
}

func TestHostnameKeyIsCreatedOnceAndPrivate(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_STATE_DIR", dir)

	var wg sync.WaitGroup
	keys := make([][]byte, 8)
	errs := make([]error, 8)
	for i := range keys {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			keys[i], errs[i] = hostnameKey()
		}(i)
	}
	wg.Wait()
	for i := range keys {
		if errs[i] != nil {
			t.Fatalf("hostnameKey: %v", errs[i])
		}
		if !bytes.Equal(keys[i], keys[0]) {
			t.Fatalf("two runs got two keys")
		}
	}
	if len(keys[0]) != hostnameKeyLen {
		t.Fatalf("key is %d bytes, want %d", len(keys[0]), hostnameKeyLen)
	}
	info, err := os.Stat(filepath.Join(dir, hostnameKeyName))
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("key file mode %o, want 600", mode)
	}
	again, err := hostnameKey()
	if err != nil || !bytes.Equal(again, keys[0]) {
		t.Errorf("a later run got another key (err %v)", err)
	}
	leftovers, _ := filepath.Glob(filepath.Join(dir, "."+hostnameKeyName+"-*"))
	if len(leftovers) != 0 {
		t.Errorf("temporary key files left behind: %v", leftovers)
	}
}

// A key file of the wrong size is refused, and the guest keeps the runtime's
// default name rather than a name under a short key.
func TestHostnameKeyRefusesAShortFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_STATE_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, hostnameKeyName), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := hostnameKey(); err == nil {
		t.Error("a 5-byte key was accepted")
	}
	if got := guestHostname("brig-claude-code-refactor", "/w"); got != "" {
		t.Errorf("guestHostname = %q with an unusable key, want none", got)
	}
}
