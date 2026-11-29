package wrap

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// hostnameHashLen is how many hex digits of the sandbox's hash end its host
// name.
const hostnameHashLen = 8

// maxHostnameLen is the longest DNS label, and so the longest host name.
const maxHostnameLen = 63

// hostnameKeyName is the file in the state directory that holds the key of
// the hash in a guest's host name.
const hostnameKeyName = "hostname.key"

// hostnameKeyLen is the size of that key, in bytes.
const hostnameKeyLen = 32

// sandboxHostname returns the guest's host name for the sandbox vmName, with
// its guest home at workspace on the host. It is the name without the "brig-"
// prefix, then the first hex digits of an HMAC of both under key.
// claude@refactor, whose sandbox is brig-claude-code-refactor, is
// claude-code-refactor-1a2b3c4d. The same sandbox keeps its host name across
// runs, and the same name in another workspace gets another one.
//
// The hash is keyed because the guest knows its sandbox name, and the home
// path has a predictable shape. Without a key, a guest could test guesses of
// the host's user name against the hash.
//
// It is one DNS label: anything but a lowercase letter, a digit or '-' turns
// into '-', since a dot or a ':' would also split the kernel's ip= argument.
// A name with nothing left of it is brig-<hash>, so a host name never starts
// with a digit and is never all digits.
func sandboxHostname(key []byte, vmName, workspace string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(vmName + "\x00" + workspace))
	hash := hex.EncodeToString(mac.Sum(nil))[:hostnameHashLen]

	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimPrefix(vmName, "brig-")) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if s := b.String(); s != "" && !strings.HasSuffix(s, "-") {
			b.WriteByte('-')
		}
	}
	name := b.String()
	if max := maxHostnameLen - 1 - hostnameHashLen; len(name) > max {
		name = name[:max]
	}
	name = strings.TrimRight(name, "-")
	if name == "" {
		name = "brig"
	}
	return name + "-" + hash
}

// guestHostname returns sandboxHostname under this host's key, or "" when
// the key cannot be read or created. The guest then keeps the runtime's
// default name.
func guestHostname(vmName, workspace string) string {
	key, err := hostnameKey()
	if err != nil {
		return ""
	}
	return sandboxHostname(key, vmName, workspace)
}

// hostnameKey returns this host's key for the hash in a guest's host name,
// and creates it on first use.
//
// A new key is written to a temporary file and linked into place. The link
// fails when another brig created the key first, and both then read the
// same key.
func hostnameKey() ([]byte, error) {
	path, err := indexPath(hostnameKeyName)
	if err != nil {
		return nil, err
	}
	key, err := readHostnameKey(path)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return key, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	key = make([]byte, hostnameKeyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	// CreateTemp makes the file 0600.
	tmp, err := os.CreateTemp(dir, "."+hostnameKeyName+"-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(key); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	if err := os.Link(tmp.Name(), path); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	return readHostnameKey(path)
}

// readHostnameKey reads the key at path, and refuses a file of another size.
func readHostnameKey(path string) ([]byte, error) {
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(key) != hostnameKeyLen {
		return nil, fmt.Errorf("%s holds %d bytes, not a %d-byte key", path, len(key), hostnameKeyLen)
	}
	return key, nil
}
