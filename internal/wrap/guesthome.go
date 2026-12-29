package wrap

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/brig-sh/brig/internal/runtime"
)

// What brig writes into the guest home, now that the home is in the guest.
//
// The home is a directory on the sandbox's own disk, so nothing on the host
// names a file in it, and brig writes each of its own files there with an
// exec. Every exec here runs as the image's own user, the account the agent
// runs as, so the files are the agent's to read and no chown is needed. None
// of them holds a secret: a credential goes into a tmpfs, by
// writeSecretFiles, and never here.
//
// A file at a path the profile keeps across boots is not written here. It is
// on the host, in the persist directory, and brig writes it there through the
// root before the boot. See Config.persisted.
//
// deliverHomeFiles runs after every boot and on every command that finds the
// sandbox up, which is how a change on the host, a new git host or a skill
// added since, reaches a sandbox that is running.

// guestHomeScript creates the home $1 when the image has none there.
//
// As the image's user: a home root made would not be the agent's to write.
// An image whose user cannot create it fails here, with the directory named,
// and not later in whatever the agent first writes.
const guestHomeScript = `[ -d "$1" ] || mkdir -p -- "$1"`

// ensureGuestHome makes sure the profile's guestHome is a directory in the
// guest. An image built for the profile has it. The ubuntu profile, or a
// profile that names its own image, may name a home the image does not ship.
func (c *Config) ensureGuestHome() error {
	home := c.Profile.GuestHome
	if home == "" {
		return nil
	}
	if _, err := c.Runtime.Output(runtime.ExecSpec{Name: c.VMName,
		Cmd: []string{"sh", "-c", guestHomeScript, "sh", home}}); err != nil {
		return fmt.Errorf("the image has no home directory %s for its user, and it could not "+
			"be created: %w. Set guestHome: in the profile to the home of the image's user", home, err)
	}
	return nil
}

// deliverHomeFiles writes brig's own files into the guest home: the git
// plumbing, and the onboarding seed and host configuration of a profile that
// does not keep them across boots.
func (c *Config) deliverHomeFiles() error {
	if c.Profile.GuestHome == "" {
		return nil
	}
	if err := c.deliverGitFiles(); err != nil {
		return err
	}
	if err := c.deliverOnboarding(); err != nil {
		return err
	}
	return c.deliverHostConfig()
}

// gitFilesScript writes the credential helper ($2) and the managed gitconfig
// ($3) into the home $1, and wires the gitconfig into the user's own with the
// include path $4.
//
// Each file is written under another name and renamed into place, so a git
// that another exec started never reads half of one.
//
// The include is added by git itself, which is also what says whether it is
// there: git reads its own file, with line continuations and subsections, the
// way it will read it when it runs. Without git in the image nothing reads a
// gitconfig, so nothing is wired, and a git installed later is wired by the
// next brig command.
const gitFilesScript = `set -eu
cd -- "$1"
put() {
  rm -f -- "$1.brig-new"
  printf '%s' "$3" > "$1.brig-new"
  chmod "$2" "$1.brig-new"
  mv -f -- "$1.brig-new" "$1"
}
put ` + credentialHelper + ` 0755 "$2"
put ` + managedGitconfig + ` 0644 "$3"
command -v git >/dev/null 2>&1 || exit 0
HOME=$1
export HOME
if git config --global --get-all include.path 2>/dev/null | grep -qxF -- "$4"; then
  exit 0
fi
git config --global --add include.path "$4"`

// deliverGitFiles writes the two managed git files into the guest home and
// wires them into the guest's own .gitconfig, once.
//
// Both files are written on every command so an upgrade, or a change to
// BRIG_GIT_HOSTS, takes effect in a sandbox that is up. Neither holds a
// secret, so both travel in argv: the token is in the environment of the exec
// that runs git, and the helper reads it there.
func (c *Config) deliverGitFiles() error {
	if !c.GitConfig {
		return nil
	}
	if _, err := c.Runtime.Output(runtime.ExecSpec{Name: c.VMName,
		Cmd: []string{"sh", "-c", gitFilesScript, "sh", c.Profile.GuestHome,
			credentialHelperScript, c.managedGitconfig(), includePath}}); err != nil {
		return fmt.Errorf("could not write the git configuration into %s in the sandbox: %w",
			c.Profile.GuestHome, err)
	}
	return nil
}

// onboardingSeedScript creates the state file $1 from stdin when nothing is
// there. set -C creates with O_EXCL, so a file the agent wrote between the
// test and the write is kept, and the exec fails instead of replacing it.
const onboardingSeedScript = `set -eu
umask 077
if [ -e "$1" ] || [ -L "$1" ]; then
  cat >/dev/null
  exit 0
fi
mkdir -p -- "${1%/*}"
set -C
cat > "$1"`

// onboardingSeed is the state file brig creates for a new home: the profile's
// seed, and the trust entry of the directory this run starts in.
func (c *Config) onboardingSeed() ([]byte, error) {
	ob := c.Profile.Onboarding
	doc := maps.Clone(ob.Seed)
	if doc == nil {
		doc = map[string]any{}
	}
	if c.TrustWorkspace && ob.TrustKey[0] != "" {
		group, _ := doc[ob.TrustKey[0]].(map[string]any)
		group = maps.Clone(group)
		if group == nil {
			group = map[string]any{}
		}
		group[c.trustKey()] = map[string]any{ob.TrustKey[1]: true}
		doc[ob.TrustKey[0]] = group
	}
	blob, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return append(blob, '\n'), nil
}

// deliverOnboarding seeds the agent's state file in the guest, for a profile
// that does not keep that file across boots.
//
// The home is new at every boot, so the file is created at every boot, with
// the trust entry of this run's directory already in it. A file that is
// there belongs to the agent and is left alone, as seedOnboarding leaves one
// on the host.
func (c *Config) deliverOnboarding() error {
	ob := c.Profile.Onboarding
	if ob == nil || ob.File == "" || c.persisted(ob.File) {
		return nil
	}
	blob, err := c.onboardingSeed()
	if err != nil {
		return err
	}
	target := c.mountTarget(ob.File)
	if err := c.Runtime.Feed(runtime.ExecSpec{Name: c.VMName,
		Cmd:   []string{"sh", "-c", onboardingSeedScript, "sh", target},
		Stdin: bytes.NewReader(blob)}); err != nil {
		return fmt.Errorf("could not seed %s in the sandbox: %w", target, err)
	}
	return nil
}

// hostConfigScript unpacks the archive on stdin beside the directory $1 and
// moves in each top entry that $1 does not have.
//
// Entry by entry, and only what is missing, which is the rule seedHostConfig
// keeps on the host: a skill the guest already has is the guest's, and a skill
// added on the host later still arrives. The comparison is made here, in the
// guest, so no answer has to come back before the write.
const hostConfigScript = `set -eu
dst=$1
mkdir -p -- "$dst"
tmp="$dst/.brig-seed.$$"
rm -rf -- "$tmp"
mkdir -- "$tmp"
tar -x -f - -C "$tmp"
for e in "$tmp"/* "$tmp"/.[!.]* "$tmp"/..?*; do
  [ -e "$e" ] || [ -L "$e" ] || continue
  n=${e##*/}
  if [ -e "$dst/$n" ] || [ -L "$dst/$n" ]; then
    continue
  fi
  mv -- "$e" "$dst/$n"
done
rm -rf -- "$tmp"`

// deliverHostConfig copies the host's agent configuration, which --skills
// asked for, into the guest home, for each directory the profile does not
// keep across boots. A kept one is seeded on the host. See seedHostConfig.
func (c *Config) deliverHostConfig() error {
	for _, seed := range c.HostConfig {
		if c.persisted(seed.Rel) {
			continue
		}
		blob, n, err := tarTree(seed.Host)
		if err != nil {
			return fmt.Errorf("cannot read %s: %w", seed.Host, err)
		}
		if n == 0 {
			continue
		}
		target := c.mountTarget(filepath.ToSlash(seed.Rel))
		if l, ok := c.Runtime.(runtime.FeedLimiter); ok && l.MaxFeed() > 0 && len(blob) > l.MaxFeed() {
			return fmt.Errorf("%s is %d bytes packed and this version of %s takes at most %d in "+
				"one exec, so brig cannot copy it into the sandbox; install a newer %s",
				seed.Host, len(blob), c.Runtime.Kind(), l.MaxFeed(), c.Runtime.Kind())
		}
		if err := c.Runtime.Feed(runtime.ExecSpec{Name: c.VMName,
			Cmd:     []string{"sh", "-c", hostConfigScript, "sh", target},
			Stdin:   bytes.NewReader(blob),
			Timeout: 2 * time.Minute}); err != nil {
			return fmt.Errorf("could not copy %s into %s in the sandbox: %w", seed.Host, target, err)
		}
	}
	return nil
}

// tarTree packs the entries of the host directory dir, without dir itself,
// and returns the archive and how many entries it holds. A directory that is
// gone packs nothing: it was there when the projection was resolved, and that
// is not worth failing a boot over.
//
// The rules are copyTree's. A symlink is packed as a symlink, never followed:
// a skill that points somewhere is the author's business, and resolving it
// here would copy in whatever it aimed at. Sockets, devices and the like are
// left out. The host's ownership is left out too, so the files belong to
// whoever unpacks them.
func tarTree(dir string) ([]byte, int, error) {
	if _, err := os.Stat(dir); err != nil {
		return nil, 0, nil
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	n := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil || rel == "." {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		link := ""
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			if link, err = os.Readlink(p); err != nil {
				return err
			}
		case info.IsDir(), info.Mode().IsRegular():
		default:
			return nil
		}
		hdr, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if info.IsDir() {
			hdr.Name += "/"
		}
		hdr.Uid, hdr.Gid, hdr.Uname, hdr.Gname = 0, 0, "", ""
		hdr.Format = tar.FormatPAX
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		n++
		if !info.Mode().IsRegular() {
			return nil
		}
		blob, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		_, err = tw.Write(blob)
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	if err := tw.Close(); err != nil {
		return nil, 0, err
	}
	return buf.Bytes(), n, nil
}

// homeRel returns rel as the user reads it, a path in the guest home.
func homeRel(rel string) string { return "~/" + strings.TrimPrefix(slashClean(rel), "./") }
