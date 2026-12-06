// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
)

// Credential is what a host presents to pull the bundle from a registry. A
// zero Credential pulls anonymously.
type Credential struct {
	// Registry is the host the token is for.
	Registry string
	// Token is a bearer token for Registry. It reaches oras and cosign only
	// through a 0600 registry config file, never through an argument or an
	// environment variable.
	Token string
	// PlainHTTP is set only for the local registry a test build accepts
	// (testsigner_on.go). A pull from ghcr.io is never plain.
	PlainHTTP bool
}

// credentialFor picks the credential for the descriptor's pull reference:
// the short-lived ghcr token the deployment vended beside the descriptor, or
// none, an anonymous pull. The Brig sign-in token is not an input: it never
// reaches a registry.
func credentialFor(b Bundle) Credential {
	m := refPattern.FindStringSubmatch(b.pullRef())
	if m == nil {
		return Credential{}
	}
	host := m[1]
	c := Credential{PlainHTTP: testRegistries[host]}
	if b.Pull.Token != "" {
		c.Registry, c.Token = host, b.Pull.Token
	}
	return c
}

// Puller fetches the files of an OCI artifact into dir. ORASPuller is the one
// Enable uses, as brig pulls its boot assets.
type Puller interface {
	Pull(ctx context.Context, ref string, cred Credential, dir string) error
}

// ImageVerifier checks the publisher's keyless cosign signature on an
// artifact. CosignVerifier is the one Enable uses, as brig checks its boot
// assets.
type ImageVerifier interface {
	VerifyImage(ctx context.Context, ref string, signer Signer, cred Credential) error
}

// ErrDigest is a pulled file whose size or SHA-256 is not what the descriptor
// names.
var ErrDigest = errors.New("the pulled file is not the one the descriptor names")

// ErrNotListed is a file the publisher's checksums.txt does not list with its
// digest.
var ErrNotListed = errors.New("the publisher's checksums do not list the file")

// verifyFile keeps rel under root only when it is a regular file whose size
// and SHA-256 are f's. Anything else is removed, and a link in its place is
// refused without being followed.
func verifyFile(root *os.Root, rel string, f File) error {
	fi, err := root.Lstat(rel)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%w: %s is not in the artifact", ErrDigest, f.Name)
	case err != nil:
		return err
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%w: %s", ErrLinkInPlace, rel)
	}
	in, err := root.Open(rel)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(in, f.Size+1))
	_ = in.Close()
	if err != nil {
		return err
	}
	got := "sha256:" + hex.EncodeToString(h.Sum(nil))
	if n != f.Size || got != f.Digest {
		_ = root.Remove(rel)
		return fmt.Errorf("%w: %s is %d bytes with %s, want %d bytes with %s", ErrDigest, f.Name, n, got, f.Size, f.Digest)
	}
	return nil
}

// checkListed reports whether checksums, in sha256sum's format, lists name
// with digest. A line that names name with another digest is a refusal, not
// a miss.
func checkListed(checksums []byte, name, digest string) error {
	want := strings.TrimPrefix(digest, "sha256:")
	sc := bufio.NewScanner(bytes.NewReader(checksums))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 {
			continue
		}
		if strings.TrimPrefix(fields[1], "*") != name {
			continue
		}
		if fields[0] != want {
			return fmt.Errorf("%w: it lists %s with sha256:%s", ErrNotListed, name, fields[0])
		}
		return nil
	}
	return fmt.Errorf("%w: %s is not in it", ErrNotListed, name)
}

// clearDir removes the regular files directly in rel under root, so a pull
// starts from nothing a previous pull left. A link or a directory there is
// refused.
func clearDir(root *os.Root, rel string) error {
	if err := ensureDirs(root, rel); err != nil {
		return err
	}
	d, err := root.Open(rel)
	if err != nil {
		return err
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := removeFile(root, path.Join(rel, e.Name())); err != nil {
			return err
		}
	}
	return nil
}
