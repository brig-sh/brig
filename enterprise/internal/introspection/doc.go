// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package introspection turns an enrolled host into an introspection host when
// its deployment grants it: brig host introspection enable.
//
// The deployment grants the introspect capability in the host's lease, and
// describes the bundle to install in a statement of its own, the descriptor,
// signed with the key brig pinned at enrollment. The descriptor is not part of
// the lease: an older brig refuses a lease with a field it does not know, and
// the bundle changes once a release while the lease is fetched on every run.
//
// Enable acts only on a host whose person accepted introspection at login. It
// verifies the descriptor with the pinned key, downloads the bundle and its
// installer into a directory of its own, checks their sizes and digests
// against the descriptor and the publisher's cosign signature over the
// release's checksums, backs up the tree it replaces, runs the installer, and
// writes the warden's Control Room settings. Each external step (the download,
// cosign, the installer, the backup and the warden restart) is an interface,
// so the tests replace them.
//
// On Linux the installer is the bundle's install.sh, handed the tarball. On
// an Apple Silicon Mac it is the package's install-macos.sh, which runs from
// inside the unpacked package (macos.go): Enable unpacks the checked tarball
// into a private directory, refusing links and paths that leave it, runs the
// package's own install-macos.sh only when it is byte for byte the installer
// it checked, and writes the warden's settings under the package's prefix.
// The package carries no brig: Enable records it, and Activate then boots the
// runs of the deployment on the package's hull, introspected (runtime.go).
//
// Every file it writes under the brig tree or the state directory goes through
// an os.Root and is refused when a link stands in its place or in place of a
// directory on its way. The host key goes to the warden only through a 0600
// file, never through an argument or the installer's environment.
package introspection
