package runtime

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"syscall"
)

// Booting an image that was never built to be a guest.
//
// An ordinary OCI image carries no kernel, so something has to supply one. The
// runtime takes the kernel and initrd as OCI annotations and never from the
// image's own metadata, so that an image cannot nominate a file on the host --
// which is what makes finding them brig's job rather than the image's.
//
// Both hulls read the same two annotations on their command line: hull on
// macOS itself, and urunc from the container's OCI spec on Linux, where hull
// passes them through with --annotation. So the pair below is the whole
// contract, and it is spelled once. On Linux that takes the urunc the runtime bundle builds,
// since no urunc release reads the pair (docs/runtimes.md).
const (
	annotationBootKernel = "com.urunc.unikernel.bootKernel"
	annotationBootInitrd = "com.urunc.unikernel.bootInitrd"

	// The monitor is named too, on Linux only, because urunc's default for an
	// image booted this way is qemu -- and the runtime bundle does not ship
	// qemu. It ships hvi, and a guest kernel with the virtio-mmio devices hvi
	// presents. Left unsaid, a host without a system qemu gets "vmm not found"
	// from the shim, three layers from anything that mentions a monitor, while
	// brig doctor reports the runtime and the boot assets as fine. urunc
	// validates the pair, and hvi with a Linux guest is one it accepts.
	//
	// hull does not read this: it takes its backend as --hypervisor, from a
	// different set of names entirely (vz, hvi), which is why this is appended
	// on the Linux path rather than added to the pair below.
	//
	// BRIG_HYPERVISOR names another monitor urunc runs, for a host that
	// installed it; see linuxMonitor.
	annotationHypervisor = "com.urunc.unikernel.hypervisor"
	monitorHvi           = "hvi"

	// annotationRootfsMode carries RunSpec.RootfsMode to urunc on Linux.
	annotationRootfsMode = "com.urunc.unikernel.rootfsMode"
)

// linuxMonitor returns the urunc monitor a Linux generic boot runs on for the
// hypervisor a profile or BRIG_HYPERVISOR asked for. Empty and vz, which
// exists on macOS only, keep the bundle's hvi, so that a profile written for
// both platforms boots on both. A name urunc does not run is an error.
func linuxMonitor(hv string) (string, error) {
	switch hv {
	case "", "vz":
		return monitorHvi, nil
	case "hvi", "cloud-hypervisor", "qemu", "firecracker":
		return hv, nil
	}
	return "", fmt.Errorf("hypervisor %q (BRIG_HYPERVISOR or the profile's hypervisor field) is not one urunc runs on Linux: "+
		"use hvi, cloud-hypervisor, qemu or firecracker", hv)
}

// LinuxMonitorOpensVhostVsock reports whether the monitor that linuxMonitor
// picks opens the host's /dev/vhost-vsock. Only qemu does: it backs the
// guest's vhost-vsock device, over which urunc exec reaches the agent.
// hvi, cloud-hypervisor and firecracker serve vsock in userspace behind a
// host unix socket, and urunc asks for the device on qemu only.
func LinuxMonitorOpensVhostVsock(hv string) bool {
	monitor, err := linuxMonitor(hv)
	return err == nil && monitor == "qemu"
}

// LinuxMonitorBinary is the program urunc looks up on PATH for the monitor
// that linuxMonitor picks. brig doctor asks for it, so a host that has the
// monitor a run boots on reads ok and a host that has some other one does not.
// qemu's name carries the host architecture, spelled as urunc spells it.
func LinuxMonitorBinary(hv string) (string, error) {
	monitor, err := linuxMonitor(hv)
	if err != nil {
		return "", err
	}
	if monitor != "qemu" {
		return monitor, nil
	}
	switch goruntime.GOARCH {
	case "amd64":
		return "qemu-system-x86_64", nil
	case "arm64":
		return "qemu-system-aarch64", nil
	}
	return "qemu-system-" + goruntime.GOARCH, nil
}

// bootInitrdName is the same on every platform: the initrd is a cpio built for
// the guest, not for the host running brig.
const bootInitrdName = "container-initrd"

// bootKernelName is not. A Linux kernel is a bzImage on x86_64 and an Image on
// arm64, and the guest architecture follows the host: an arm64 Mac boots an
// arm64 guest, an x86_64 Linux box an x86_64 one.
func bootKernelName() string {
	if goruntime.GOARCH == "amd64" {
		return "bzImage"
	}
	return "Image"
}

// bootArtifacts are the host kernel and initrd that boot an unmodified image.
//
// The default location is where whatever ships them puts them, which differs
// per platform; BRIG_BOOT_ASSETS points at a build instead.
//
// The initrd is also where the guest agent comes from -- it is copied into the
// guest rather than taken from the image -- which is what lets brig exec into
// a stock image at all.

// assetFetcher populates dir with the boot assets.
//
// Both platforms shell out rather than linking a registry client in, which is
// the shape internal/verify already uses for cosign. On macOS the tool is hull:
// it downloads this same bundle for its own `hull run`, so it knows the
// reference and the credentials already. On Linux hull does not build -- most
// of its command surface is //go:build darwin -- so oras pulls the artifact
// directly.
//
// Deliberately two implementations rather than one shared package. What has to
// agree between them is a four-item contract -- this directory, the two file
// names, and the reference scheme -- not the mechanics of pulling an artifact
// and writing its layers. Sharing the mechanics would mean promoting hull's
// package to a public API and taking its registry client, credential helper and
// docker/containerd tree as brig dependencies, against the one dependency brig
// has today.
type assetFetcher func(dir string) error

// assetLocator reports where a runtime keeps its boot assets.
//
// brig used to answer this itself, with a path compiled in. hull then moved the
// assets under its store, so the answer depends on hull's store directory and
// on two environment variables it resolves in its own order -- none of which
// brig can see. Re-deriving that here would work until the day it did not, and
// the failure would be silent: brig would check an empty directory, download a
// second copy of the same bundle into it, and boot a kernel hull knows nothing
// about.
//
// So the runtime is asked. A runtime that has no opinion returns "" and the
// per-platform default below applies.
type assetLocator func() (string, error)

// bootAssetsDir is the one answer to where the boot assets live, and both the
// boot path and brig doctor ask it. BRIG_BOOT_ASSETS wins, and when it is set
// the runtime is not asked at all. Otherwise the runtime says, and a runtime
// that cannot answer falls through to the per-platform default. explicit is
// the variable's value, so the caller can tell a directory the user chose from
// one brig found.
func bootAssetsDir(locate assetLocator) (dir, explicit string, err error) {
	explicit = os.Getenv("BRIG_BOOT_ASSETS")
	if explicit != "" {
		// brig hashes the files from its own working directory and the runtime
		// opens them from another, urunc's shim among them, so both get the
		// same absolute path.
		dir, err = filepath.Abs(explicit)
		return dir, explicit, err
	}
	if locate != nil {
		// A runtime that cannot answer is not fatal: fall through to the
		// default rather than refusing to boot over a missing subcommand.
		if located, locErr := locate(); locErr == nil && located != "" {
			return located, "", nil
		}
	}
	dir, err = defaultBootAssetsDir()
	return dir, "", err
}

func bootArtifacts(locate assetLocator, fetch assetFetcher) (kernel, initrd string, err error) {
	return replaceBootArtifacts(locate, fetch, false, nil)
}

// replaceBootArtifacts is bootArtifacts that, with replace, fetches over files
// that are there, in a directory brig chose. A directory named in
// BRIG_BOOT_ASSETS keeps what it holds. notice hears about a wait for another
// start that holds the directory.
func replaceBootArtifacts(locate assetLocator, fetch assetFetcher, replace bool, notice io.Writer) (kernel, initrd string, err error) {
	dir, explicit, err := bootAssetsDir(locate)
	if err != nil {
		return "", "", err
	}
	kernel = filepath.Join(dir, bootKernelName())
	initrd = filepath.Join(dir, bootInitrdName)

	// Held until the files have been looked at for the last time below. brig
	// never writes into a directory somebody named, so that one needs no lock.
	if explicit == "" {
		release := HoldBootAssets(dir, notice)
		if fetch != nil && (replace || !bootArtifactsPresent(kernel, initrd)) {
			release()
			// So there is a directory to lock. The fetch reports a directory
			// that cannot be made.
			_ = os.MkdirAll(dir, 0o755)
			release = lockBootAssets(dir, syscall.LOCK_EX, notice)
		}
		defer release()
	}

	// Looked at again under the lock: the start this one waited for may have
	// fetched the files.
	if !bootArtifactsPresent(kernel, initrd) || (replace && explicit == "") {
		switch {
		case explicit != "":
			// BRIG_BOOT_ASSETS points at a build someone is iterating on.
			// Downloading a release bundle into it would replace their work,
			// so this is the one case brig refuses to fix for you.
			return "", "", fmt.Errorf("this profile boots an unmodified image, which needs %s and %s "+
				"in %s: BRIG_BOOT_ASSETS points there, and brig does not download over a directory you chose",
				bootKernelName(), bootInitrdName, explicit)
		case fetch == nil:
			return "", "", fmt.Errorf("this profile boots an unmodified image, which needs %s and %s "+
				"in %s, and this runtime cannot fetch them", bootKernelName(), bootInitrdName, dir)
		default:
			if ferr := fetch(dir); ferr != nil {
				// Its message already names the upgrade.
				var refused *HullBundleError
				if errors.As(ferr, &refused) {
					return "", "", refused
				}
				return "", "", fmt.Errorf("this profile boots an unmodified image, which needs %s and %s; "+
					"fetching them failed: %w", bootKernelName(), bootInitrdName, ferr)
			}
		}
	}

	// The same standard as bootArtifactsPresent, not a weaker one. A stat-only
	// check would accept a zero-length kernel -- a truncated download, or a
	// half-written file from a fetch that died -- and hand it to the VMM, where
	// the failure says nothing about where it came from.
	for _, path := range []string{kernel, initrd} {
		info, statErr := os.Stat(path)
		if statErr != nil {
			return "", "", fmt.Errorf("this profile boots an unmodified image, but %s is still missing "+
				"after fetching: %w", path, statErr)
		}
		if info.IsDir() || info.Size() == 0 {
			return "", "", fmt.Errorf("this profile boots an unmodified image, but %s is empty; "+
				"delete it and retry, or point BRIG_BOOT_ASSETS at a directory holding %s and %s",
				path, bootKernelName(), bootInitrdName)
		}
	}
	return kernel, initrd, nil
}

// bootArtifactsPresent reports whether both files are already usable. A
// zero-length file counts as missing: it satisfies a bare existence check and
// then fails at boot, where the cause is much harder to see.
func bootArtifactsPresent(kernel, initrd string) bool {
	for _, path := range []string{kernel, initrd} {
		if info, err := os.Stat(path); err != nil || info.IsDir() || info.Size() == 0 {
			return false
		}
	}
	return true
}

// BootAssets are the host paths of the kernel and initrd a GenericBoot run
// boots.
type BootAssets struct {
	Kernel string
	Initrd string
	// Named reports that BRIG_BOOT_ASSETS chose the directory. A directory
	// someone named is their build, and wrap weighs a digest that differs
	// from the verified bundle differently there (#234).
	Named bool
}

// given reports whether both paths are set. One path alone is not a resolve,
// so the adapter resolves both itself.
func (b BootAssets) given() bool { return b.Kernel != "" && b.Initrd != "" }

// BootFetch is what a resolve fetches, and when.
type BootFetch struct {
	// Ref is the boot bundle to fetch, pinned to the digest whose signature
	// brig verified, repo@sha256:... Fetching the tag instead lets a tag that
	// moved after the check deliver a bundle nobody checked. Empty fetches the
	// tag BootAssetsRef names, for a bundle brig had no signature to check.
	Ref string
	// Replace fetches even when both files are there, over them. wrap asks for
	// it when the files are an older bundle's, in a directory brig chose.
	Replace bool
}

// BootResolver is a runtime that finds the kernel and initrd a GenericBoot
// profile boots, and fetches them when they are missing, ahead of Run.
//
// wrap calls it before the verify summary. The fetch used to happen inside
// Run, after the summary had already said the boot assets verified. Moving it
// up puts the files on disk before the summary, which is where #234 needs them
// to compare their digests. Optional for the same reason NetworkChecker is. A runtime
// without it resolves inside Run, as before.
type BootResolver interface {
	// ResolveBootAssets returns the paths for RunSpec.BootAssets, fetching
	// what fetch names when a file is missing or fetch.Replace asks. notice
	// and progress are the writers a download narrates to, the same pair
	// RunSpec.Notice and RunSpec.Progress carry.
	ResolveBootAssets(fetch BootFetch, notice, progress io.Writer) (BootAssets, error)
}

// wrap finds a BootResolver through a type assertion, which an adapter whose
// signature drifted fails without a word: the run then resolves inside Run,
// after the checks. These fail the build instead.
var _ BootResolver = (*hull)(nil)

// resolveBootAssets is bootArtifacts in the shape BootResolver returns, for
// the adapters' ResolveBootAssets.
func resolveBootAssets(locate assetLocator, fetch assetFetcher, replace bool, notice io.Writer) (BootAssets, error) {
	kernel, initrd, err := replaceBootArtifacts(locate, fetch, replace, notice)
	if err != nil {
		return BootAssets{}, err
	}
	// bootAssetsDir takes BRIG_BOOT_ASSETS whenever it is set, so the same
	// test says who chose the directory.
	return BootAssets{Kernel: kernel, Initrd: initrd, Named: os.Getenv("BRIG_BOOT_ASSETS") != ""}, nil
}

// bootAnnotations are the annotations that carry those artifacts, in the form
// both runtimes take them.
//
// given is RunSpec.BootAssets. When the caller resolved both paths, they are
// the ones that boot, and locate and fetch are not called. A second locate
// costs every run another `hull assets dir`. Otherwise the adapter resolves
// here, as it did before wrap resolved early.
func bootAnnotations(given BootAssets, locate assetLocator, fetch assetFetcher) (kv []string, err error) {
	kernel, initrd := given.Kernel, given.Initrd
	if !given.given() {
		kernel, initrd, err = bootArtifacts(locate, fetch)
		if err != nil {
			return nil, err
		}
	}
	return []string{
		annotationBootKernel + "=" + kernel,
		annotationBootInitrd + "=" + initrd,
	}, nil
}
