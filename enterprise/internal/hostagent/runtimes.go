// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"fmt"
	"path/filepath"
)

// managedRuntimeError is why the managed agent refuses the runtime it found,
// or nil for one it serves: hull, or nerdctl run rootful. These are the
// runtimes whose sandbox networking the managed agent is built against.
// docker brig fell back to is docker: Kind names the binary driven.
func managedRuntimeError(rt sandboxRuntime, rtErr error, rootless func() bool) error {
	const supported = "a managed host supports hull and rootful nerdctl"
	if rtErr != nil {
		return noRestart{fmt.Errorf("no runtime was found (%s); %s", cleanReason(rtErr), supported)}
	}
	kind := ""
	if k, ok := rt.(interface{ Kind() string }); ok {
		kind = k.Kind()
	}
	// The nerdctl adapter names itself nerdctl for any binary not named
	// docker, so a podman, or a docker CLI under another name, set as the
	// runtime binary would pass on its kind alone.
	bin := ""
	if b, ok := rt.(interface{ Bin() string }); ok {
		bin = filepath.Base(b.Bin())
	}
	switch {
	case kind == "hull":
		return nil
	case kind == "nerdctl" && bin != "nerdctl":
		kind = fmt.Sprintf("a binary named %q that brig drives as nerdctl", bin)
	case kind == "nerdctl" && !rootless():
		return nil
	case kind == "nerdctl":
		kind = "rootless nerdctl"
	case kind == "":
		kind = "a runtime that names no kind"
	}
	return noRestart{fmt.Errorf("the runtime here is %s; %s", kind, supported)}
}
