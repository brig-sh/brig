// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import "fmt"

// managedRuntimeError is why the managed agent refuses the runtime it found,
// or nil for one it serves: hull, the runtime whose sandbox networking the
// managed agent is built against.
func managedRuntimeError(rt sandboxRuntime, rtErr error) error {
	const supported = "a managed host supports hull"
	if rtErr != nil {
		return noRestart{fmt.Errorf("no runtime was found (%s); %s", cleanReason(rtErr), supported)}
	}
	kind := ""
	if k, ok := rt.(interface{ Kind() string }); ok {
		kind = k.Kind()
	}
	switch kind {
	case "hull":
		return nil
	case "":
		kind = "a runtime that names no kind"
	}
	return noRestart{fmt.Errorf("the runtime here is %s; %s", kind, supported)}
}
