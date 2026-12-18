package wrap

import (
	"github.com/brig-sh/brig/internal/runtime"
)

// inspectedRuntime is a processRuntime that counts the records read off it,
// and fails the read when err is set.
type inspectedRuntime struct {
	*processRuntime
	inspects int
	err      error
}

func (r *inspectedRuntime) ProcessRecord(name string) (runtime.ProcessRecord, error) {
	r.inspects++
	if r.err != nil {
		return runtime.ProcessRecord{}, r.err
	}
	return r.processRuntime.ProcessRecord(name)
}
