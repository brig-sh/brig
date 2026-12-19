package wrap

import (
	"reflect"
	"testing"

	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
)

func TestProfileUlimitsAreSortedByName(t *testing.T) {
	p := profile.Profile{Ulimits: map[string]profile.Ulimit{
		"nofile": {Soft: 1024, Hard: 65536},
		"core":   {Soft: 0, Hard: profile.Unlimited},
	}}
	want := []runtime.Ulimit{
		{Name: "core", Soft: 0, Hard: -1},
		{Name: "nofile", Soft: 1024, Hard: 65536},
	}
	if got := profileUlimits(p); !reflect.DeepEqual(got, want) {
		t.Errorf("profileUlimits = %+v, want %+v", got, want)
	}
	if got := profileUlimits(profile.Profile{}); got != nil {
		t.Errorf("no ulimits became %+v", got)
	}
}
