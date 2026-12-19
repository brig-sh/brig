package profile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Unlimited is the value a profile writes for no limit, as docker's --ulimit
// does.
const Unlimited = -1

// maxNofile is the guest kernel's fs.nr_open, the highest open-file limit a
// process can have there. hull refuses a higher one; brig refuses it first,
// naming the profile line.
const maxNofile = 1 << 20

// ulimitNames are the limits a profile may set, by the names docker's and
// hull's --ulimit take.
var ulimitNames = map[string]bool{
	"as": true, "core": true, "cpu": true, "data": true, "fsize": true,
	"locks": true, "memlock": true, "msgqueue": true, "nice": true,
	"nofile": true, "nproc": true, "rss": true, "rtprio": true,
	"rttime": true, "sigpending": true, "stack": true,
}

// Ulimit is one resource limit of the guest's workload and its exec sessions.
// A profile writes either one number, which sets both, or {soft, hard}.
// Unlimited (-1) means no limit.
type Ulimit struct {
	Soft int64 `json:"soft"`
	Hard int64 `json:"hard"`
}

// UnmarshalJSON takes a number or a {soft, hard} object, and refuses any other
// key in the object, as the rest of the profile does.
func (u *Ulimit) UnmarshalJSON(b []byte) error {
	var n int64
	if err := json.Unmarshal(b, &n); err == nil {
		u.Soft, u.Hard = n, n
		return nil
	}
	var obj struct {
		Soft *int64 `json:"soft"`
		Hard *int64 `json:"hard"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&obj); err != nil {
		return fmt.Errorf("want a number or {soft, hard}: %w", err)
	}
	if obj.Soft == nil || obj.Hard == nil {
		return fmt.Errorf("want both soft and hard")
	}
	u.Soft, u.Hard = *obj.Soft, *obj.Hard
	return nil
}

// UlimitNames returns the names of the profile's limits, sorted, so the
// command line they become is the same on every run.
func (p Profile) UlimitNames() []string {
	names := make([]string, 0, len(p.Ulimits))
	for n := range p.Ulimits {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// validateUlimits checks the limits against the rules hull applies, so a
// mistake is reported against the profile rather than at boot.
func (p Profile) validateUlimits() error {
	for _, name := range p.UlimitNames() {
		u := p.Ulimits[name]
		if !ulimitNames[name] {
			known := make([]string, 0, len(ulimitNames))
			for n := range ulimitNames {
				known = append(known, n)
			}
			sort.Strings(known)
			return fmt.Errorf("ulimits: unknown limit %q, want one of %s", name, strings.Join(known, ", "))
		}
		for _, v := range []int64{u.Soft, u.Hard} {
			if v < Unlimited {
				return fmt.Errorf("ulimits.%s: %d is negative; use -1 for no limit", name, v)
			}
		}
		if ulimitAbove(u.Soft, u.Hard) {
			return fmt.Errorf("ulimits.%s: soft %d is above hard %d", name, u.Soft, u.Hard)
		}
		if name == "nofile" && (u.Hard == Unlimited || u.Hard > maxNofile) {
			return fmt.Errorf("ulimits.nofile: the guest kernel allows at most %d open files "+
				"per process, and no limit is not an option for nofile", maxNofile)
		}
	}
	return nil
}

// ulimitAbove reports whether soft is above hard, with Unlimited above every
// number.
func ulimitAbove(soft, hard int64) bool {
	switch {
	case hard == Unlimited:
		return false
	case soft == Unlimited:
		return true
	default:
		return soft > hard
	}
}
