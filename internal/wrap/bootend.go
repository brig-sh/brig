package wrap

import "time"

// The ended boots: the boot of each sandbox that brig last stopped or
// removed because a person asked, keyed by sandbox name.
//
// A broker revocation scoped to a boot ends with that boot. A guest ends its
// boot as well when it powers itself off, and its home, which it could write
// into, is mounted again by the next boot. So a run lifts such a revocation
// only after brig itself ended the boot: brig stop, brig rm, brig rm --all,
// or the recreate of a target's session. A restart brig makes on its own, and
// a stop or remove that the runtime or a host agent makes outside these
// commands, write nothing here. A host agent that goes through Config's Stop
// and Remove sets KeepBoot for that.
//
// A file of its own, and not a field of the boot record: brig rm drops that
// record, and boots.json is what brig ls and a host agent read as the current
// boot. Unlike boots.json there is no lock. A write lost to a race costs the
// lift of one revocation, which stays until the person stops the sandbox
// again, and never lifts one.

// endedBootName is the file, inside stateDir.
const endedBootName = "ended.json"

// EndedBoot is the boot of a sandbox that brig last ended because a person
// asked.
type EndedBoot struct {
	// At is when brig ended it, in UTC.
	At time.Time `json:"at"`
	// Boot is the BootedAt of the boot record of the sandbox once brig ended
	// it: the record of the boot brig stopped, and zero after a removal,
	// which drops the record. The next run lifts a revocation only when the
	// record it finds holds the same BootedAt, so a mark from an earlier boot
	// does not end a later one.
	Boot time.Time `json:"boot"`
}

// MarkBootEnded records that brig ended the current boot of name because a
// person asked. A caller calls it once the sandbox is stopped or removed, and
// after a removal, once its boot record is dropped.
func MarkBootEnded(name string) error {
	end := EndedBoot{At: time.Now().UTC(), Boot: recordedBoot(name)}
	all := readIndex[EndedBoot](endedBootName)
	all[name] = end
	return writeIndex(endedBootName, all)
}

// markBootEnded is MarkBootEnded with a failure said. The sandbox is stopped
// all the same, and a revocation for its boot stays until the next stop. It
// records nothing with KeepBoot set, since no person on this host asked.
func (c *Config) markBootEnded() {
	if c.KeepBoot {
		return
	}
	if err := MarkBootEnded(c.VMName); err != nil {
		c.warnf("could not record that brig ended the boot of %s, so a revocation for that boot stays: %v",
			c.VMName, err)
	}
}

// endedBoot is the boot of name that brig last ended, and false when brig
// has ended none.
func endedBoot(name string) (EndedBoot, bool) {
	end, ok := readIndex[EndedBoot](endedBootName)[name]
	return end, ok
}
