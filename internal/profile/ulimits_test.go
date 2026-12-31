package profile

import (
	"reflect"
	"strings"
	"testing"
)

const ulimitBase = "name: x\nimage: i\nguestHome: /home/x\nbinary: x\nmem: 1\ncpus: 1\n"

func TestUlimitsTakeANumberOrSoftAndHard(t *testing.T) {
	p, err := Parse([]byte(ulimitBase + `ulimits:
  nofile: 65536
  core: {soft: 0, hard: -1}
  stack: 16777216
  memlock: -1
`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Ulimit{
		"nofile":  {Soft: 65536, Hard: 65536},
		"core":    {Soft: 0, Hard: Unlimited},
		"stack":   {Soft: 16777216, Hard: 16777216},
		"memlock": {Soft: Unlimited, Hard: Unlimited},
	}
	if !reflect.DeepEqual(p.Ulimits, want) {
		t.Errorf("ulimits = %+v, want %+v", p.Ulimits, want)
	}
	if got := p.UlimitNames(); !reflect.DeepEqual(got, []string{"core", "memlock", "nofile", "stack"}) {
		t.Errorf("UlimitNames = %v, want them sorted", got)
	}
}

func TestNoUlimitsIsNoUlimits(t *testing.T) {
	p, err := Parse([]byte(ulimitBase))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Ulimits) != 0 || len(p.UlimitNames()) != 0 {
		t.Errorf("a profile without ulimits has %v", p.Ulimits)
	}
}

func TestUlimitsAreRefusedAtParse(t *testing.T) {
	for _, tc := range []struct{ ulimits, want string }{
		{"files: 1", `unknown limit "files"`},
		{"NOFILE: 1", `unknown limit "NOFILE"`},
		{"nofile: {soft: 2, hard: 1}", "soft 2 is above hard 1"},
		{"core: {soft: -1, hard: 0}", "soft -1 is above hard 0"},
		{"nofile: -2", "use -1 for no limit"},
		{"nofile: 1048577", "at most 1048576"},
		{"nofile: -1", "no limit is not an option"},
		{"nofile: {soft: 1024, hard: -1}", "no limit is not an option"},
		{"nofile: {soft: 1}", "want both soft and hard"},
		{"nofile: {soft: 1, hard: 2, max: 3}", "unknown field"},
		{"nofile: lots", "want a number or {soft, hard}"},
	} {
		_, err := Parse([]byte(ulimitBase + "ulimits:\n  " + tc.ulimits + "\n"))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("ulimits %q: err = %v, want one containing %q", tc.ulimits, err, tc.want)
		}
	}
	if _, err := Parse([]byte(ulimitBase + "ulimits:\n  nofile: 1048576\n")); err != nil {
		t.Errorf("nofile at fs.nr_open: %v", err)
	}
}
