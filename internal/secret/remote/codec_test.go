package remote

import (
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/secret/internal/keyring"
)

const testPrefix = "brig-"

// checkID fails unless id is one the strictest provider takes and one the
// store can read back as name.
func checkID(t *testing.T, name, id string) {
	t.Helper()
	if !strings.HasPrefix(id, testPrefix) {
		t.Fatalf("%q encodes to %q, outside the prefix", name, id)
	}
	if len(id) > MaxID {
		t.Fatalf("%q encodes to %q, %d bytes", name, id, len(id))
	}
	if c := id[0]; c < 'a' || c > 'z' {
		t.Fatalf("%q encodes to %q, which does not start with a letter", name, id)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			t.Fatalf("%q encodes to %q, which holds %q", name, id, string(c))
		}
	}
	back, ok := decodeID(testPrefix, id)
	if !ok || back != name {
		t.Fatalf("%q encodes to %q, which decodes to %q, %v", name, id, back, ok)
	}
}

// variants are the names a provider that ignores case, or a careless codec,
// would merge with name: every letter's case flipped one at a time and all
// at once, each _ and - swapped, and the journal of each.
func variants(name string) []string {
	out := []string{name, strings.ToUpper(name), strings.ToLower(name)}
	for i := 0; i < len(name); i++ {
		b := []byte(name)
		switch c := b[i]; {
		case c >= 'a' && c <= 'z':
			b[i] = c - ('a' - 'A')
		case c >= 'A' && c <= 'Z':
			b[i] = c + ('a' - 'A')
		case c == '_':
			b[i] = '-'
		case c == '-':
			b[i] = '_'
		default:
			continue
		}
		out = append(out, string(b))
	}
	for _, n := range out[:len(out):len(out)] {
		out = append(out, keyring.JournalName(n))
	}
	return out
}

// No two store names map to one id, compared without case as the provider
// compares them, and every id decodes back to its name. The names are every
// name of up to three bytes over an alphabet that has the collisions that
// matter (case, _ against -, a digit beside the escape byte), then random
// names over the whole grammar, each with its variants.
func TestTwoNamesNeverShareAnID(t *testing.T) {
	seen := map[string]string{} // id in lower case -> name
	add := func(name string) {
		if keyring.ValidStoreName(name) != nil {
			return
		}
		id, err := encodeName(testPrefix, name)
		if err != nil {
			// Only a name too long to encode may be refused. Two bytes a
			// name byte is the most any byte, or the journal suffix, takes.
			if len(testPrefix)+2*len(name) <= MaxID {
				t.Fatalf("%q: %v", name, err)
			}
			return
		}
		checkID(t, name, id)
		k := strings.ToLower(id)
		if other, ok := seen[k]; ok && other != name {
			t.Fatalf("%q and %q both encode to %q", other, name, id)
		}
		seen[k] = name
	}

	small := "aAzZ09_-"
	var walk func(string)
	walk = func(name string) {
		for _, n := range variants(name) {
			add(n)
		}
		if len(name) == 3 {
			return
		}
		for i := 0; i < len(small); i++ {
			walk(name + string(small[i]))
		}
	}
	walk("")

	const grammar = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
	r := rand.New(rand.NewPCG(1, 2))
	for range 20000 {
		b := make([]byte, 1+r.IntN(60))
		b[0] = grammar[r.IntN(52)]
		for i := 1; i < len(b); i++ {
			b[i] = grammar[r.IntN(len(grammar))]
		}
		for _, n := range variants(string(b)) {
			add(n)
		}
	}
	if len(seen) < 20000 {
		t.Fatalf("only %d names were encoded; the generator is broken", len(seen))
	}
}

// The other direction: an id under the prefix decodes to at most one name,
// and only when it is that name's encoding. Together with the test above,
// the codec is a one-to-one map between store names and the ids it takes.
func TestAnIDDecodesOnlyAsItsOwnEncoding(t *testing.T) {
	const alphabet = "az09-1"
	r := rand.New(rand.NewPCG(3, 4))
	for range 50000 {
		b := make([]byte, 1+r.IntN(12))
		for i := range b {
			b[i] = alphabet[r.IntN(len(alphabet))]
		}
		id := testPrefix + string(b)
		name, ok := decodeID(testPrefix, id)
		if !ok {
			continue
		}
		again, err := encodeName(testPrefix, name)
		if err != nil || again != id {
			t.Fatalf("%q decodes to %q, which encodes to %q, %v", id, name, again, err)
		}
	}
}

func FuzzDecodeID(f *testing.F) {
	for _, s := range []string{"a", "-a", "a-0b", "a--", "a-1", "a-1-1", "9a", "a-", "A", "a-9"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, rest string) {
		id := testPrefix + rest
		name, ok := decodeID(testPrefix, id)
		if !ok {
			return
		}
		again, err := encodeName(testPrefix, name)
		if err != nil || again != id {
			t.Fatalf("%q decodes to %q, which encodes to %q, %v", id, name, again, err)
		}
	})
}

func TestTheCodecSpellsEachEscape(t *testing.T) {
	for name, want := range map[string]string{
		"gh-token":                    "brig-gh--token",
		"GH_token":                    "brig--g-h-0token",
		"a1":                          "brig-a1",
		"gh-token.journal":            "brig-gh--token-1",
		"Z":                           "brig--z",
		"a_-":                         "brig-a-0--",
		"x" + strings.Repeat("y", 10): "brig-x" + strings.Repeat("y", 10),
	} {
		got, err := encodeName(testPrefix, name)
		if err != nil || got != want {
			t.Errorf("encodeName(%q) = %q, %v; want %q", name, got, err, want)
		}
	}
}

func TestDecodeSkipsWhatTheCodecNeverWrites(t *testing.T) {
	for _, id := range []string{
		"brig-",                              // no name
		"brig-9a",                            // a name that starts with a digit
		"brig--0a",                           // a name that starts with _
		"brig----a",                          // a name that starts with -
		"brig-a-",                            // an escape cut short
		"brig-a-9",                           // an escape the codec never writes
		"brig-a-1b",                          // a journal marker before the end
		"brig-a-1-1",                         // a journal's journal
		"brig--1",                            // the journal of no name
		"brig-A",                             // upper case
		"brig-a_b",                           // a byte outside the alphabet
		"other-a",                            // outside the prefix
		"brig" + "a",                         // the prefix without its dash
		"brig-" + strings.Repeat("a", MaxID), // too long for any provider
	} {
		if name, ok := decodeID(testPrefix, id); ok {
			t.Errorf("decodeID(%q) = %q, want it skipped", id, name)
		}
	}
}

// A name too long to encode is refused, with the limit in the message, and
// never cut down: a shortened id would belong to another name. The limit of
// a secret leaves room for its journal, so a secret that can be created can
// always have one.
func TestALongNameIsRefusedNotTruncated(t *testing.T) {
	fits := "a" + strings.Repeat("b", MaxID-len(journalEncoded)-len(testPrefix)-1)
	id, err := encodeName(testPrefix, fits)
	if err != nil || len(id) != MaxID-len(journalEncoded) {
		t.Fatalf("the longest secret name: %q, %v, want a %d-byte id", id, err, MaxID-len(journalEncoded))
	}
	jid, err := encodeName(testPrefix, keyring.JournalName(fits))
	if err != nil || len(jid) != MaxID {
		t.Fatalf("the journal of the longest secret name: %q, %v, want a %d-byte id", jid, err, MaxID)
	}
	for _, name := range []string{
		fits + "c",                      // one byte over
		fits + "cc",                     // its id alone would still fit; its journal's would not
		"A" + fits[1:],                  // an upper-case letter takes two
		fits[:len(fits)-1] + "_",        // so does an underscore
		keyring.JournalName(fits + "c"), // the journal of a name that is refused is refused too
	} {
		id, err := encodeName(testPrefix, name)
		if err == nil {
			t.Fatalf("%q encoded to %q, %d bytes", name, id, len(id))
		}
		base := strings.TrimSuffix(name, keyring.JournalSuffix)
		if !strings.Contains(err.Error(), "127") || !strings.Contains(err.Error(), base) {
			t.Errorf("the error %q does not name the limit and the name", err)
		}
	}
}

func TestValidPrefix(t *testing.T) {
	for _, p := range []string{"brig-", "b-", "brig-prod-1-", "a0-"} {
		if err := validPrefix(p); err != nil {
			t.Errorf("validPrefix(%q): %v", p, err)
		}
	}
	for _, p := range []string{"", "brig", "Brig-", "1brig-", "-brig-", "brig_-", "brig.-", strings.Repeat("a", MaxID-1) + "-"} {
		if err := validPrefix(p); err == nil {
			t.Errorf("validPrefix(%q) took it", p)
		}
	}
	// The longest prefix is the one under which a one-byte secret name and
	// its journal both still fit. One byte more leaves no name that does.
	longest := strings.Repeat("a", MaxID-len(journalEncoded)-2) + "-"
	if err := validPrefix(longest); err != nil {
		t.Errorf("validPrefix of a %d-byte prefix: %v", len(longest), err)
	}
	if _, err := encodeName(longest, keyring.JournalName("a")); err != nil {
		t.Errorf("the journal of a one-byte name under the longest prefix: %v", err)
	}
	if err := validPrefix("a" + longest); err == nil {
		t.Errorf("validPrefix took a %d-byte prefix, under which no secret name fits", len(longest)+1)
	}
}

// decodeID takes an id only as long as encodeName writes one. A secret's id
// leaves room for its journal, so another writer's secret id of 126 or 127
// bytes is skipped: List would otherwise show a name that Read, Update and
// Delete refuse. A journal's id may fill the limit.
func TestDecodeBoundsAnIDAsTheEncoderDoes(t *testing.T) {
	for _, n := range []int{MaxID - 2, MaxID - 1, MaxID} {
		secretID := testPrefix + "a" + strings.Repeat("b", n-len(testPrefix)-1)
		name, ok := decodeID(testPrefix, secretID)
		if want := n <= MaxID-len(journalEncoded); ok != want {
			t.Errorf("a %d-byte secret id: decoded %q, %v; want decoded %v", n, name, ok, want)
		}
		if ok {
			if _, err := encodeName(testPrefix, name); err != nil {
				t.Errorf("a %d-byte secret id decodes to %q, which encodeName refuses: %v", n, name, err)
			}
		}

		journalID := testPrefix + "a" + strings.Repeat("b", n-len(testPrefix)-1-len(journalEncoded)) + journalEncoded
		name, ok = decodeID(testPrefix, journalID)
		if !ok {
			t.Errorf("a %d-byte journal id was skipped", n)
			continue
		}
		id, err := encodeName(testPrefix, name)
		if err != nil || id != journalID {
			t.Errorf("a %d-byte journal id decodes to %q, which encodes to %q, %v", n, name, id, err)
		}
	}
}
