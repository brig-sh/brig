package remote

import (
	"errors"
	"fmt"
	"strings"

	"github.com/brig-sh/brig/internal/secret/internal/keyring"
)

// The name codec maps a store name (a secret name, or `<name>.journal`) to a
// provider id and back.
//
// The strictest provider takes ids of letters, digits and `-` alone, and
// compares them without regard to case. A secret name has upper case and `_`
// as well, so `Token`, `token` and `to_ken` are three secrets that a plain
// lower-casing would fold into one id, where each would overwrite the others.
// So an id holds only lower case, and every byte a provider could confuse is
// escaped with `-`:
//
//	a-z, 0-9    themselves
//	A-Z         `-` and the letter in lower case: `T` is `-t`
//	`_`         `-0`
//	`-`         `--`
//	.journal    `-1`, at the end
//
// Each escape is two bytes and starts with `-`, and nothing else does, so an
// id decodes left to right one way only, and the code is one to one. An id is
// all lower case, so two ids that differ only by case are never both
// encodings, and a provider that ignores case cannot merge two names.
//
// An id begins with the store's prefix, so List can tell Brig's ids from the
// rest of a project, and every name is checked against MaxID once it is
// encoded: a journal against MaxID itself, and a secret against MaxID less
// the two bytes its journal adds. A name that does not fit is an error. It is never shortened: two
// names cut down to one id would read and overwrite each other.

// Escapes, after the escape byte.
const (
	escape         = '-'
	escUnderscore  = '0'
	escJournal     = '1'
	journalEncoded = string(escape) + string(escJournal)
)

// validPrefix reports whether p can begin every id of a store: it is in the
// id alphabet, starts with a letter, and ends with `-`, so the boundary
// between the prefix and the name is visible in the provider's console. It
// leaves room for a name.
func validPrefix(p string) error {
	if p == "" {
		return errors.New("a remote secret store needs an id prefix, for example \"brig-\"")
	}
	// The shortest secret name is one byte, and its journal adds two.
	if len(p) > MaxID-len(journalEncoded)-1 {
		return fmt.Errorf("the remote id prefix %q is %d bytes, and leaves no room for a name in a %d-byte id",
			p, len(p), MaxID)
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9', c == '-':
			if i == 0 {
				return fmt.Errorf("the remote id prefix %q must start with a lower-case letter", p)
			}
		default:
			return fmt.Errorf("the remote id prefix %q holds %q; it may hold only lower-case letters, digits and -",
				p, string(c))
		}
	}
	if !strings.HasSuffix(p, "-") {
		return fmt.Errorf("the remote id prefix %q must end with -", p)
	}
	return nil
}

// encodeName returns the provider id of a store name under prefix. The name
// must already pass keyring.ValidStoreName; the caller checks it first, so a
// bad name reads as the keyring's own message.
func encodeName(prefix, name string) (string, error) {
	base, journal := strings.CutSuffix(name, keyring.JournalSuffix)
	var b strings.Builder
	b.Grow(len(prefix) + 2*len(base) + len(journalEncoded))
	b.WriteString(prefix)
	for i := 0; i < len(base); i++ {
		c := base[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			b.WriteByte(escape)
			b.WriteByte(c + ('a' - 'A'))
		case c == '_':
			b.WriteByte(escape)
			b.WriteByte(escUnderscore)
		case c == '-':
			b.WriteByte(escape)
			b.WriteByte(escape)
		default:
			// Unreachable after ValidStoreName, and an error rather than a
			// panic so a gap in that check cannot crash a command.
			return "", fmt.Errorf("the secret name %q holds %q, which no remote id can carry", name, string(c))
		}
	}
	// Every secret keeps room for its renewal journal, whose id is the
	// secret's own plus journalEncoded. Checking each name on its own let in
	// a secret whose id fills the limit: it could be created, and then its
	// journal could not, so a renewal could not record a refresh in flight
	// and `brig secret rm` deleted the secret and failed on the journal with
	// this error where it expects "not found".
	if own := b.Len(); own > MaxID-len(journalEncoded) {
		return "", fmt.Errorf("the secret name %q is a %d-byte id in the remote store. An id is at most %d bytes, "+
			"and a secret leaves %d of them for its renewal journal "+
			"(an upper-case letter, - or _ takes two). Choose a shorter name",
			base, own, MaxID, len(journalEncoded))
	}
	if journal {
		b.WriteString(journalEncoded)
	}
	return b.String(), nil
}

// decodeID returns the store name of id under prefix, and false for an id
// that is not the encoding of a store name: one outside the prefix, one with
// a byte or an escape the codec never writes, or one whose name the grammar
// refuses. The caller skips such an id, as the keyring backends skip a name
// outside the grammar: it is not one Brig wrote, and every other verb would
// refuse it.
//
// The bound is encodeName's: a journal's id is at most MaxID bytes, and a
// secret's at most MaxID less the room its journal takes. Bounding a secret's
// id by MaxID alone let List offer a name whose id another writer had made
// 126 or 127 bytes long, which Read, Update and Delete then refused as too
// long.
func decodeID(prefix, id string) (string, bool) {
	rest, ok := strings.CutPrefix(id, prefix)
	if !ok || len(id) > MaxID {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(rest))
	journal := false
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteByte(c)
			continue
		case c != escape || i+1 == len(rest):
			return "", false
		}
		i++
		e := rest[i]
		switch {
		case e >= 'a' && e <= 'z':
			b.WriteByte(e - ('a' - 'A'))
		case e == escUnderscore:
			b.WriteByte('_')
		case e == escape:
			b.WriteByte('-')
		case e == escJournal && i+1 == len(rest):
			journal = true
		default:
			return "", false
		}
	}
	if !journal && len(id) > MaxID-len(journalEncoded) {
		return "", false
	}
	name := b.String()
	if journal {
		name = keyring.JournalName(name)
	}
	if keyring.ValidStoreName(name) != nil {
		return "", false
	}
	return name, true
}
