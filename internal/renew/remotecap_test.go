package renew

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math"
	"strconv"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/secret/remote"
	"github.com/brig-sh/brig/internal/secret/remote/remotetest"
)

// journalOverhead is the bound remote.MaxSecretValue is computed from: the
// bytes of a renewed journal other than its document's base64, with every
// field at its widest. The arithmetic is in remote.MaxSecretValue's comment.
const journalOverhead = 260

// widestJournal is the largest renewed journal this package writes for doc:
// every number at its widest, the start time at the 41 bytes of two signed
// 64-bit numbers and a dot (wider than either platform's form), and the nonce
// NewCache makes.
func widestJournal(doc []byte) journal {
	minInt := strconv.FormatInt(math.MinInt64, 10)
	return journal{
		V:     journalVersion,
		Phase: phaseRenewed,
		Owner: journalOwner{PID: math.MinInt, Start: minInt + "." + minInt,
			Nonce: "0123456789abcdef"},
		StartedAt: math.MinInt64,
		DocHash:   docHash(doc),
		Doc:       doc,
	}
}

// A remote store caps a secret below its full value cap, so the renewed
// journal of a secret at that cap still fits. Without the room, a secret of
// more than about 18 KiB could be created, and its renewed journal, which
// holds the document in base64, was refused: the rotated document never
// reached the store. This writes that journal with this package's own
// encoder, through the remote adapter, and fails when the journal format
// grows past the room the cap leaves.
func TestTheLargestRenewedJournalFitsTheRemoteCap(t *testing.T) {
	doc := bytes.Repeat([]byte{0xff}, remote.MaxSecretValue)
	j := widestJournal(doc)
	blob, err := json.Marshal(j)
	if err != nil {
		t.Fatal(err)
	}
	if over := len(blob) - base64.StdEncoding.EncodedLen(len(doc)); over > journalOverhead {
		t.Fatalf("a renewed journal has %d bytes beside its document, and remote.MaxSecretValue allows for %d; "+
			"recompute it", over, journalOverhead)
	}
	if len(blob) > remote.MaxValue {
		t.Fatalf("the renewed journal of a %d-byte secret is %d bytes, over the remote cap of %d",
			len(doc), len(blob), remote.MaxValue)
	}

	s, err := remote.New(remotetest.NewMemory(remotetest.Shape{}), "brigtest-")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Create("gh-token", doc); err != nil {
		t.Fatalf("a secret at remote.MaxSecretValue: %v", err)
	}
	// The renewing journal is created first, then rewritten as renewed,
	// as renew and flush do.
	renewing := j
	renewing.Phase, renewing.Doc = phaseRenewing, nil
	if err := writeJournal(s, "gh-token", renewing, time.Time{}, false); err != nil {
		t.Fatalf("the renewing journal: %v", err)
	}
	if err := writeJournal(s, "gh-token", j, time.Time{}, true); err != nil {
		t.Fatalf("the renewed journal of a secret at remote.MaxSecretValue: %v", err)
	}
	if err := s.Create("big", append(doc, 0)); err == nil {
		t.Fatal("a secret one byte over remote.MaxSecretValue was stored")
	}
}
