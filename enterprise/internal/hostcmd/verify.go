// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hostagent"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/internal/cli"
	"github.com/brig-sh/brig/internal/policy"
)

// VerifyFailure is one receipt that did not verify, by its batch sequence and
// the reason word.
type VerifyFailure struct {
	BatchSeq int64  `json:"batch_seq"`
	Reason   string `json:"reason"`
}

// CheckpointFields is what a checkpoint adds to the verify report.
type CheckpointFields struct {
	Verified       bool   `json:"verified"`
	Reason         string `json:"reason,omitempty"`
	Account        string `json:"account,omitempty"`
	AccountMatches bool   `json:"account_matches"`
	HeadSeq        int64  `json:"head_seq"`
	Covered        int    `json:"covered"`
	NotCovered     int    `json:"not_covered"`
	// NoRows counts receipts of batches that wrote no ledger rows, such as a
	// heartbeat: a checkpoint covers nothing of theirs, so they are counted
	// apart from Covered.
	NoRows int `json:"no_rows"`
}

// verifyDTO is the shape of brig host verify --json, under data.
type verifyDTO struct {
	Enrolled   bool   `json:"enrolled"`
	Deployment string `json:"deployment"`
	Account    string `json:"account,omitempty"`
	Total      int    `json:"total"`
	Verified   int    `json:"verified"`
	None       int    `json:"none"`
	Failed     int    `json:"failed"`
	// Earlier counts receipts verified under another enrollment, a connector or
	// pinned key the host no longer has after brig logout and brig login. They
	// are not checked against the current key and do not fail the verify.
	Earlier int `json:"earlier_enrollment"`
	// Unreadable counts lines that do not parse; each also fails the verify.
	Unreadable int `json:"unreadable"`
	// OtherAccounts counts verified receipts that name an account other than
	// the first verified receipt's; each also fails the verify.
	OtherAccounts int               `json:"other_accounts"`
	Failures      []VerifyFailure   `json:"failures,omitempty"`
	ChainIntact   bool              `json:"chain_intact"`
	ChainBreakAt  int               `json:"chain_break_at,omitempty"`
	SeqFrom       int64             `json:"seq_from"`
	SeqTo         int64             `json:"seq_to"`
	SeqGap        bool              `json:"seq_gap"`
	Checkpoint    *CheckpointFields `json:"checkpoint,omitempty"`

	// ledgerTo is the ledger_to_seq of each receipt that verified, for a
	// checkpoint to count without verifying them again.
	ledgerTo []int64
}

type verifyDocument struct {
	APIVersion string    `json:"apiVersion"`
	Kind       string    `json:"kind"`
	Data       verifyDTO `json:"data"`
}

func verifyCmd(out io.Writer, args []string) error {
	var checkpoint string
	var asJSON bool
	arg, help, err := parse("verify", args, func(fs *flag.FlagSet) {
		fs.BoolVar(&asJSON, "json", false, "")
		fs.StringVar(&checkpoint, "checkpoint", "", "")
	})
	if err != nil {
		return err
	}
	if help {
		_, werr := io.WriteString(out, hostUsage)
		return werr
	}
	d, rec, found, err := load(arg)
	if err != nil {
		return err
	}
	if !found {
		if asJSON {
			return writeVerifyJSON(out, verifyDTO{Deployment: d.String()})
		}
		fmt.Fprintf(out, "This host is not enrolled with %s. brig login enrolls it.\n", d)
		return nil
	}
	if err := laptopOnly(d, rec, "host verify"); err != nil {
		return err
	}

	pub, err := compsig.ParsePublicKey(rec.SigningPublicKey)
	if err != nil {
		return fmt.Errorf("the pinned signing key for %s does not parse, so no receipt can be verified: %s", d, clean(err.Error()))
	}

	lines, err := readJournal(d.String())
	if err != nil {
		// A symlink planted at the journal path, or a journal that will not read,
		// is a failure of its own: nothing is trusted from it.
		return fmt.Errorf("cannot read the receipts journal for %s: %s", d, clean(err.Error()))
	}

	dto := assess(d.String(), rec.ConnectorID, rec.SigningKeyID, rec.ReportingKeyID, pub, lines)
	if checkpoint != "" {
		cp, cerr := loadCheckpoint(checkpoint)
		if cerr != nil {
			return cerr
		}
		dto.Checkpoint = assessCheckpoint(cp, pub, dto.Account, dto.ledgerTo)
	}

	if asJSON {
		if werr := writeVerifyJSON(out, dto); werr != nil {
			return werr
		}
	} else {
		writeVerifyText(out, d.String(), dto)
	}
	if !verifyPassed(dto) {
		// The report is already printed; this error only sets the exit status and a
		// one-line summary. It is an ordinary failure, exit 1, not a usage error.
		return errors.New("brig host verify: a receipt or the chain did not verify")
	}
	return nil
}

// readJournal reads the receipts journal for a deployment through the host
// directory the lease store names.
func readJournal(deployment string) ([]hostagent.ReceiptLine, error) {
	ls, err := openLeases()
	if err != nil {
		return nil, err
	}
	stateDir := filepath.Dir(ls.Dir())
	return hostagent.ReadReceiptJournal(hostlease.ReportFilesFor(stateDir, deployment).Receipts)
}

// assess classifies each journal line and checks the line chain and the batch
// sequence range. It verifies a receipt with the pinned key against the batch the
// line says it answered, so a receipt re-signed for another batch is a failure.
func assess(deployment, connector, keyID, reportingKey string, pub *compsig.PublicKey, lines []hostagent.ReceiptLine) verifyDTO {
	dto := verifyDTO{Enrolled: true, Deployment: deployment, Total: len(lines), ChainIntact: true}
	for _, l := range lines {
		switch {
		case l.Unreadable:
			dto.Unreadable++
			dto.Failed++
			dto.Failures = append(dto.Failures, VerifyFailure{Reason: "unreadable"})
		case l.Receipt == nil:
			dto.None++
		case l.Connector != "" && (l.Connector != connector || l.KeyID != keyID):
			// A line records the enrollment it was verified under. One from before
			// a re-enrollment cannot verify with the key pinned now.
			dto.Earlier++
		default:
			if rcpt, reason := hostagent.VerifyLine(l, connector, pub); reason == "" {
				dto.Verified++
				switch {
				case dto.Account == "":
					dto.Account = rcpt.Account
				case rcpt.Account != dto.Account:
					dto.OtherAccounts++
					dto.Failed++
					dto.Failures = append(dto.Failures, VerifyFailure{BatchSeq: l.BatchSeq, Reason: "other_account"})
				}
				dto.ledgerTo = append(dto.ledgerTo, rcpt.LedgerToSeq)
			} else {
				dto.Failed++
				dto.Failures = append(dto.Failures, VerifyFailure{BatchSeq: l.BatchSeq, Reason: reason})
			}
		}
	}
	if at, ok := hostagent.ChainBreak(lines); !ok {
		dto.ChainIntact = false
		dto.ChainBreakAt = at + 1 // one-based line number
	}
	dto.SeqFrom, dto.SeqTo, dto.SeqGap = seqRange(currentLines(lines, reportingKey))
	return dto
}

// currentLines is the lines signed with the host's current reporting key, and
// those from before lines recorded one. Each brig login starts the batch
// sequence again at 1 with a new key, so a sequence checked across logins
// reads every login as a gap.
func currentLines(lines []hostagent.ReceiptLine, reportingKey string) []hostagent.ReceiptLine {
	if reportingKey == "" {
		return lines
	}
	var out []hostagent.ReceiptLine
	for _, l := range lines {
		if l.ReportingKey == "" || l.ReportingKey == reportingKey {
			out = append(out, l)
		}
	}
	return out
}

// seqRange is the lowest and highest batch sequence the lines record, and whether
// a gap or a repeat breaks the run between them.
func seqRange(lines []hostagent.ReceiptLine) (from, to int64, gap bool) {
	if len(lines) == 0 {
		return 0, 0, false
	}
	seqs := make([]int64, 0, len(lines))
	for _, l := range lines {
		if !l.Unreadable {
			seqs = append(seqs, l.BatchSeq)
		}
	}
	if len(seqs) == 0 {
		return 0, 0, false
	}
	sort.Slice(seqs, func(i, j int) bool { return seqs[i] < seqs[j] })
	for i := 1; i < len(seqs); i++ {
		if seqs[i] != seqs[i-1]+1 {
			gap = true
			break
		}
	}
	return seqs[0], seqs[len(seqs)-1], gap
}

// checkpointInput is a checkpoint file's two decoded halves.
type checkpointInput struct {
	statement []byte
	signature []byte
}

// loadCheckpoint reads a checkpoint file: a JSON object {"statement","signature"}
// with each value standard base64, as the deployment publishes it. A file that
// cannot be read or is not that shape is a usage error.
func loadCheckpoint(path string) (checkpointInput, error) {
	blob, rerr := os.ReadFile(path)
	if rerr != nil {
		return checkpointInput{}, cli.Usagef("brig host verify cannot read the checkpoint file: %s", clean(rerr.Error()))
	}
	var env struct {
		Statement string `json:"statement"`
		Signature string `json:"signature"`
	}
	if json.Unmarshal(blob, &env) != nil || env.Statement == "" || env.Signature == "" {
		return checkpointInput{}, cli.Usagef("the checkpoint file is not a {\"statement\",\"signature\"} object")
	}
	statement, serr := base64.StdEncoding.DecodeString(env.Statement)
	signature, gerr := base64.StdEncoding.DecodeString(env.Signature)
	if serr != nil || gerr != nil {
		return checkpointInput{}, cli.Usagef("the checkpoint statement or signature is not standard base64")
	}
	return checkpointInput{statement: statement, signature: signature}, nil
}

// assessCheckpoint verifies the checkpoint with the pinned key, checks its
// account against the one the receipts carry, and counts the verified receipts
// whose ledger rows the checkpoint covers, by the ledger_to_seq assess read
// from each. A checkpoint that does not verify, or is for another account, is
// a failure the exit status reflects.
func assessCheckpoint(cp checkpointInput, pub *compsig.PublicKey, account string, ledgerTo []int64) *CheckpointFields {
	cf := &CheckpointFields{AccountMatches: true}
	ck, err := hoststmt.VerifyCheckpoint(cp.statement, cp.signature, pub)
	if err != nil {
		var re *hoststmt.RefusalError
		if errors.As(err, &re) {
			cf.Reason = re.Reason
		} else {
			cf.Reason = "malformed"
		}
		return cf
	}
	cf.Verified = true
	cf.Account = ck.Account
	cf.HeadSeq = ck.HeadSeq
	if account != "" && ck.Account != account {
		cf.AccountMatches = false
		return cf
	}
	for _, to := range ledgerTo {
		if to == 0 {
			cf.NoRows++
			continue
		}
		if to <= ck.HeadSeq {
			cf.Covered++
		} else {
			cf.NotCovered++
		}
	}
	return cf
}

// verifyPassed reports whether everything present verified: no receipt failed,
// the chain is intact, and a checkpoint, if given, verified and was for the
// receipts' account.
func verifyPassed(dto verifyDTO) bool {
	if dto.Failed > 0 || !dto.ChainIntact {
		return false
	}
	if cf := dto.Checkpoint; cf != nil && (!cf.Verified || !cf.AccountMatches) {
		return false
	}
	return true
}

func writeVerifyJSON(out io.Writer, dto verifyDTO) error {
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(verifyDocument{APIVersion: policy.APIVersion, Kind: "HostVerify", Data: dto})
}

func writeVerifyText(out io.Writer, deployment string, dto verifyDTO) {
	row := func(label, v string) { fmt.Fprintf(out, "%-18s %s\n", label+":", v) }
	row("Deployment", deployment)
	if dto.Account != "" {
		row("Account", clean(dto.Account))
	}
	row("Receipts", fmt.Sprintf("%d", dto.Total))
	row("Verified", fmt.Sprintf("%d", dto.Verified))
	row("No receipt", fmt.Sprintf("%d", dto.None))
	row("Failed", fmt.Sprintf("%d", dto.Failed))
	if dto.Earlier > 0 {
		row("Earlier enrollment", fmt.Sprintf("%d, not checked against the current key", dto.Earlier))
	}
	if dto.Unreadable > 0 {
		row("Unreadable", fmt.Sprintf("%d", dto.Unreadable))
	}
	for _, f := range dto.Failures {
		fmt.Fprintf(out, "  batch %d: %s\n", f.BatchSeq, clean(f.Reason))
	}
	if dto.ChainIntact {
		row("Chain", "intact")
	} else {
		row("Chain", fmt.Sprintf("broken at line %d", dto.ChainBreakAt))
	}
	if dto.Total == 0 {
		row("Batch range", "none")
	} else {
		gap := "no gap"
		if dto.SeqGap {
			gap = "gap"
		}
		row("Batch range", fmt.Sprintf("%d-%d (%s)", dto.SeqFrom, dto.SeqTo, gap))
	}
	if cf := dto.Checkpoint; cf != nil {
		if cf.Verified {
			row("Checkpoint", "verified")
		} else {
			row("Checkpoint", fmt.Sprintf("not verified (%s)", clean(cf.Reason)))
		}
		if cf.Verified {
			if cf.AccountMatches {
				row("Checkpoint account", "matches the receipts")
			} else {
				row("Checkpoint account", fmt.Sprintf("differs (%s)", clean(cf.Account)))
			}
			row("Covered", fmt.Sprintf("%d at or below head_seq %d", cf.Covered, cf.HeadSeq))
			row("Not yet covered", fmt.Sprintf("%d", cf.NotCovered))
			if cf.NoRows > 0 {
				row("Wrote no rows", fmt.Sprintf("%d", cf.NoRows))
			}
		}
	}
}
