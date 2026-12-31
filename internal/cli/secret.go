package cli

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/brig-sh/brig/internal/notice"
	"github.com/brig-sh/brig/internal/secret"
	"github.com/brig-sh/brig/internal/tlspem"
	"github.com/brig-sh/brig/internal/wrap"

	// The gcp-secret-manager store that BRIG_SECRET_STORE can name. It
	// registers itself with secret.Open, which cannot import it: see the
	// package's register.go. Every binary built on this package can then
	// open it, the run's store and brig login's included.
	_ "github.com/brig-sh/brig/internal/secret/remote/gcpsm"
)

// openStore is the seam the CLI tests replace. Everything else goes through
// secret.Open, which picks the backend for the host.
var openStore = secret.Open

// secretCmd groups the secret verbs.
//
// create|update|read|delete|ls|import, and not the ls|show|set|rm the other
// nouns settled on. That is a decision rather than the one group nobody got
// round to: `set` means createOrUpdate, so a typo in the name writes a second
// secret instead of failing, and the run that needed the first one fails much
// later with a credential the sandbox never received. create and update each
// refuse the case the other is for, and a secret is the one thing here where
// silently writing the wrong item costs more than an inconsistent verb.
// TestSecretKeepsItsOwnVerbSetOnPurpose pins it, so that the next reader who
// notices the inconsistency finds the reason before changing it.
//
// Output goes to a writer rather than straight to stdout, because `read`
// writes a credential: a test that could not capture it would have to assert
// on the store instead, which is the one thing these tests are not about.
func secretCmd(out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New("secret needs a subcommand: create, read, update, delete, ls or import")
	}
	var err error
	switch args[0] {
	case "--help", "-h", "help":
		_, err = io.WriteString(out, secretUsage)
		return err
	case "create":
		err = writeSecret(args[1:], "create")
	case "update":
		err = writeSecret(args[1:], "update")
	case "read":
		err = readSecret(out, args[1:])
	case "delete":
		err = deleteSecret(out, args[1:])
	case "ls":
		err = listSecrets(out, args[1:])
	// The undocumented second spellings, removed in v0.5.0. delete and ls are
	// the words this group settled on -- see the note on secretUsage about why
	// the verb set here is not the one the other nouns use -- and rm and list
	// were never in the help text, so they were found by accident and then
	// written into scripts. Refused naming the word to type instead.
	case "rm":
		return removedf("brig secret rm", "brig secret delete")
	case "list":
		return removedf("brig secret list", "brig secret ls")
	case "import":
		err = importSecrets(out, args[1:])
	default:
		return fmt.Errorf("unknown secret subcommand %q (create, read, update, delete, ls, import)", args[0])
	}
	// A verb's own parser reports --help as an error, because that is how the
	// flag package says it. Asking for help is not a mistake, so it is answered
	// with the help and an exit code of zero.
	if errors.Is(err, flag.ErrHelp) {
		_, err = io.WriteString(out, secretUsage)
	}
	return err
}

// secretUsage is what `brig secret --help` prints. Held here rather than in
// main's usage text because it names the flags of five verbs, which is more
// than the one line the top-level list can give them.
const secretUsage = `brig secret -- keep secrets in your keyring

usage:
  brig secret create <name> [-f FILE] [--type tls|ca]   store a new secret
  brig secret update <name> [-f FILE] [--type tls|ca]   replace an existing one
  brig secret read   <name>             print the value
  brig secret delete <name> [-y]        remove it, after asking
  brig secret ls                        list names and dates, never values
  brig secret import <profile>          fill its secrets from your host, once
  brig secret import <profile> <name>   fill just the ones you name

flags:
  -f, --file FILE   read the value from a file, verbatim. ` + "`-`" + ` is stdin
      --stdin       read the value from stdin, which is the default
      --type tls    check the value as a client certificate chain with its key,
                    refuse an expired one, and remember when it expires
      --type ca     check the value as a bundle of CA certificates
  -y, --yes         with delete: the answer, given in advance
                    with import: replace a hand-created secret without asking
      --dry-run     with import: report what would be imported, and read the
                    sources to check them
      --from-command '<sh>'
                    with import: take one secret's value from a command's stdout
      --aws-profile NAME
                    with import of a from: aws secret: the local AWS profile to
                    point at. brig stores the pointer, never keys
      --role-arn ARN    with import: the sandbox assumes this role (recommended)
      --source-identity NAME
                    with --role-arn: override the source identity, which is
                    otherwise your login read from the profile's caller ARN
      --session-duration D
                    with --role-arn or --scope-policy: session lifetime, 25m
                    to 1h (default 30m)
      --policy-arns ARN[,ARN...]
                    with --role-arn: managed policies that narrow the role
                    session. The keys get what both allow
      --scope-policy FILE
                    with --aws-profile: the sandbox gets your own identity,
                    narrowed by the IAM policy in FILE. Needs aws 2.41.2
      --gcloud-configuration NAME
                    with import of a from: gcloud secret: the local gcloud
                    configuration to point at. brig stores the pointer, never
                    a token
      --impersonate-service-account EMAIL
                    with import: the sandbox acts as this service account
                    (recommended)
      --identity self   with import: the sandbox gets your own identity instead
                    of a role or a service account, for an aws or a gcloud
                    source

The value is never an argument, so it stays out of ps and out of your shell
history. Without -f the value is read from stdin, and one trailing line ending
is stripped from it.
`

// writeSecret backs both create and update, which differ only in the store
// call they make and in what a failure of it means.
//
// The order is the point: the name, then somewhere to put the value, and only
// then the value itself. A typo is reported without the secret being handled
// at all, and a host with no store says so before asking anyone to go and find
// a token -- reading first meant Linux answered `brig secret create gh` with
// "no value on stdin. Pipe one in", and only admitted there was nowhere to put
// it once they had.
func writeSecret(args []string, verb string) error {
	name, files, typ, err := nameAndFile(args, verb)
	if err != nil {
		return err
	}
	if err := secret.ValidName(name); err != nil {
		return err
	}
	store, err := openStore()
	if err != nil {
		return err
	}
	value, err := readValue(files)
	if err != nil {
		return err
	}
	// creds.Bind already skips an empty value whatever its source -- binding it
	// would shadow one baked into the image -- so an empty secret could never do
	// anything but confuse whoever went looking for why.
	if len(value) == 0 {
		return fmt.Errorf("%s %s was given an empty value, and brig skips empty "+
			"variables when it forwards them, so it would never reach a sandbox", verb, name)
	}

	// summary prints what the check found, once the value is stored.
	summary := func() {}
	// The checks name the case and never echo the value: a refused key is
	// still a key.
	switch typ {
	case "tls":
		cc, perr := tlspem.ParseClientCertificate(value, time.Now())
		if perr != nil {
			return fmt.Errorf("%s %s: the value is not a client certificate: %w", verb, name, perr)
		}
		// Said after the write, so a create that the store refuses does not
		// print a summary of a certificate it did not keep.
		summary = func() {
			fmt.Fprintln(os.Stderr, "brig: "+name+": "+tlspem.Summary(cc.Leaf))
			fmt.Fprintf(os.Stderr, "brig: %s: %d certificate(s) will be sent, %d will not (a root or a certificate off the chain)\n",
				name, cc.Chain(), cc.NotSent)
			for _, subject := range cc.Unsent {
				fmt.Fprintf(os.Stderr, "brig: %s: not sent: %s\n", name, subject)
			}
		}
		err = secret.WriteWithProvenance(store, name, value, secret.Provenance{
			V:         secret.ProvenanceVersion,
			ExpiresAt: cc.Leaf.NotAfter.UnixMilli(),
		}, verb == "update")
	case "ca":
		if _, _, perr := tlspem.ParseCA(value); perr != nil {
			return fmt.Errorf("%s %s: the value is not a CA bundle: %w", verb, name, perr)
		}
		fallthrough
	default:
		if verb == "create" {
			err = store.Create(name, value)
		} else {
			err = store.Update(name, value)
		}
	}
	// Both sentinels name the command that does what the user evidently meant.
	// The two mistakes are each other's mirror, and either one on its own is a
	// dead end without the other spelled out.
	switch {
	case errors.Is(err, secret.ErrExists):
		return fmt.Errorf("a secret named %q already exists. To replace it: brig secret update %s",
			name, name)
	case errors.Is(err, secret.ErrNotFound):
		return fmt.Errorf("no secret named %q. To create it: brig secret create %s", name, name)
	}
	if err == nil {
		summary()
	}
	return err
}

func readSecret(out io.Writer, args []string) error {
	name, err := onlyName(args, "read")
	if err != nil {
		return err
	}
	// The store also takes a renewal journal's name, which no secret has.
	// A journal can hold the only valid copy of a renewed credential, so
	// neither read nor delete reaches one.
	if err := secret.ValidName(name); err != nil {
		return err
	}
	store, err := openStore()
	if err != nil {
		return err
	}
	value, err := store.Read(name)
	if errors.Is(err, secret.ErrNotFound) {
		return fmt.Errorf("no secret named %q. `brig secret ls` lists them", name)
	}
	if err != nil {
		return err
	}
	if _, err := out.Write(value); err != nil {
		return err
	}
	// Nothing is added to a pipe, so `brig secret read x | ...` is byte-exact.
	// A terminal gets a newline, so the shell prompt is not left mid-line
	// against the tail of a token.
	if f, ok := out.(*os.File); ok && wrap.IsTerminal(f) {
		fmt.Fprintln(out)
		// create refuses to take a value from a terminal because the terminal
		// keeps what passes through it. That reason does not stop applying on
		// the way out: the value is now in the scrollback of a window that
		// outlives the command, and may be in a saved session besides. Said on
		// stderr, so a pipe is unaffected and so the value itself stays the
		// only thing on stdout.
		wrap.Stderr.Say(notice.New(name+" is now in this terminal's scrollback").
			Do("to keep it out, pipe it", "brig secret read "+name+" | ...").String())
	}
	return nil
}

func deleteSecret(out io.Writer, args []string) error {
	name, yes, err := nameAndYes("delete", "brig secret delete gh-token", args)
	if err != nil {
		return err
	}
	if err := secret.ValidName(name); err != nil {
		return err
	}
	store, err := openStore()
	if err != nil {
		return err
	}
	if err := confirmDelete(name, yes); err != nil {
		return err
	}
	gone := store.Delete(name)
	if gone != nil && !errors.Is(gone, secret.ErrNotFound) {
		return gone
	}
	// The renewal journal can hold a renewed copy of the value (see
	// internal/renew/journal.go), so a delete that left it would leave the
	// credential behind. It goes too, also when the secret is already gone:
	// no other command takes the journal's name.
	journal := secret.JournalName(name)
	err = store.Delete(journal)
	switch {
	case err != nil && !errors.Is(err, secret.ErrNotFound):
		if gone == nil {
			return fmt.Errorf("deleted %s, but not its renewal journal %s: %w", name, journal, err)
		}
		return fmt.Errorf("cannot delete the renewal journal %s: %w", journal, err)
	case gone != nil && err != nil:
		return fmt.Errorf("no secret named %q. `brig secret ls` lists them", name)
	case gone != nil:
		fmt.Fprintf(out, "deleted the renewal journal %s, which %s no longer had\n", journal, name)
		return nil
	}
	fmt.Fprintf(out, "deleted %s\n", name)
	return nil
}

// listSecrets prints the names and nothing else. Reading each value would be a
// separate decrypt of something nobody asked for, which is also what keeps
// `ls` free of any keychain prompt.
//
// Listing is the whole of it, so there is nothing an argument could mean.
// Taking one silently is how `brig secret ls gh-token` -- someone reaching for
// read -- prints everything and exits 0.
func listSecrets(out io.Writer, args []string) error {
	// --json is the one flag ls takes, in the local position as well as the
	// global one -- see globalJSON. Anything else is a token it would read and
	// discard: a flag it does not have, or a name that reads like a filter it
	// does not apply.
	jsonOut := globalJSON
	for _, a := range args {
		switch {
		case a == "--json":
			jsonOut = true
		case isHelp(a):
			return flag.ErrHelp
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("ls takes no flags other than --json, so it has no use for %s", a)
		default:
			return fmt.Errorf("ls lists every secret and takes no name. For one secret's "+
				"value: `brig secret read %s`", a)
		}
	}
	store, err := openStore()
	if err != nil {
		return err
	}
	list, err := store.List()
	if err != nil {
		return err
	}
	if jsonOut {
		// An empty store is data: [] and exit 0, not the prose hint below: a parser
		// reads an empty list, and the note about how to add one is for a person.
		return writeJSONDocument(out, "SecretList", secretListData(list))
	}
	// An empty store is an ordinary state, not an error, and is the moment to
	// say how to leave it.
	if len(list) == 0 {
		fmt.Fprintln(out, "no secrets yet. To add one: brig secret create <name>")
		return nil
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tUPDATED\tFROM")
	for _, s := range list {
		// A backend that cannot supply a date returns the zero time, and a
		// dash is what that looks like. See secret.Secret.Modified: inventing
		// one to keep the column full would be worse than a visible gap.
		updated := "-"
		if !s.Modified.IsZero() {
			updated = s.Modified.Local().Format("2006-01-02 15:04")
		}
		// A hand-created secret has no provenance and reads as a dash, the
		// same way an absent date does. Inventing "manual" would claim brig
		// knows something it does not: an item another tool wrote into the
		// namespace looks identical.
		from := "-"
		if s.Provenance.From != "" {
			from = s.Provenance.From
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", s.Name, updated, from)
	}
	return w.Flush()
}

// secretJSON is one secret as data, the SecretList row: the name, when it was
// last written, and where it came from -- and never the value, which List does
// not decrypt and neither does this. modified is RFC 3339 and omitted when the
// backend carries no date; provenance is omitted when the secret was created by
// hand, the same "absent rather than invented" rule the text column follows.
type secretJSON struct {
	Name       string `json:"name"`
	Modified   string `json:"modified,omitempty"`
	Provenance string `json:"provenance,omitempty"`
}

// secretListData turns store.List into the SecretList payload. The list is the
// same [] secret.Secret the text listing reads, names and dates only, so the two
// forms cannot come to disagree about what is stored. An empty store is an empty
// list, not nil, so the payload is data: [] rather than data: null.
func secretListData(list []secret.Secret) []secretJSON {
	out := make([]secretJSON, 0, len(list))
	for _, s := range list {
		row := secretJSON{Name: s.Name, Provenance: s.Provenance.From}
		if !s.Modified.IsZero() {
			row.Modified = s.Modified.Format(time.RFC3339)
		}
		out = append(out, row)
	}
	return out
}

// isHelp reports whether a token is someone asking for help. The verbs that
// parse with the flag package get -h and --help from it; this is for the ones
// that read their arguments themselves, so that all five answer the same way.
func isHelp(arg string) bool {
	return arg == "--help" || arg == "-h" || arg == "help"
}

// confirmDelete asks before a delete goes through.
//
// A deleted secret is gone: nothing in brig keeps a copy, and the keychain
// keeps no history of its own, so the value is unrecoverable the moment the
// item is removed. Every other destructive brig command acts on something that
// can be recreated -- a sandbox reboots, a profile is re-exported -- which is
// why this is the one verb that stops to ask.
//
// Without a terminal there is nobody to answer, and assuming yes would make
// the scripted case the one that cannot be stopped. So it refuses and names
// the flag that answers in advance, the same shape wrap's own confirm uses for
// an unverified image.
//
// Both refusals name -y, because the two arrive at the same place from either
// direction: no terminal to ask on, or a terminal that answered nothing.
// IsTerminal now asks the terminal driver rather than the file's mode, so a
// run with stdin on /dev/null takes the first path instead of the second --
// it used to count as a terminal, put the question to a file, and reach the
// EOF below. Either way that is a cron job or a unit file, exactly the caller
// who needs to be told about the flag.
func confirmDelete(name string, yes bool) error {
	if yes {
		return nil
	}
	if !wrap.IsTerminal(os.Stdin) {
		return fmt.Errorf("deleting %q cannot be undone, and there is no terminal to ask on. "+
			"Pass -y to answer in advance: brig secret delete %s -y", name, name)
	}
	// The question goes to stderr, so a delete inside a pipeline still asks it
	// where a person can see it rather than into whatever is reading stdout.
	wrap.Stderr.Ask(fmt.Sprintf("delete %q? The value cannot be recovered", name))
	line, err := readAnswer(os.Stdin)
	if err != nil {
		// EOF is the answer a closed stdin gives, and it is not yes.
		return fmt.Errorf("aborted: %q was not deleted. To answer in advance: "+
			"brig secret delete %s -y", name, name)
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return nil
	}
	return fmt.Errorf("aborted: %q was not deleted", name)
}

// maxAnswerBytes is how much of a yes/no answer is worth reading. "yes" and a
// line ending is four; the rest of the allowance is for a fat-fingered line
// somebody still means as an answer.
const maxAnswerBytes = 64

// readAnswer reads one line of yes-or-no and stops there.
//
// Unbounded, this read is a question that can be answered with a stream: the
// delete prompt pointed at /dev/zero reached 6.75 GB of resident memory
// looking for a newline that was never coming. Nothing past the first line
// could change the answer, so nothing past it is read. A source that fills the
// allowance without ending a line is not answering the question, and the
// caller treats the error the same way it treats EOF -- as not-yes.
func readAnswer(r io.Reader) (string, error) {
	return bufio.NewReader(io.LimitReader(r, maxAnswerBytes)).ReadString('\n')
}

// ReadAnswer is readAnswer, for a command a build adds.
func ReadAnswer(r io.Reader) (string, error) { return readAnswer(r) }

// nameAndYes parses the arguments of a verb that takes one name and the -y
// that says its question has already been answered.
//
// Same shape as nameAndFile, and for the same reason: `delete -y gh-token` and
// `delete gh-token -y` are both lines people type, and Parse stops at the
// first bare word.
//
// The verb and the example it prints are parameters because `brig agent rm`
// asks a question of its own now, and every word of these messages is about
// the command the person typed. Two copies of the loop below would drift.
func nameAndYes(verb, example string, args []string) (name string, yes bool, err error) {
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.BoolVar(&yes, "y", false, "")
	fs.BoolVar(&yes, "yes", false, "")

	var words []string
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return "", false, err
			}
			msg := err.Error()
			if flagName, ok := strings.CutPrefix(msg, "flag provided but not defined: "); ok {
				msg = "unknown flag " + spell(flagName)
			} else {
				msg = rewriteFlagError(err).Error()
			}
			return "", false, fmt.Errorf("%s (%s takes -y)", msg, verb)
		}
		if fs.NArg() == 0 {
			break
		}
		words = append(words, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	switch len(words) {
	case 0:
		return "", false, fmt.Errorf("%s needs a name, for example `%s`", verb, example)
	case 1:
		name = words[0]
	default:
		return "", false, fmt.Errorf("%s takes one name, not %q", verb, words[1])
	}
	return name, yes, nil
}

// ParseInterleaved parses fs over args and returns the bare words, letting
// flags stand before or after them. An unknown flag is a usage error that
// names the flags the verb takes. takes lists them, as in "--browser and
// --device", and is empty for a verb that takes none.
func ParseInterleaved(fs *flag.FlagSet, args []string, takes string) ([]string, error) {
	var words []string
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			msg := rewriteFlagError(err).Error()
			if name, ok := strings.CutPrefix(err.Error(), "flag provided but not defined: "); ok {
				msg = "unknown flag " + spell(name)
			}
			if takes == "" {
				return nil, usagef("%s (brig %s takes no flag)", msg, fs.Name())
			}
			return nil, usagef("%s (brig %s takes %s)", msg, fs.Name(), takes)
		}
		if fs.NArg() == 0 {
			return words, nil
		}
		words = append(words, fs.Arg(0))
		rest = fs.Args()[1:]
	}
}

// onlyName takes the single bare word a read gets. It takes no flag, so
// anything beginning with a dash is a mistake worth naming rather than a name
// worth storing.
func onlyName(args []string, verb string) (string, error) {
	if len(args) == 0 {
		return "", fmt.Errorf("%s needs a name, for example `brig secret %s gh-token`", verb, verb)
	}
	// Ahead of the count, so `read -f key.pem` is reported as the flag it is
	// rather than as two names. Checked at all because otherwise a flag
	// becomes a name to look up, and the error is the baffling
	// `no secret named "-f"`.
	for _, a := range args {
		if isHelp(a) {
			return "", flag.ErrHelp
		}
		if strings.HasPrefix(a, "-") {
			return "", fmt.Errorf("%s takes no flags, so it has no use for %s. "+
				"It takes a name: `brig secret %s gh-token`", verb, a, verb)
		}
	}
	if len(args) > 1 {
		return "", fmt.Errorf("%s takes one name, not %q", verb, args[1])
	}
	return args[0], nil
}

// nameAndFile parses a write's arguments.
//
// Nothing here passes through to another program, so an unrecognised flag is a
// mistake rather than someone else's argument, and the flag package can reject
// it outright. Parse stops at the first bare word, so the name -- which comes
// before the flag in `create gh -f key.pem` -- is lifted out and parsing
// continues, exactly as exportProfile does.
func nameAndFile(args []string, verb string) (name string, files []string, typ string, err error) {
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	fs.Var((*fileList)(&files), "f", "")
	fs.Var((*fileList)(&files), "file", "")
	// --stdin is the default, and is accepted so that writing it out loud
	// works rather than failing on a flag the docs describe.
	var stdin bool
	fs.BoolVar(&stdin, "stdin", false, "")
	fs.StringVar(&typ, "type", "", "")

	var words []string
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return "", nil, "", err
			}
			msg := err.Error()
			if flagName, ok := strings.CutPrefix(msg, "flag provided but not defined: "); ok {
				msg = "unknown flag " + spell(flagName)
			} else {
				msg = rewriteFlagError(err).Error()
			}
			return "", nil, "", fmt.Errorf("%s (%s takes -f, --stdin and --type)", msg, verb)
		}
		if fs.NArg() == 0 {
			break
		}
		words = append(words, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if seen(fs, "type") && typ != "tls" && typ != "ca" {
		return "", nil, "", fmt.Errorf("--type %q is not tls or ca", typ)
	}
	switch len(words) {
	case 0:
		return "", nil, "", fmt.Errorf("%s needs a name, for example `brig secret %s gh-token`", verb, verb)
	case 1:
		name = words[0]
	default:
		return "", nil, "", fmt.Errorf("%s takes one name, not %q", verb, words[1])
	}
	// An empty -f is not the same line as no -f at all, which is what seen
	// distinguishes. `-f "$KEYFILE"` with the variable unset is how it gets
	// typed, and falling through to stdin there stores whatever the script had
	// on it under the name and reports success.
	if hasValue(files, "") {
		return "", nil, "", errors.New("-f was given an empty path. Leave it out to read stdin, " +
			"or pass `-f -` to say so")
	}
	// Two sources named at once is a line whose meaning cannot be guessed, and
	// guessing it would silently store the wrong one of them.
	if stdin && hasOtherThanStdin(files) {
		return "", nil, "", errors.New("--stdin and -f name two different sources; pass one")
	}
	return name, files, typ, nil
}

// readValue reads the secret from a file, or from stdin by default.
//
// A single trailing line ending is stripped from stdin because
// `echo tok | brig secret create x` is the line people type, and a stored
// newline breaks an auth header in a way that reads like a bad token. CRLF
// counts as one line ending: a lone \r left behind fails the same way and is
// harder to spot in a bug report. A \r without a \n is kept, because nothing
// produces one by accident the way `echo` produces the other.
//
// A file is taken verbatim: its bytes are what it holds, and a PEM key's final
// newline belongs to it. `printf` covers wanting exact bytes from stdin, so
// there is no flag for that.
func readValue(files []string) ([]byte, error) {
	if len(files) > 1 || (len(files) == 1 && files[0] != "-") {
		return readFiles(files)
	}
	return readStdin()
}

// readStdin reads the value from stdin and strips one trailing line ending,
// the way `echo tok | brig secret create x` expects. A -f - among several
// files reads it the same way, so the stored value does not depend on whether
// stdin came alone.
func readStdin() ([]byte, error) {
	// Without this, `brig secret create x` at a prompt looks like a hang, and
	// the way out of it -- typing the secret, then Ctrl-D -- leaves the value
	// in the terminal scrollback. It holds for `-f -` beside other files too.
	if wrap.IsTerminal(os.Stdin) {
		return nil, errors.New("no value on stdin. Pipe one in, or pass -f <file>:\n" +
			"  printf %s \"$TOKEN\" | brig secret create gh-token\n" +
			"  brig secret create deploy-key -f ~/.ssh/id_ed25519")
	}
	value, err := readCapped(os.Stdin, "stdin")
	if err != nil {
		return nil, err
	}
	if v, ok := bytes.CutSuffix(value, []byte("\n")); ok {
		return bytes.TrimSuffix(v, []byte("\r")), nil
	}
	return value, nil
}

// fileList collects every -f, in the order given. A flag.Value that keeps the
// last one would store `-f client.crt -f client.key` as the key alone.
type fileList []string

func (l *fileList) String() string { return strings.Join(*l, ",") }

func (l *fileList) Set(v string) error {
	*l = append(*l, v)
	return nil
}

func hasValue(files []string, v string) bool {
	for _, f := range files {
		if f == v {
			return true
		}
	}
	return false
}

func hasOtherThanStdin(files []string) bool {
	for _, f := range files {
		if f != "-" {
			return true
		}
	}
	return false
}

// readFiles appends the files in the order given, as `cat` would, with a line
// break between two when the first does not end in one. Each is taken verbatim
// and the whole is held to the same cap as one value. `-` names stdin.
func readFiles(files []string) ([]byte, error) {
	var out []byte
	for _, name := range files {
		var part []byte
		var err error
		if name == "-" {
			part, err = readStdin()
		} else {
			part, err = readFile(name)
		}
		if err != nil {
			return nil, err
		}
		if len(out) > 0 && len(part) > 0 && out[len(out)-1] != '\n' {
			out = append(out, '\n')
		}
		out = append(out, part...)
		if len(out) > maxValueBytes {
			return nil, fmt.Errorf("the files are over %d bytes together, which is larger than "+
				"any secret brig can store", maxValueBytes)
		}
	}
	return out, nil
}

func readFile(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return readCapped(f, name)
}

// maxValueBytes is where reading a secret stops.
//
// This is a refusal of streams, not a limit on secrets. Reading stdin to the
// end first is not free: `brig secret create x` pointed at /dev/zero read
// until it had 12.5 GB in memory, three seconds in. Nothing that is a
// credential comes near this: a credential document with plugin state or a
// pair of JWTs is a few kilobytes, and an RSA private key under 4 KB. Above
// it there is no plausible secret at the other end at all.
const maxValueBytes = 64 << 10

// readCapped reads a secret and refuses one that does not end.
func readCapped(r io.Reader, what string) ([]byte, error) {
	value, err := io.ReadAll(io.LimitReader(r, maxValueBytes+1))
	if err != nil {
		return nil, err
	}
	if len(value) > maxValueBytes {
		return nil, fmt.Errorf("the value on %s is over %d bytes, which is larger than any "+
			"secret brig can store. If that is a file or a stream rather than a "+
			"credential, this is the wrong one", what, maxValueBytes)
	}
	return value, nil
}
