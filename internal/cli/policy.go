package cli

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/buildinfo"
	"github.com/brig-sh/brig/internal/notice"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/session"
	"github.com/brig-sh/brig/internal/wrap"
	"sigs.k8s.io/yaml"
)

// policyUsage is what `brig policy --help` prints.
const policyUsage = `brig policy -- manage egress policies and what they bind

usage:
  brig policy ls                                    every policy, and what binds it
  brig policy create <name> [--force]               write a starter, then open it
  brig policy create <name> [--force] < FILE        write the policy on stdin
  brig policy edit <name> [--force]                 open yours in $VISUAL or $EDITOR
  brig policy show <name> [--json]                  print the parsed document, presets expanded
  brig policy show --preset <preset> [--json]       print the route a preset expands to
  brig policy rm <name> [--force]                   delete it
  brig policy attach <policy> <profile> [-n NAME]   bind it to a profile, or one session
  brig policy detach <policy> <profile> [-n NAME]   reverse an attach
  brig policy check <profile> [-n NAME]             what is bound, and whether it can enforce anything
  brig policy render-cilium <file> [flags]          print the egress section as a CiliumNetworkPolicy

flags:
  -f, --force   with create: replace a file already there
                with edit: save a rename that would orphan a binding
                with rm: delete one that is bound to something
      --json    with show: render JSON rather than YAML
      --preset  with show: a preset brig ships, not a policy
      --name, --namespace, --selector k=v
                with render-cilium: the object name (default: the policy's),
                its namespace, and a pod label (repeatable)
      --pod-identity, --cluster
                with render-cilium: a rule to the EKS Pod Identity agent, and
                a rule to every pod and node of the cluster
      --broker-address ADDR, --dns-search DOMAIN
                with render-cilium: the node broker's address
                (default: 169.254.171.1), and a search domain of the pod's
                resolver beyond cluster.local (repeatable)
      --cluster-cidr CIDR
                with render-cilium: a range the cluster's pods and nodes take
                their addresses from (repeatable), so a cidr rule that covers
                them reaches them too
  -n, --name    with attach/detach/check: one session by name, not every run

A policy is a named document declaring what an agent may reach outbound,
and the brokered routes it may use. attach binds it to a profile's every run,
or -- with -n -- to one session; a profile's own inline policy: field does the
same without a separate attach.
`

// rejectPolicyTail refuses a word the policy listing has no place for, and
// returns flag.ErrHelp for a help token so policyCmd's translation answers it
// with the group's usage, the way `brig policy show --help` is answered.
//
// The check sits here, at the spellings that reach listPolicies, rather than
// inside it: listPolicies stays a printer, taking no operands and no flags.
func rejectPolicyTail(tail []string) error {
	if len(tail) == 0 {
		return nil
	}
	if isHelp(tail[0]) {
		return flag.ErrHelp
	}
	return usagef("unexpected argument %q; `brig policy ls` takes no arguments", tail[0])
}

// policyCmd groups the policy verbs.
func policyCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("policy needs a subcommand: ls, create, edit, show, rm, attach, detach, check or render-cilium")
	}
	var err error
	switch args[0] {
	case "--help", "-h", "help":
		fmt.Print(policyUsage)
		return nil
	case "ls":
		if err = rejectPolicyTail(args[1:]); err == nil {
			err = listPolicies()
		}
	// list was never in the help text, so it was found by accident and then
	// scripted. Removed in v0.5.0 after a release of notices, and refused
	// naming the spelling to keep.
	case "list":
		return removedf("brig policy list", "brig policy ls")
	case "create":
		err = createPolicy(args[1:])
	case "edit":
		err = editPolicy(args[1:])
	case "show":
		err = showPolicy(args[1:])
	case "rm":
		err = removePolicy(args[1:])
	case "attach":
		err = attachPolicy(args[1:])
	case "detach":
		err = detachPolicy(args[1:])
	case "check":
		err = checkPolicy(args[1:])
	case "render-cilium":
		err = renderCiliumPolicy(args[1:])
	default:
		return fmt.Errorf("unknown policy subcommand %q (ls, create, edit, show, rm, attach, detach, check, render-cilium)", args[0])
	}
	// A verb's own parser reports --help as an error, because that is how
	// the flag package says it. Asking for help is not a mistake, so it is
	// answered with the help and an exit code of zero, the same translation
	// profileCmd and secretCmd make.
	if errors.Is(err, flag.ErrHelp) {
		fmt.Print(policyUsage)
		return nil
	}
	return err
}

// loadPolicies calls LoadAll and reports it the same way for every caller:
// a directory it could not even read comes back as an error, so a caller
// does not fall through to a message that means "empty" or "not found" when
// the truth is brig could not look. Anything softer -- one bad file, a
// duplicate name -- is a non-nil map with the same failures LoadAll always
// reported, printed here once rather than in every caller.
func loadPolicies(dir string) (map[string]policy.Entry, error) {
	entries, err := policy.LoadAll(dir)
	if entries == nil {
		return nil, err
	}
	if err != nil {
		wrap.Stderr.Error(err.Error())
	}
	return entries, nil
}

// listPolicies prints every policy that parses, by name and description,
// and -- for one that is bound to anything -- what binds it.
//
// A directory holding one policy that fails to parse still lists the
// others: LoadAll reports the failure on stderr and returns everything that
// did load.
func listPolicies() error {
	entries, err := loadPolicies(policy.Dir())
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)

	// A policy.Bindings failure -- an attachments.yaml that is unreadable
	// or fails to parse -- is not this command's to fail over: listing
	// policies never depended on that file before attach existed, and a
	// broken attachments.yaml is exactly the kind of thing someone would
	// still want `brig policies` to work while diagnosing. Warn and list
	// without the bound-to lines rather than print nothing at all.
	bound, err := policy.Bindings(policy.Dir(), profile.All())
	if err != nil {
		wrap.Stderr.Error(err.Error())
	}
	for _, name := range names {
		fmt.Printf("%-15s %s\n", name, entries[name].Policy.Metadata.Description)
		if b := bound[name]; len(b) > 0 {
			fmt.Printf("                bound to: %s\n", strings.Join(b, ", "))
		}
	}
	// bound can name something entries does not: --force on rm, or on an
	// edit's rename, leaves the binding behind on purpose. Both say so at
	// the time, and then nothing does -- so a listing is the one place that
	// leftover would ever surface again.
	orphaned := policy.Orphaned(bound, entries)
	// "no policies yet" would contradict the line under it: having nothing
	// to manage and having a binding to clean up are different states.
	if len(names) == 0 && len(orphaned) == 0 {
		fmt.Printf("no policies yet; your own live in %s\n", policy.Dir())
		fmt.Printf("brig policy create <name> writes a starter one\n")
	}
	// "not loaded" rather than "no such policy": a name is here because
	// nothing loaded under it, and that has two causes brig cannot always
	// tell apart. Either nothing declares it -- the --force case -- or the
	// file that declares it would not parse, and an unparseable file has no
	// readable name to match against. Claiming it does not exist would
	// argue against the fix in that second case; LoadAll has already named
	// the file and the parse error on stderr.
	for _, name := range orphaned {
		fmt.Printf("%-15s (not loaded; bound to %s)\n", name, strings.Join(bound[name], ", "))
	}
	return nil
}

// lookupPolicy finds one policy by name, or says which command lists what
// exists. Feeds show, edit and rm alike.
func lookupPolicy(name string) (policy.Entry, error) {
	entries, err := loadPolicies(policy.Dir())
	if err != nil {
		return policy.Entry{}, err
	}
	e, ok := entries[name]
	if !ok {
		return policy.Entry{}, fmt.Errorf("unknown policy %q. `brig policy ls` lists them", name)
	}
	return e, nil
}

// parseWords runs fs against args, lifting each bare word past whatever
// flags fs defines, so `create no-net --force` and `create --force no-net`
// -- either order anyone actually types -- parse the same. Parse alone
// stops at the first bare word and would otherwise leave a flag that comes
// after it sitting unparsed in Args.
//
// verb and takes name the subcommand and the flags it accepts, both only
// for the error an unrecognised flag produces.
func parseWords(verb, takes string, fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	var words []string
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			msg := err.Error()
			if flagName, ok := strings.CutPrefix(msg, "flag provided but not defined: "); ok {
				msg = "unknown flag " + spell(flagName)
			} else {
				msg = rewriteFlagError(err).Error()
			}
			return nil, fmt.Errorf("%s (%s takes %s)", msg, verb, takes)
		}
		if fs.NArg() == 0 {
			break
		}
		words = append(words, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	return words, nil
}

// showPolicy prints the parsed document for one policy: YAML by default,
// --json for anything consuming it programmatically.
//
// Each route is printed with its preset expanded, so the output says what the
// route does without the preset file beside it. --preset prints one preset
// the same way, with no policy around it.
func showPolicy(args []string) error {
	asJSON := false
	preset := ""
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	fs.BoolVar(&asJSON, "json", false, "")
	fs.StringVar(&preset, "preset", "", "")
	words, err := parseWords("show", "--json and --preset", fs, args)
	if err != nil {
		return err
	}
	var (
		doc any
		// notes holds, per route, the lifecycle or grant comment for the
		// YAML form, and mcpNotes the grant comment per MCP server.
		notes, mcpNotes []string
	)
	switch {
	case preset != "" && len(words) > 0:
		return fmt.Errorf("policy show takes a name or --preset, not both")
	case seen(fs, "preset"):
		if preset == "" {
			return errors.New("policy show --preset needs a value, for example `brig policy show --preset claude-code`")
		}
		r, err := policy.PresetRoute(v1alpha1.Preset(preset))
		if err != nil {
			return err
		}
		modes, err := policy.PresetModes(v1alpha1.Preset(preset))
		if err != nil {
			return err
		}
		doc = struct {
			v1alpha1.Route
			Modes []v1alpha1.RouteMode `json:"modes"`
		}{r, modes}
	case len(words) == 0:
		return errors.New("policy show needs a name, for example `brig policy show no-net`")
	case len(words) > 1:
		return fmt.Errorf("policy show takes one name, not %q", words[1])
	default:
		entry, err := lookupPolicy(words[0])
		if err != nil {
			return err
		}
		expanded, err := policy.Expand(entry.Policy)
		if err != nil {
			return err
		}
		// A policy document never names credential.lifecycle, so the field
		// is left out and said in a comment. The output then parses as the
		// policy it prints.
		for i := range expanded.Spec.Routes {
			r := &expanded.Spec.Routes[i]
			note := ""
			if r.Credential != nil && r.Credential.Lifecycle != "" {
				note = fmt.Sprintf("# lifecycle: %s, set by preset %s", r.Credential.Lifecycle, r.Preset)
				r.Credential.Lifecycle = ""
			}
			if r.Credential.Granted() {
				note = grantNote
			}
			notes = append(notes, note)
		}
		// A server with a preset may not set url or inject, since the preset
		// fixes where the credential goes. Printed, they would make a policy
		// brig refuses to load, so show leaves them to the preset.
		for i := range expanded.Spec.MCP {
			s := &expanded.Spec.MCP[i]
			if s.Preset != "" {
				s.URL, s.Inject = "", nil
			}
			note := ""
			if s.Credential.Granted() {
				note = grantNote
			}
			mcpNotes = append(mcpNotes, note)
		}
		doc = expanded
	}
	var blob []byte
	if asJSON {
		blob, err = json.MarshalIndent(doc, "", "  ")
		blob = append(blob, '\n')
	} else {
		blob, err = routesYAML(doc, notes, mcpNotes)
	}
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(blob)
	return err
}

// grantNote is the comment policy show prints under a credential that is
// granted at run time. The document names no secret for it, and the comment
// says where the credential comes from instead.
const grantNote = "# grant: the credential is granted at run time on the broker's control socket; " +
	"no secret is named, and none is read"

// routesYAML marshals doc as YAML, with notes[i] as a comment under the
// credential: key of route i, and mcpNotes[i] under that of MCP server i.
// Each note goes in as a key of that credential
// map, named with a random marker, so the encoder places it inside the route
// and a metadata value that reads like a route cannot take it. A marker
// starts with a digit, so it sorts before every field name and the comment
// is the first line under credential:.
func routesYAML(doc any, notes, mcpNotes []string) ([]byte, error) {
	// The servers are numbered after the routes, so one marker serves both.
	notes = append(slices.Clone(notes), mcpNotes...)
	nRoutes := len(notes) - len(mcpNotes)
	if !slices.ContainsFunc(notes, func(n string) bool { return n != "" }) {
		return yaml.Marshal(doc)
	}
	blob, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	var tree map[string]any
	dec := json.NewDecoder(bytes.NewReader(blob))
	dec.UseNumber()
	if err := dec.Decode(&tree); err != nil {
		return nil, err
	}
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	marker := fmt.Sprintf("0brig-note-%x-", nonce)
	spec, _ := tree["spec"].(map[string]any)
	routes, _ := spec["routes"].([]any)
	servers, _ := spec["mcp"].([]any)
	for i, note := range notes {
		list, at := routes, i
		if i >= nRoutes {
			list, at = servers, i-nRoutes
		}
		if note == "" || at >= len(list) {
			continue
		}
		owner, _ := list[at].(map[string]any)
		if cred, ok := owner["credential"].(map[string]any); ok {
			cred[marker+strconv.Itoa(i)] = ""
		}
	}
	if blob, err = yaml.Marshal(tree); err != nil {
		return nil, err
	}
	lines := strings.Split(string(blob), "\n")
	for j, line := range lines {
		indent, rest, ok := strings.Cut(line, marker)
		if !ok {
			continue
		}
		digits, _, _ := strings.Cut(rest, ":")
		i, err := strconv.Atoi(digits)
		if err != nil || i >= len(notes) {
			return nil, fmt.Errorf("policy show: a route note did not come back from the YAML encoder")
		}
		lines[j] = strings.TrimRight(indent, "\"'") + notes[i]
	}
	return []byte(strings.Join(lines, "\n")), nil
}

// parseNameAndForce pulls one name and an optional --force/-f out of args,
// working the same way around a bare word landing after the flag that
// showPolicy and parseAttachArgs also do. verb names the subcommand, for
// its error messages.
func parseNameAndForce(verb string, args []string) (name string, force bool, err error) {
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	fs.BoolVar(&force, "force", false, "")
	fs.BoolVar(&force, "f", false, "")
	words, err := parseWords(verb, "--force", fs, args)
	if err != nil {
		return "", false, err
	}
	if len(words) == 0 {
		return "", false, fmt.Errorf("policy %s needs a name, for example `brig policy %s no-net`", verb, verb)
	}
	if len(words) > 1 {
		return "", false, fmt.Errorf("policy %s takes one name, not %q", verb, words[1])
	}
	return words[0], force, nil
}

// createPolicy writes a starter policy document, then opens it in your
// editor: $VISUAL, then $EDITOR, then vi. With a pipe or a file on stdin, it
// writes that document instead and opens no editor.
func createPolicy(args []string) error {
	name, force, err := parseNameAndForce("create", args)
	if err != nil {
		return err
	}
	if err := policy.CheckName(name); err != nil {
		return err
	}
	// The file this name would produce is one the policy directory keeps
	// for something else, so writing it would destroy that file's contents
	// and the policy would be invisible anyway -- LoadAll skips the name.
	// Refused regardless of --force: forcing is for replacing a policy you
	// own, not for overwriting brig's own bookkeeping.
	if policy.IsReservedName(name) {
		return fmt.Errorf("%q is reserved: brig keeps %s.yaml in the policy directory for its own "+
			"records, so a policy cannot be called that. Pick another name", name, name)
	}

	dir := policy.Dir()
	path := filepath.Join(dir, name+".yaml")

	// The name lives inside the file, not in its filename, so a name taken
	// by some other file is refused here regardless of --force: forcing
	// would just leave two files declaring the same name, which is the
	// problem this check exists to prevent.
	entries, err := loadPolicies(dir)
	if err != nil {
		return err
	}
	if existing, ok := entries[name]; ok && existing.Path != path {
		return fmt.Errorf("policy %q already exists, declared in %s. Edit it directly with "+
			"`brig policy edit %s`, or remove that file first", name, existing.Path, name)
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// A starter document is generated bytes with nothing worth keeping, but
	// the file it would replace might not be, so create refuses to
	// overwrite one without --force.
	mode := os.FileMode(0o644)
	existed := false
	if info, err := os.Stat(path); err == nil {
		existed = true
		mode = info.Mode().Perm()
	}
	piped := stdinPiped()
	if !force && existed {
		with := "a fresh starter"
		if piped {
			with = "the document on stdin"
		}
		return fmt.Errorf("%s already exists. Edit it directly with `brig policy edit %s`, "+
			"or pass --force to replace it with %s", path, name, with)
	}

	// A document on stdin is checked before anything is written, so a
	// refused one leaves no file behind.
	content := policyStarter(name)
	if piped {
		blob, err := io.ReadAll(os.Stdin)
		if err != nil {
			return fmt.Errorf("reading stdin: %w", err)
		}
		if len(bytes.TrimSpace(blob)) == 0 {
			return fmt.Errorf("stdin is empty; pipe a policy document into `brig policy create %s`, "+
				"or run it in a terminal to edit a starter", name)
		}
		p, err := policy.Parse(blob)
		if err != nil {
			return fmt.Errorf("%s was not written: %w", path, err)
		}
		// The file name and the policy name must agree, or the policy is
		// listed and attached under a name the command never used.
		if p.Metadata.Name != name {
			return fmt.Errorf("%s was not written: the document is named %q, not %q", path, p.Metadata.Name, name)
		}
		content = string(blob)
	}

	// The starter is written beside path, not over it, and only moved into
	// place once the save is known to parse. path is never touched until
	// that rename -- whether it is about to be created for the first time
	// or --force is replacing what is already there -- so a failing editor
	// or an unparseable save can never destroy real content that --force
	// would otherwise have overwritten before the editor even ran.
	tmp, err := os.CreateTemp(dir, ".brig-policy-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}

	if !piped {
		editor := editorCommand()
		cmd := exec.Command(editor[0], append(editor[1:], tmpPath)...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			os.Remove(tmpPath)
			return fmt.Errorf("%s: %w", editor[0], err)
		}

		if _, err := readPolicyFile(tmpPath); err != nil {
			// Not written: path is exactly as it was before create ran (or
			// still absent). The draft is left at tmpPath, named in the
			// error, so it is not lost -- only not yet valid.
			return fmt.Errorf("%s was not written: %w\nyour edit is still at %s",
				path, err, tmpPath)
		}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		os.Remove(tmpPath)
		return err
	}
	fmt.Printf("%s created\n", path)
	return nil
}

// stdinPiped reports whether stdin is a pipe or a regular file, as `|`, `<`
// and a heredoc give it. A terminal or /dev/null is neither, so create opens
// the editor as before.
func stdinPiped() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && (fi.Mode()&os.ModeNamedPipe != 0 || fi.Mode().IsRegular())
}

// policyStarter is a minimal, valid policy document to start editing from.
func policyStarter(name string) string {
	return fmt.Sprintf(`# yaml-language-server: $schema=%s
apiVersion: %s
kind: Policy
metadata:
  name: %s
  description:
spec:
  egress:
    default: deny
    allow:
      - host: api.anthropic.com
`, starterPolicySchemaURL(buildinfo.Read().Version), policy.APIVersion, name)
}

// editPolicy opens an existing policy in a scratch copy, and only replaces
// the file with what you saved if the copy still parses and validates: the
// real file is untouched until that check passes, rather than edited in
// place and reported afterwards.
func editPolicy(args []string) error {
	name, force, err := parseNameAndForce("edit", args)
	if err != nil {
		return err
	}
	entry, err := lookupPolicy(name)
	if err != nil {
		return err
	}

	original, err := os.ReadFile(entry.Path)
	if err != nil {
		return err
	}
	// The system temp directory, not policy.Dir(): a scratch copy that
	// failed to clean up would otherwise sit in the policy directory with a
	// name isPolicyFile matches, and every later `brig policy ls` would
	// report it as a broken policy rather than leftover editor debris.
	scratch, err := os.CreateTemp("", "brig-policy-edit-*"+filepath.Ext(entry.Path))
	if err != nil {
		return err
	}
	scratchPath := scratch.Name()
	if _, err := scratch.Write(original); err != nil {
		scratch.Close()
		os.Remove(scratchPath)
		return err
	}
	if err := scratch.Close(); err != nil {
		os.Remove(scratchPath)
		return err
	}

	editor := editorCommand()
	cmd := exec.Command(editor[0], append(editor[1:], scratchPath)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		os.Remove(scratchPath)
		return fmt.Errorf("%s: %w", editor[0], err)
	}

	edited, err := readPolicyFile(scratchPath)
	if err != nil {
		// Not saved: the real file is exactly as it was before edit ran.
		// The scratch copy is left in place, named in the error, so the
		// edit itself is not lost -- only not yet valid.
		return fmt.Errorf("not saved, %s is unchanged: %w\nyour edit is still at %s",
			entry.Path, err, scratchPath)
	}
	// The name lives inside the file, so a rename can collide with a name
	// some other file already declares. entry.Path still holds its old
	// name in others below, which is what lets a name unchanged by the
	// edit, or a rename to one nothing else uses, pass cleanly.
	others, err := loadPolicies(policy.Dir())
	if err != nil {
		return err
	}
	if other, ok := others[edited.Metadata.Name]; ok && other.Path != entry.Path {
		return fmt.Errorf("not saved, %s is unchanged: name %q is already declared in %s\n"+
			"your edit is still at %s", entry.Path, edited.Metadata.Name, other.Path, scratchPath)
	}
	// The same refusal create makes. This file is not the reserved one, so
	// saving the rename would destroy nothing -- but it would leave a
	// policy under a name create cannot produce and brig keeps for its own
	// records, reachable only because it came in through edit. Two ways in
	// with different rules is the shape of a bug either way.
	if policy.IsReservedName(edited.Metadata.Name) {
		return fmt.Errorf("not saved, %s is unchanged: %q is reserved -- brig keeps %s.yaml in "+
			"the policy directory for its own records, so a policy cannot be called that\n"+
			"your edit is still at %s", entry.Path, edited.Metadata.Name, edited.Metadata.Name, scratchPath)
	}
	// A rename leaves whatever named entry.Policy.Metadata.Name (an attach, or a
	// profile's own inline policy: entry) pointing at a name this file no
	// longer declares. A name unchanged by the edit needs no such check --
	// the file it is bound to is still right here.
	if !force && edited.Metadata.Name != entry.Policy.Metadata.Name {
		b, err := boundTo(entry.Policy.Metadata.Name)
		if err != nil {
			return err
		}
		if len(b) > 0 {
			return fmt.Errorf("not saved, %s is unchanged: renaming %s to %s would leave %s "+
				"pointing at a name nothing declares. %s first, or pass --force to rename it anyway\n"+
				"your edit is still at %s",
				entry.Path, entry.Policy.Metadata.Name, edited.Metadata.Name, strings.Join(b, ", "), howToUnbind(b), scratchPath)
		}
	}
	editedBytes, err := os.ReadFile(scratchPath)
	if err != nil {
		return err
	}
	// A direct write truncates entry.Path before the new bytes land, so a
	// full disk or a kill between those two steps leaves it empty or half
	// written -- exactly what the scratch copy above exists to prevent,
	// one step later. Write beside it instead and rename over it: same
	// directory, so the same filesystem, so the rename is atomic -- the
	// file is always the old content or the new one, never a partial
	// write. The name does not end in .yaml/.yml/.json, so a rename that
	// never happens leaves debris isPolicyFile ignores, not a policy
	// brig policy ls reports as broken.
	//
	// os.WriteFile never changed entry.Path's mode -- an existing file
	// keeps whatever it already had, and only a newly created one takes
	// the mode passed in. A rename replaces the file outright, so the
	// temp file's own mode has to be set to match by hand, or a policy
	// someone had chmoded down would come back world-readable.
	mode := os.FileMode(0o644)
	if info, err := os.Stat(entry.Path); err == nil {
		mode = info.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(entry.Path), ".brig-policy-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if _, err := tmp.Write(editedBytes); err != nil {
		tmp.Close()
		os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, entry.Path); err != nil {
		os.Remove(tmpPath)
		return err
	}
	os.Remove(scratchPath)
	fmt.Printf("%s updated\n", entry.Path)
	return nil
}

// removePolicy deletes a policy's file. It refuses one that is bound to
// anything -- an inline policy: entry, a profile-level attach, or a
// session-level attach -- unless --force: the file would be gone but
// whatever named it would still be pointing at nothing.
//
// Bindings failing (an attachments.yaml that is unreadable or fails to
// parse) refuses too, deliberately unlike listPolicies' warn-and-degrade:
// listing is read-only and a partial answer is still useful, but rm is
// destructive, and brig cannot tell you it is safe to delete something
// when it cannot read the record of what points at it. --force skips the
// check outright, the same as it does when the record reads fine.
func removePolicy(args []string) error {
	name, force, err := parseNameAndForce("rm", args)
	if err != nil {
		return err
	}
	entry, err := lookupPolicy(name)
	if err != nil {
		return err
	}
	if !force {
		b, err := boundTo(name)
		if err != nil {
			return err
		}
		if len(b) > 0 {
			return fmt.Errorf("%s is bound to %s. %s first, or pass --force to remove it anyway",
				name, strings.Join(b, ", "), howToUnbind(b))
		}
	}
	if err := os.Remove(entry.Path); err != nil {
		return err
	}
	fmt.Printf("removed %s\n", entry.Path)
	return nil
}

// boundTo is what a name is bound to, for a caller about to make that name
// stop declaring a policy (rm deleting the file, edit renaming it) and
// needing to refuse first if anything still points at it.
func boundTo(name string) ([]string, error) {
	bound, err := policy.Bindings(policy.Dir(), profile.All())
	if err != nil {
		return nil, err
	}
	return bound[name], nil
}

// howToUnbind tells removePolicy's refusal what to say to actually clear
// b: "detach it" is wrong advice for an inline entry, since detach
// explicitly refuses to touch one -- policy.InlineSuffix is what tells one
// apart from an attach, the same mark policy.Bindings used to print it.
func howToUnbind(b []string) string {
	var inline, attached bool
	for _, x := range b {
		if strings.HasSuffix(x, policy.InlineSuffix) {
			inline = true
		} else {
			attached = true
		}
	}
	switch {
	case attached && inline:
		return "Detach it and edit the profile's policy: list"
	case inline:
		return "Edit the profile's policy: list"
	default:
		return "Detach it"
	}
}

// printRoutes prints one indented row on stderr for each route of p, after
// the policy name check has just printed on stdout. stdout stays one policy
// name per line. A route as written can leave out its mode, so the row prints
// the mode of its preset, else the default. Each route gets a row per run
// path under it, from the route mode table: where its mode is served, and the
// transport the guest reaches the broker by there.
func printRoutes(p policy.Policy) {
	for _, r := range p.Spec.Routes {
		preset := string(r.Preset)
		if preset == "" {
			preset = "(none)"
		}
		mode := routeMode(r)
		fmt.Fprintf(os.Stderr, "  route %s  preset %s  mode %s\n", r.Name, preset, mode)
		// The row names the secrets so a reader can check the store holds
		// them; it never reads a value.
		// A granted credential names no secret to check the store for, and
		// the row says where it comes from instead.
		if r.Credential.Granted() {
			fmt.Fprintln(os.Stderr, "    credential  granted at run time on the broker's control socket; no secret is read")
		}
		if r.Inject != nil && r.Inject.TLS != nil {
			row := "    tls"
			if c := r.Inject.TLS.ClientCertificate; c != nil {
				row += "  clientCertificate " + c.SecretRef.Name
			}
			if c := r.Inject.TLS.CA; c != nil {
				row += "  ca " + c.SecretRef.Name
			}
			fmt.Fprintln(os.Stderr, row)
		}
		printAllow("    ", r.Request)
		for _, svc := range r.Services {
			printAllow("    service "+svc.Name+"  ", svc.Request)
		}
		for _, rec := range runtime.ModeRecords(mode) {
			fmt.Fprintf(os.Stderr, "    %s  %s\n", rec.Path, rec.Line())
		}
	}
}

// printAllow prints the rows of a request.allow, so check shows the rules a
// run enforces. It prints nothing for a route or service without rules. A GraphQL list that is left out allows nothing, so its row
// says (none) rather than leave the list out.
func printAllow(indent string, req *v1alpha1.RequestPolicy) {
	if req == nil || req.Allow == nil {
		return
	}
	a := req.Allow
	row := ""
	for _, l := range []struct {
		name string
		v    []string
	}{{"methods", a.Methods}, {"paths", a.Paths}, {"repos", a.Repos}} {
		if len(l.v) > 0 {
			row += "  " + l.name + " " + strings.Join(l.v, ",")
		}
	}
	if row != "" {
		fmt.Fprintf(os.Stderr, "%sallow%s\n", indent, row)
	}
	for _, rule := range a.Rules {
		row := ""
		if len(rule.Methods) > 0 {
			row += "  methods " + strings.Join(rule.Methods, ",")
		}
		if len(rule.Paths) > 0 {
			row += "  paths " + strings.Join(rule.Paths, ",")
		}
		fmt.Fprintf(os.Stderr, "%sallow rule%s\n", indent, row)
	}
	if g := a.GraphQL; g != nil {
		row := "  queries " + listOrNone(g.Queries) + "  mutations " + listOrNone(g.Mutations)
		if len(g.Repos) > 0 {
			row += "  repos " + strings.Join(g.Repos, ",")
		}
		fmt.Fprintf(os.Stderr, "%sallow graphql%s\n", indent, row)
	}
}

// listOrNone joins l with commas, or returns (none) for an empty list.
func listOrNone(l []string) string {
	if len(l) == 0 {
		return "(none)"
	}
	return strings.Join(l, ",")
}

// routeMode is the mode of r as a run serves it. A route that names a preset
// and no mode takes the preset's, so check agrees with show and the run.
func routeMode(r v1alpha1.Route) v1alpha1.RouteMode {
	if r.Mode != "" {
		return r.Mode
	}
	if r.Preset != "" {
		if pr, err := policy.PresetRoute(r.Preset); err == nil && pr.Mode != "" {
			return pr.Mode
		}
	}
	return v1alpha1.ModeEndpoint
}

// printMCP prints one row per MCP server of p, on stderr with the route rows.
// The row says where the guest's calls end up, which secret goes with them,
// and which tools may run. It names the secret, as a route row does, so a
// reader can check which of their secrets the server gets; it never reads a
// value. A wildcard is warned about because it admits tools the author never
// read.
func printMCP(p policy.Policy) {
	servers, err := policy.MCPServers([]policy.Policy{p})
	if err != nil {
		// Parse refused a server that does not expand, and checkPolicy
		// reports a clash between policies, so there is nothing to print.
		return
	}
	for _, e := range servers {
		s := e.Server
		tools := "tools: " + strings.Join(s.Tools.Allow, ", ")
		if slices.Contains(s.Tools.Allow, v1alpha1.MCPAllTools) {
			tools = "tools: all (*)"
		}
		row := "  mcp " + s.Name + "  " + s.URL
		if c := s.Credential; c.Granted() {
			row += "  credential granted at run time"
		} else if c != nil && c.SecretRef.Name != "" {
			row += "  secret " + c.SecretRef.Name
		}
		fmt.Fprintln(os.Stderr, row+"  "+tools)
		if slices.Contains(s.Tools.Allow, v1alpha1.MCPAllTools) {
			fmt.Fprintf(os.Stderr, "  warning: mcp %s allows every tool; list the tools it needs\n", s.Name)
		}
	}
}

// routeModes lists the modes of the routes of ps in the order a boot checks
// them: the modes besides endpoint in name order, then endpoint. Each comes
// with the routes that name it, the way a refusal names them.
func routeModes(ps []policy.Policy) ([]v1alpha1.RouteMode, map[v1alpha1.RouteMode][]string) {
	byMode := map[v1alpha1.RouteMode][]string{}
	for _, p := range ps {
		for _, r := range p.Spec.Routes {
			m := routeMode(r)
			byMode[m] = append(byMode[m], fmt.Sprintf("%s (route %s)", p.Metadata.Name, r.Name))
		}
	}
	modes := slices.Sorted(maps.Keys(byMode))
	if i := slices.Index(modes, v1alpha1.ModeEndpoint); i >= 0 {
		modes = append(slices.Delete(modes, i, i+1), v1alpha1.ModeEndpoint)
	}
	return modes, byMode
}

// readPolicyFile reads and parses one policy file, for the re-check `create`
// and `edit` run after the editor closes.
func readPolicyFile(path string) (policy.Policy, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return policy.Policy{}, err
	}
	return policy.Parse(blob)
}

// sessionGivenEmpty reports whether -n or --name was given on the command
// line, registered on fs, with an empty value -- `-n ""`, or `-n
// "$SESSION"` with an unset $SESSION. That is not the same as -n omitted,
// and must not be read as one: silently falling through to the
// profile-wide (or whole-profile check) path below would attach, detach
// or check far more than a caller asking for one session meant.
// Named rather than inlined at both call sites so the reason above is
// written once; seen does the walking, the same helper brig run's own
// --name uses to tell an empty one from an absent one.
func sessionGivenEmpty(fs *flag.FlagSet, session string) bool {
	return session == "" && seen(fs, "n", "name")
}

// checkSessionName refuses a -n value that cannot name a session brig would
// actually start.
//
// An attachment is an address: it says which session a policy binds, and a
// session's sandbox and workspace are named from its slug (see
// internal/wrap/config.go). A value Slug would rewrite therefore addresses
// a session nobody typed -- `-n "My Work"` would record "My Work" while
// `brig run -n "My Work"` starts my-work, so the binding would apply to
// nothing and `check -n my-work` would report nothing bound. This is the
// same reasoning ParseRef gives for refusing a label in the strict
// agent@label form: refusing keeps an attachment an address, rather than
// letting one spelling quietly stand in for a session started under
// another.
//
// run's --name stays lenient and sanitises instead, but that is its older
// behaviour kept for compatibility, and even it reports the directory it
// landed on. -n here is new and carries no such debt, so it takes the
// strict rule.
//
// The other two refusals are Resolve's, which is what run --name is held
// to: a value with nothing usable in it, and one that is some profile's
// own workspace. Both name a session run would refuse to start, so an
// attachment to either could never apply.
//
// The character rules stay in Slug and are not restated here, so the two
// cannot drift.
func checkSessionName(name string) error {
	slug := session.Slug(name)
	if slug == "" {
		return fmt.Errorf("session %q has no usable characters. "+
			"Sessions use letters, digits, dot, dash and underscore", name)
	}
	// Reserved first, and against the slug, so a name is never turned away
	// with advice that is itself refused: `-n Desktop` would otherwise be
	// told to type "desktop", which is the workspace claude-desktop owns.
	// Resolve tests it in this order for the same reason.
	if owner, ok := profile.Reserved(slug); ok {
		return fmt.Errorf("session %q becomes %q, which the %s profile already uses. "+
			"Pick another name", name, slug, owner)
	}
	if slug != name {
		return fmt.Errorf("session %q is not usable as it stands: it would have to become %q. "+
			"Type %q if that is the session you want", name, slug, slug)
	}
	return nil
}

// parseAttachArgs pulls a policy name, a profile name, and an optional -n
// session out of args.
func parseAttachArgs(verb string, args []string) (policyName, profileName, session string, err error) {
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	fs.StringVar(&session, "n", "", "")
	fs.StringVar(&session, "name", "", "")
	words, err := parseWords(verb, "-n/--name", fs, args)
	if err != nil {
		return "", "", "", err
	}
	if sessionGivenEmpty(fs, session) {
		return "", "", "", fmt.Errorf("policy %s -n/--name needs a value", verb)
	}
	if len(words) < 2 {
		return "", "", "", fmt.Errorf(
			"policy %s needs a policy and a profile, for example `brig policy %s no-net claude-code`",
			verb, verb)
	}
	if len(words) > 2 {
		return "", "", "", fmt.Errorf("policy %s takes a policy and a profile, not %q", verb, words[2])
	}
	return words[0], words[1], session, nil
}

// attachPolicy binds a policy to every run of a profile, or -- with -n --
// to one session by name instead.
func attachPolicy(args []string) error {
	policyName, profileName, session, err := parseAttachArgs("attach", args)
	if err != nil {
		return err
	}
	// Checked here and not in the shared parser: this is the one command
	// that writes a session name down, and it is writing an address that
	// has to match a session brig would start. detach and check read the
	// record instead, and have to be able to name whatever is in it --
	// including a key some earlier build or a hand edit put there. Holding
	// them to this rule would refuse the exact spelling a listing prints
	// and leave nothing able to remove it.
	if session != "" {
		if err := checkSessionName(session); err != nil {
			return err
		}
	}
	if _, err := lookupPolicy(policyName); err != nil {
		return err
	}
	p, ok := profile.Lookup(profileName)
	if !ok {
		return notFoundf("unknown profile %q. `brig agent ls` lists them", profileName)
	}
	if err := policy.CheckCoverage(p); err != nil {
		return fmt.Errorf("cannot attach %s to %s: %w. Nothing was written", policyName, p.Name, err)
	}
	// p's inline policy: list already binds every run of p, in every
	// session, so attaching the same name on top adds nothing to what is
	// effectively bound -- refuse before writing an entry that would only
	// be redundant.
	if slices.Contains(p.Policy, policyName) {
		return fmt.Errorf("%s is already declared inline in %s's policy: list, which binds "+
			"every run already. Nothing was written", policyName, p.Name)
	}

	dir := policy.Dir()
	a, err := policy.LoadAttachments(dir)
	if err != nil {
		return err
	}
	// p.Name, not profileName: profileName may be an alias (`claude` for
	// `claude-code`), and attachments are keyed by the profile's canonical
	// name so detach and any later lookup agree on it.
	describe := p.Name
	if session != "" {
		a.AttachToSession(policyName, p.Name, session)
		describe = fmt.Sprintf("%s -n %s", p.Name, session)
	} else {
		a.AttachToProfile(policyName, p.Name)
	}
	// Saved before it is announced: a dir that cannot be written would
	// otherwise put "attached" on stdout while the command exits non-zero,
	// and anything reading stdout would believe the binding landed. create
	// and rm print after the write for the same reason.
	if err := a.Save(dir); err != nil {
		return err
	}
	fmt.Printf("attached %s to %s\n", policyName, describe)
	// Said on the way out, not buried in the docs: "attached" on its own
	// reads as a rule that is now in force. On stderr, where every other
	// advisory in this CLI goes, so stdout stays the command's answer and
	// nothing parsing it reads the note as part of one.
	fmt.Fprintln(os.Stderr, policy.EnforcementNote)
	return nil
}

// detachPolicy reverses what attach did. It removes only what attach
// added: a policy a profile declares inline, in its own file, is refused
// rather than silently left in place, so the refusal is as loud as the
// bind it cannot undo.
func detachPolicy(args []string) error {
	policyName, profileName, session, err := parseAttachArgs("detach", args)
	if err != nil {
		return err
	}

	// Resolve the same alias attach would have, so detaching by an alias
	// (`claude` for `claude-code`) reaches the binding attach actually
	// stored. A profile that no longer exists falls back to the typed
	// name: detach is a no-op either way if nothing is bound under it.
	profileKey := profileName
	if p, ok := profile.Lookup(profileName); ok {
		profileKey = p.Name
		// Inline policy: is declared in the profile's own file, not in
		// attachments.yaml -- attach never wrote it, so detach cannot be
		// the thing that removes it. Session-scoped detach is exempt: the
		// inline list binds every run, a session binding is narrower, and
		// the two do not name the same thing to remove.
		if session == "" && slices.Contains(p.Policy, policyName) {
			return fmt.Errorf("%s is declared inline in %s's policy: list, not attached; "+
				"edit the profile directly to remove it", policyName, p.Name)
		}
	}

	dir := policy.Dir()
	a, err := policy.LoadAttachments(dir)
	if err != nil {
		return err
	}
	var removed bool
	var describe string
	if session != "" {
		removed = a.DetachFromSession(policyName, profileKey, session)
		describe = fmt.Sprintf("%s -n %s", profileKey, session)
	} else {
		removed = a.DetachFromProfile(policyName, profileKey)
		describe = profileKey
	}
	// Nothing changed: attach never bound this name here, so there is
	// nothing to write back, and saying "detached" would claim a removal
	// that did not happen.
	if !removed {
		fmt.Printf("%s was not attached to %s\n", policyName, describe)
		return nil
	}
	// Saved before it is announced, the same as attach: "detached" on
	// stdout beside a non-zero exit would read as a removal that landed.
	if err := a.Save(dir); err != nil {
		return err
	}
	fmt.Printf("detached %s from %s\n", policyName, describe)
	return nil
}

// parseCheckArgs pulls a profile name and an optional -n session out of
// args.
func parseCheckArgs(args []string) (profileName, session string, err error) {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.StringVar(&session, "n", "", "")
	fs.StringVar(&session, "name", "", "")
	words, err := parseWords("check", "-n/--name", fs, args)
	if err != nil {
		return "", "", err
	}
	if sessionGivenEmpty(fs, session) {
		return "", "", errors.New("policy check -n/--name needs a value")
	}
	if len(words) == 0 {
		return "", "", errors.New("policy check needs a profile, for example `brig policy check claude-code`")
	}
	if len(words) > 1 {
		return "", "", fmt.Errorf("policy check takes one profile, not %q", words[1])
	}
	return words[0], session, nil
}

// recordedUnder reads the rows attached to p under exactly key, skipping the
// slugging checkPolicy does on its way in.
//
// `brig policy ls` prints a row whatever it is filed under, so check has to be
// able to answer for one no run reaches. Reading the record raw is what sees it.
func recordedUnder(p profile.Profile, key string) ([]string, error) {
	a, err := policy.LoadAttachments(policy.Dir())
	if err != nil {
		return nil, err
	}
	return a.Sessions[p.Name][key], nil
}

// checkPolicy reports the policies effectively bound to a run of profile,
// or -- with -n -- to one of its sessions, and whether brig can enforce
// anything against it at all.
//
// This does not check anything about the rules those policies contain:
// nothing today judges whether a specific host: or cidr: entry can be
// enforced (see docs/policies.md, "What this does not do yet"). What it
// does check is that a bound name still resolves to a policy at all --
// --force on rm or on edit's rename can leave one that does not -- and
// CheckCoverage's refusal of a kind: shell/kind: gui profile, which no
// policy can bind regardless of what it says.
func checkPolicy(args []string) error {
	profileName, sessionName, err := parseCheckArgs(args)
	if err != nil {
		return err
	}
	p, ok := profile.Lookup(profileName)
	if !ok {
		return notFoundf("unknown profile %q. `brig agent ls` lists them", profileName)
	}
	// A session is its slug: the key a run looks its own rules up under (see
	// internal/wrap/config.go), and the only spelling `attach -n` will write.
	// Asking under the same key is what keeps what this command reports and
	// what a boot applies the same thing.
	slug := session.Slug(sessionName)
	names, err := policy.EffectivePolicies(p, slug, policy.Dir())
	if err != nil {
		return err
	}
	// The spelling handed in stays lenient, which `attach -n` is not: a row
	// under a key that is not a slug is reported beside the answer and named
	// as one no run reaches, rather than left to read as rules in force.
	//
	// It stays out of names. names is what a boot applies, and it decides the
	// exit status below -- so a row nothing reaches, naming a policy that does
	// not load, would otherwise fail the command for failing to enforce rules
	// the session never carried. Reported, never counted.
	var stray []string
	if sessionName != "" && slug != sessionName {
		recorded, err := recordedUnder(p, sessionName)
		if err != nil {
			return err
		}
		if len(recorded) > 0 {
			for _, name := range recorded {
				if !slices.Contains(names, name) {
					stray = append(stray, name)
				}
			}
			// A name with nothing usable in it slugs to the empty string, and
			// no session starts from it at all, so the advice cannot be to
			// type the slug: there is none.
			becomes := fmt.Sprintf("a session named %q starts %q", sessionName, slug)
			if slug == "" {
				becomes = fmt.Sprintf("%q has no usable characters, so no session starts from it", sessionName)
			}
			// detach takes one policy, so one row has a line to run rather
			// than a template to edit. Several keep the placeholder: which of
			// them to remove is the reader's to pick.
			which := "<policy>"
			if len(recorded) == 1 {
				which = recorded[0]
			}
			warnf("%s", notice.Newf("%s is recorded under %q, which no run reaches",
				strings.Join(recorded, ", "), sessionName).
				Note("%s", becomes).
				Do("to remove it", fmt.Sprintf("brig policy detach %s %s -n %q", which, p.Name, sessionName)))
		}
	}
	entries, err := loadPolicies(policy.Dir())
	if err != nil {
		return err
	}
	if len(names) == 0 && len(stray) == 0 {
		fmt.Printf("no policy applies to %s\n", p.Name)
	}
	// "not loaded", not "no such policy", for the reason listPolicies
	// gives: a name absent from entries either is declared nowhere or is
	// declared by a file that would not parse, and an unparseable file has
	// no readable name to tell those apart by. LoadAll has already named
	// the file and the error on stderr if that is what happened.
	var (
		missing []string
		loaded  []policy.Policy
	)
	for _, name := range names {
		if e, ok := entries[name]; ok {
			fmt.Println(name)
			printRoutes(e.Policy)
			printMCP(e.Policy)
			loaded = append(loaded, e.Policy)
			continue
		}
		fmt.Printf("%s (not loaded)\n", name)
		missing = append(missing, name)
	}
	// Listed too, because `brig policy ls` lists it and something has to be
	// able to inspect what the listing names -- but never added to missing,
	// which is the verdict on what a boot would fail to enforce.
	for _, name := range stray {
		if _, ok := entries[name]; ok {
			fmt.Println(name)
			continue
		}
		fmt.Printf("%s (not loaded)\n", name)
	}
	if err := policy.CheckCoverage(p); err != nil {
		return fmt.Errorf("cannot enforce any policy on %s: %w", p.Name, err)
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s is bound to %s, which no policy loads under -- "+
			"nothing can enforce what did not load", p.Name, strings.Join(missing, ", "))
	}
	// Each policy loaded on its own, so what is left to refuse is a clash
	// between them: a route name or a guest.env name that two of them use.
	routes, err := policy.Routes(loaded)
	if err != nil {
		return fmt.Errorf("the policies bound to %s cannot apply together: %w", p.Name, err)
	}
	// The same holds for MCP servers: a name two policies share, or the
	// reserved brig-memory, is refused by a run, so check says so first.
	servers, err := policy.MCPServers(loaded)
	if err != nil {
		return fmt.Errorf("the policies bound to %s cannot apply together: %w", p.Name, err)
	}
	// A boot refuses it with the same words. See routeRefusal in internal/wrap.
	if err := policy.RefusePassthroughEgress(loaded); err != nil {
		return fmt.Errorf("brig refuses the run of %s before boot: %w", p.Name, err)
	}
	// A boot refuses a route that its run path cannot serve, so check says
	// so before one is tried. A microVM or a container guest reaches an
	// endpoint route at brig.internal on its own gateway. See routeRefusal in
	// internal/wrap.
	// Detected once for both checks below: each detection may run the
	// runtime's binary.
	rt, detectErr := detectRuntimeFor(runtime.Preference{Bin: p.RuntimeBin})
	if modes, byMode := routeModes(loaded); len(modes) > 0 {
		for _, m := range modes {
			err := detectErr
			if err != nil {
				err = fmt.Errorf("no runtime is here to serve it: %w", err)
			} else {
				err = wrap.RouteModeServed(p, rt, m)
			}
			if err != nil {
				return fmt.Errorf("policy %s declares a route in mode %s, and brig refuses the run "+
					"before boot: %w", strings.Join(byMode[m], ", "), m, err)
			}
		}
	}
	// A boot refuses egress rules its run path does not enforce, with exit 7,
	// so check refuses them too rather than print its note and exit 0. With
	// no runtime here there is no run path to ask, and the note stands.
	if detectErr == nil {
		if err := wrap.EgressServed(p, rt, loaded); err != nil {
			return fmt.Errorf("the egress rules bound to %s cannot be enforced, and brig refuses "+
				"the run before boot: %w", p.Name, err)
		}
	}
	// A boot refuses MCP servers for an agent brig does not point at them,
	// on a run path that cannot route brig.internal, and for a preset server
	// with no credential that the build's hook does not supply.
	var mcpRT runtime.Runtime
	if detectErr == nil {
		mcpRT = rt
	}
	if err := wrap.MCPServed(p, mcpRT, servers, mcpCredentialHook != nil); err != nil {
		return fmt.Errorf("brig refuses the run of %s before boot: %w", p.Name, err)
	}
	// And plugins the egress rules keep the guest from fetching.
	if err := wrap.PluginsServed(p, loaded); err != nil {
		return fmt.Errorf("brig refuses the run of %s before boot: %w", p.Name, err)
	}
	// A route or an MCP server is served on the sandbox's own gateway
	// address, so a run with one needs a network of its own. The line states
	// that plan, on stderr with the route rows, so stdout stays one policy
	// name per line.
	if len(routes) > 0 || len(servers) > 0 {
		fmt.Fprintf(os.Stderr, "posture: %s\n", wrap.NetIsolated)
	}
	// Only where the answer would otherwise read as a verdict: names
	// printed and an exit code of zero, from a verb that means "confirm
	// this is in force". A refusal above already says what cannot be
	// enforced, and "no policy applies" leaves nothing to be misread, so
	// neither needs it.
	// On stderr: check prints one policy name per line, and anything
	// looping over that would otherwise read the note as a name.
	if len(names) > 0 || len(stray) > 0 {
		fmt.Fprintln(os.Stderr, policy.EnforcementNote)
	}
	return nil
}

// Policy runs brig policy with args. A build that adds a subcommand to brig
// policy registers the verb itself, and hands every other subcommand here so
// that they stay the core's.
func Policy(args []string) error { return policyCmd(args) }

// PolicyUsage is the core's text for brig policy --help, for a build that
// stands in for brig policy to add to it.
func PolicyUsage() string { return policyUsage }
