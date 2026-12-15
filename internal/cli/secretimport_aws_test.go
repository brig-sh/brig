package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/awscred"
)

const (
	awsCaller = "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Developer_x/someone@example.com"
	awsSecret = "S3CR3T"
	// awsSessionToken is the fake's SessionToken, distinct enough that its
	// absence from the store means something.
	awsSessionToken = "F4KE-SESSI0N-T0KEN"
)

// fakeAWS writes a stand-in aws binary into a temp dir and points newAWSCLI at
// it. The script logs one call per line and answers per subcommand, so a test
// asserts on what the importer asked for rather than on a double of awscred.
// region is what `configure get region` prints.
func fakeAWS(t *testing.T, region string) (log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "calls")
	script := `#!/bin/sh
echo "$*" >> "` + log + `"
case "$1 $2" in
"sts get-caller-identity") echo '{"Arn":"` + awsCaller + `"}' ;;
"configure get") echo '` + region + `' ;;
"sts assume-role") echo '{"Credentials":{"AccessKeyId":"ASIAFAKE","SecretAccessKey":"` + awsSecret + `","SessionToken":"` + awsSessionToken + `","Expiration":"2026-10-26T15:04:05+00:00"}}' ;;
"sts get-scoped-credentials") echo '{"Credentials":{"AccessKeyId":"ASIASCOPED","SecretAccessKey":"` + awsSecret + `","SessionToken":"` + awsSessionToken + `","Expiration":"2026-10-26T15:04:05+00:00"}}' ;;
*) echo "fake aws: unexpected $*" >&2; exit 2 ;;
esac
`
	installFakeAWS(t, dir, script)
	return log
}

// installFakeAWS writes script as the aws binary in dir and points newAWSCLI
// at it.
func installFakeAWS(t *testing.T, dir, script string) {
	t.Helper()
	bin := filepath.Join(dir, "aws")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	old := newAWSCLI
	newAWSCLI = func() awscred.CLI { return awscred.CLI{Bin: bin, Env: []string{}} }
	t.Cleanup(func() { newAWSCLI = old })
}

// realNewAWSCLI is the default seam, kept before any test replaces it.
var realNewAWSCLI = newAWSCLI

func calls(t *testing.T, log string) string {
	t.Helper()
	b, err := os.ReadFile(log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

// awsProfiles declares a profile whose one secret comes from aws, and the
// shipped-style claude-code stand-in whose source is not aws.
func awsProfiles(t *testing.T) {
	t.Helper()
	loadProfiles(t, `
name: devbox
image: ghcr.io/brig-sh/devbox:latest
guestHome: /home/devbox
binary: devbox
mem: 1024
cpus: 1
secrets:
  - name: aws-creds
    required: false
    from: aws
`, `
name: claude-code
image: ghcr.io/brig-sh/claude-code:latest
guestHome: /home/claude
binary: claude
mem: 1024
cpus: 1
secrets:
  - name: claude-credentials
    required: false
    from: file
    path: /nonexistent
`)
}

func captureImportStderr(t *testing.T) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	old := importStderr
	importStderr = &b
	t.Cleanup(func() { importStderr = old })
	return &b
}

const roleARN = "arn:aws:iam::1:role/r"

func TestImportAWSRole(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	log := fakeAWS(t, "eu-west-1")

	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "aws-creds", "--aws-profile", "dev", "--role-arn", roleARN})
	if err != nil {
		t.Fatal(err)
	}
	p, err := awscred.ParsePointer(store.items["aws-creds"])
	if err != nil {
		t.Fatalf("stored doc: %v", err)
	}
	want := awscred.Pointer{Kind: "aws", AWSProfile: "dev", Mode: awscred.ModeRole, RoleARN: roleARN, SourceIdentity: "someone@example.com"}
	if !p.Equal(want) {
		t.Errorf("pointer = %+v, want %+v", p, want)
	}
	got := calls(t, log)
	for _, w := range []string{"sts get-caller-identity", "configure get region", "sts assume-role", "--role-session-name brig-import-check"} {
		if !strings.Contains(got, w) {
			t.Errorf("the fake aws never saw %q:\n%s", w, got)
		}
	}
	// Every call names the profile: one without it would resolve whatever the
	// CLI's default is, and the check would vouch for the wrong identity.
	for _, line := range strings.Split(strings.TrimSpace(got), "\n") {
		if !strings.Contains(line, "--profile dev") {
			t.Errorf("an aws call did not carry --profile dev: %q", line)
		}
	}
	if from := store.prov["aws-creds"].From; from != "aws:dev" {
		t.Errorf("provenance = %q", from)
	}
}

func TestImportAWSSourceIdentityFlagOverrides(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	fakeAWS(t, "eu-west-1")
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--role-arn", roleARN, "--source-identity", "ci-bot"})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := awscred.ParsePointer(store.items["aws-creds"])
	if p.SourceIdentity != "ci-bot" {
		t.Errorf("SourceIdentity = %q", p.SourceIdentity)
	}
}

func TestImportAWSSelf(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	log := fakeAWS(t, "eu-west-1")
	stderr := captureImportStderr(t)

	if err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--identity", "self"}); err != nil {
		t.Fatal(err)
	}
	p, err := awscred.ParsePointer(store.items["aws-creds"])
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != awscred.ModeSelf || p.RoleARN != "" {
		t.Errorf("pointer = %+v", p)
	}
	if !strings.Contains(stderr.String(), "your own identity "+awsCaller) {
		t.Errorf("stderr = %q", stderr.String())
	}
	if strings.Contains(calls(t, log), "assume-role") {
		t.Error("self mode called assume-role")
	}
}

func TestImportAWSNeedsAnAnswer(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	fakeAWS(t, "eu-west-1")

	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev"})
	if err == nil || !strings.Contains(err.Error(), "say how the sandbox gets AWS: --role-arn <arn> (recommended) or --identity self") {
		t.Errorf("neither: err = %v", err)
	}
	err = importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--role-arn", roleARN, "--identity", "self"})
	if err == nil || !strings.Contains(err.Error(), "--role-arn and --identity self are two answers; pass one") {
		t.Errorf("both: err = %v", err)
	}
	if len(store.items) != 0 {
		t.Errorf("stored %v", store.items)
	}
}

func TestImportAWSNeedsAProfile(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	fakeAWS(t, "eu-west-1")
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--role-arn", roleARN})
	if err == nil || !strings.Contains(err.Error(), "--aws-profile") {
		t.Errorf("err = %v", err)
	}
	if len(store.items) != 0 {
		t.Errorf("stored %v", store.items)
	}
}

func TestImportAWSRefusesOtherIdentity(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	fakeAWS(t, "eu-west-1")
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--identity", "admin"})
	if err == nil || !strings.Contains(err.Error(), "self") {
		t.Errorf("err = %v", err)
	}
	if len(store.items) != 0 {
		t.Errorf("stored %v", store.items)
	}
}

func TestImportAWSFlagsNeedAWSSource(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	useHost(t, nil)
	err := importSecrets(&bytes.Buffer{}, []string{"claude-code", "--aws-profile", "dev"})
	if err == nil || !strings.Contains(err.Error(), "--aws-profile is for a secret whose source is aws") {
		t.Errorf("err = %v", err)
	}
	if len(store.items) != 0 {
		t.Errorf("stored %v", store.items)
	}
}

func TestImportAWSNoRegion(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	fakeAWS(t, "")
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--role-arn", roleARN})
	if err == nil || !strings.Contains(err.Error(), "aws configure set region") {
		t.Errorf("err = %v", err)
	}
	if len(store.items) != 0 {
		t.Errorf("stored %v", store.items)
	}
}

func TestImportAWSStoresNoCredential(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	fakeAWS(t, "eu-west-1")
	var out bytes.Buffer
	if err := importSecrets(&out, []string{"devbox", "--aws-profile", "dev", "--role-arn", roleARN}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(store.items["aws-creds"]), awsSecret) || strings.Contains(out.String(), awsSecret) {
		t.Error("the vended secret key reached the store or the output")
	}
	if strings.Contains(string(store.items["aws-creds"]), awsSessionToken) ||
		strings.Contains(out.String(), awsSessionToken) {
		t.Error("the vended session token reached the store or the output")
	}
}

func TestImportAWSDryRunWritesNothing(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	log := fakeAWS(t, "eu-west-1")
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--role-arn", roleARN, "--dry-run"})
	if err != nil {
		t.Fatal(err)
	}
	if len(store.items) != 0 || len(store.calls) != 0 {
		t.Errorf("dry run wrote: %v %v", store.items, store.calls)
	}
	if !strings.Contains(calls(t, log), "assume-role") {
		t.Error("dry run skipped the checks")
	}
}

// A stub for the missing binary: the user needs the install hint, not
// "executable file not found".
func TestImportAWSMissingBinaryGivesTheInstallHint(t *testing.T) {
	awsProfiles(t)
	newAnnotating(t)
	old := newAWSCLI
	newAWSCLI = func() awscred.CLI { return awscred.CLI{Bin: filepath.Join(t.TempDir(), "no-aws"), Env: []string{}} }
	t.Cleanup(func() { newAWSCLI = old })
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--role-arn", roleARN})
	if err == nil || !strings.Contains(err.Error(), awscred.InstallHint) {
		t.Errorf("err = %v", err)
	}
}

// Self mode keeps no source identity, so a flag that asks for one is a
// misunderstanding to refuse and not a value to drop.
func TestImportAWSSelfRefusesASourceIdentity(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	fakeAWS(t, "eu-west-1")
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--identity", "self", "--source-identity", "me"})
	if err == nil || !strings.Contains(err.Error(), "--source-identity") {
		t.Errorf("err = %v", err)
	}
	if len(store.items) != 0 {
		t.Errorf("stored %v", store.items)
	}
}

// The import's aws subprocess must not see the user's AWS_ variables, or its
// check would pass on an identity the broker never resolves.
func TestDefaultAWSCLIDropsAWSVariables(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
	t.Setenv("AWS_PROFILE", "someone-else")
	t.Setenv("BRIG_TEST_KEPT", "1")
	env := realNewAWSCLI().Env
	kept := false
	for _, kv := range env {
		if strings.HasPrefix(kv, "AWS_") {
			t.Errorf("Env carries %q", kv)
		}
		kept = kept || kv == "BRIG_TEST_KEPT=1"
	}
	if !kept {
		t.Error("Env dropped a non-AWS variable")
	}
}

// The pointer is validated before anything is stored, so a malformed value is
// refused at import and not by the broker at the guest's first call.
func TestImportAWSValidatesThePointer(t *testing.T) {
	for _, args := range [][]string{
		{"--role-arn", "not-an-arn"},
		{"--role-arn", roleARN, "--source-identity", "a b"},
	} {
		awsProfiles(t)
		store := newAnnotating(t)
		fakeAWS(t, "eu-west-1")
		err := importSecrets(&bytes.Buffer{}, append([]string{"devbox", "--aws-profile", "dev"}, args...))
		if err == nil {
			t.Errorf("%v accepted", args)
		}
		if len(store.items) != 0 {
			t.Errorf("%v stored %v", args, store.items)
		}
	}
}

func TestImportAWSExpiredSSOGivesTheLoginHint(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	installFakeAWS(t, t.TempDir(), "#!/bin/sh\necho 'Error loading SSO Token: Token has expired' >&2\nexit 255\n")
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--role-arn", roleARN})
	if err == nil || !strings.Contains(err.Error(), "aws sso login --profile dev") {
		t.Errorf("err = %v", err)
	}
	if len(store.items) != 0 {
		t.Errorf("stored %v", store.items)
	}
}

// One set of aws flags names one profile and one role. Applied to every aws
// secret of a profile, it would store the same identity under each name,
// where the user meant a different one for each.
func TestImportAWSFlagsAnswerForOneSecret(t *testing.T) {
	loadProfiles(t, `
name: devbox
image: ghcr.io/brig-sh/devbox:latest
guestHome: /home/devbox
binary: devbox
mem: 1024
cpus: 1
secrets:
  - name: aws-dev
    required: false
    from: aws
  - name: aws-ops
    required: false
    from: aws
`)
	store := newAnnotating(t)
	log := fakeAWS(t, "eu-west-1")
	for _, args := range [][]string{
		{"devbox", "--aws-profile", "dev", "--role-arn", roleARN},
		{"devbox", "aws-dev", "aws-ops", "--aws-profile", "dev", "--role-arn", roleARN},
	} {
		err := importSecrets(&bytes.Buffer{}, args)
		want := "the AWS flags answer for one secret; name it: brig secret import devbox <secret>"
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: err = %v, want %q", args, err, want)
		}
	}
	if len(store.items) != 0 {
		t.Errorf("stored %v", store.items)
	}
	if got := calls(t, log); got != "" {
		t.Errorf("aws ran for a refused import:\n%s", got)
	}
}

func TestImportAWSSessionDuration(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	log := fakeAWS(t, "eu-west-1")
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--role-arn", roleARN, "--session-duration", "45m"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := awscred.ParsePointer(store.items["aws-creds"])
	if err != nil {
		t.Fatal(err)
	}
	if p.SessionSeconds != 2700 {
		t.Errorf("SessionSeconds = %d, want 2700", p.SessionSeconds)
	}
	// The import's own assume-role proves the role grants that session.
	if !strings.Contains(calls(t, log), "--duration-seconds 2700") {
		t.Errorf("the check did not ask for 2700 seconds:\n%s", calls(t, log))
	}
}

func TestImportAWSRefusesASessionOutOfRange(t *testing.T) {
	for _, d := range []string{"0", "10m", "24m59s", "61m", "12h", "30m500ms"} {
		t.Run(d, func(t *testing.T) {
			awsProfiles(t)
			store := newAnnotating(t)
			log := fakeAWS(t, "eu-west-1")
			err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--role-arn", roleARN, "--session-duration", d})
			if err == nil || !strings.Contains(err.Error(), "--session-duration") {
				t.Errorf("err = %v", err)
			}
			if len(store.items) != 0 {
				t.Errorf("stored %v", store.items)
			}
			if strings.Contains(calls(t, log), "assume-role") {
				t.Error("a refused session still assumed the role")
			}
		})
	}
}

func TestImportAWSSelfRefusesASessionDuration(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	fakeAWS(t, "eu-west-1")
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--identity", "self", "--session-duration", "30m"})
	if err == nil || !strings.Contains(err.Error(), "--session-duration") {
		t.Errorf("err = %v", err)
	}
	if len(store.items) != 0 {
		t.Errorf("stored %v", store.items)
	}
}

func TestImportSessionDurationNeedsAWSSource(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	useHost(t, nil)
	err := importSecrets(&bytes.Buffer{}, []string{"claude-code", "--session-duration", "30m"})
	if err == nil || !strings.Contains(err.Error(), "--session-duration is for a secret whose source is aws") {
		t.Errorf("err = %v", err)
	}
	if len(store.items) != 0 {
		t.Errorf("stored %v", store.items)
	}
}

const (
	policyA = "arn:aws:iam::111122223333:policy/a"
	policyB = "arn:aws:iam::111122223333:policy/b"
)

// The list is stored in the order given, and the import's own assume-role
// passes it, so a policy STS refuses fails here and not at the first run.
func TestImportAWSPolicyARNs(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	log := fakeAWS(t, "eu-west-1")
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--role-arn", roleARN,
		"--policy-arns", policyA + ", " + policyB})
	if err != nil {
		t.Fatal(err)
	}
	p, err := awscred.ParsePointer(store.items["aws-creds"])
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.PolicyARNs, []string{policyA, policyB}) {
		t.Errorf("PolicyARNs = %v", p.PolicyARNs)
	}
	if want := "--policy-arns arn=" + policyA + " arn=" + policyB; !strings.Contains(calls(t, log), want) {
		t.Errorf("the check did not pass %q:\n%s", want, calls(t, log))
	}
}

// The flag is a set: each occurrence adds to the list, and a comma list
// within one still splits. Keeping only the last occurrence would store
// fewer policies than were typed, and so a wider session.
func TestImportAWSPolicyARNsAccumulate(t *testing.T) {
	const policyC = "arn:aws:iam::111122223333:policy/c"
	awsProfiles(t)
	store := newAnnotating(t)
	log := fakeAWS(t, "eu-west-1")
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--role-arn", roleARN,
		"--policy-arns", policyA + "," + policyB, "--policy-arns", policyC})
	if err != nil {
		t.Fatal(err)
	}
	p, err := awscred.ParsePointer(store.items["aws-creds"])
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{policyA, policyB, policyC}; !slices.Equal(p.PolicyARNs, want) {
		t.Errorf("PolicyARNs = %v, want %v", p.PolicyARNs, want)
	}
	if want := "--policy-arns arn=" + policyA + " arn=" + policyB + " arn=" + policyC; !strings.Contains(calls(t, log), want) {
		t.Errorf("the check did not pass %q:\n%s", want, calls(t, log))
	}
}

// Self mode exports the user's own keys and cannot narrow them. Dropping the
// flag would leave the user believing the session is narrowed.
func TestImportAWSRefusesPolicyARNsInSelfMode(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	log := fakeAWS(t, "eu-west-1")
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--identity", "self", "--policy-arns", policyA})
	if err == nil || !strings.Contains(err.Error(), "--policy-arns requires --role-arn") {
		t.Errorf("err = %v", err)
	}
	if len(store.items) != 0 {
		t.Errorf("stored %v", store.items)
	}
	if got := calls(t, log); got != "" {
		t.Errorf("aws ran for a refused import:\n%s", got)
	}
}

// An empty entry is refused, not skipped. An empty list stored as "no
// policies" would give the sandbox the whole role when the user asked to
// narrow it.
func TestImportAWSRefusesAnEmptyPolicyARN(t *testing.T) {
	for v, want := range map[string]string{
		"":                       "--policy-arns is empty",
		" ":                      "--policy-arns is empty",
		policyA + ",," + policyB: "--policy-arns \"" + policyA + ",," + policyB + "\" has an empty entry",
		policyA + ",":            "--policy-arns \"" + policyA + ",\" has an empty entry",
	} {
		t.Run(v, func(t *testing.T) {
			awsProfiles(t)
			store := newAnnotating(t)
			log := fakeAWS(t, "eu-west-1")
			err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--role-arn", roleARN, "--policy-arns", v})
			if err == nil || !strings.HasPrefix(err.Error(), want) {
				t.Errorf("err = %v", err)
			}
			if len(store.items) != 0 {
				t.Errorf("stored %v", store.items)
			}
			if got := calls(t, log); got != "" {
				t.Errorf("aws ran for a refused import:\n%s", got)
			}
		})
	}
}

// Each entry must be a policy ARN. A policy name that holds a comma is cut
// in two by the split, and the piece after the comma is refused with the flag
// named, where it would otherwise reach STS as a value the user never typed.
func TestImportAWSRefusesAPolicyARNOfAnotherShape(t *testing.T) {
	for _, v := range []string{
		"arn:aws:iam::111122223333:policy/read,only",
		"arn:aws:iam::111122223333:role/brig-sandbox",
		"ReadOnlyAccess",
		"-arn:aws:iam::aws:policy/ReadOnlyAccess",
	} {
		t.Run(v, func(t *testing.T) {
			awsProfiles(t)
			store := newAnnotating(t)
			log := fakeAWS(t, "eu-west-1")
			err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--role-arn", roleARN, "--policy-arns", v})
			if err == nil || !strings.Contains(err.Error(), "is not a managed policy ARN") {
				t.Errorf("err = %v", err)
			}
			if len(store.items) != 0 {
				t.Errorf("stored %v", store.items)
			}
			if got := calls(t, log); got != "" {
				t.Errorf("aws ran for a refused import:\n%s", got)
			}
		})
	}
}

func TestImportAWSPolicyARNsNeedAnAWSSecret(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	useHost(t, nil)
	err := importSecrets(&bytes.Buffer{}, []string{"claude-code", "--policy-arns", policyA})
	if err == nil || !strings.Contains(err.Error(), "--policy-arns is for a secret whose source is aws") {
		t.Errorf("err = %v", err)
	}
	if len(store.items) != 0 {
		t.Errorf("stored %v", store.items)
	}
}

const scopeDoc = `{
  "Version": "2012-10-17",
  "Statement": [{"Effect": "Allow", "Action": ["sts:GetCallerIdentity", "s3:ListAllMyBuckets"], "Resource": "*"}]
}
`

const scopeCompact = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sts:GetCallerIdentity","s3:ListAllMyBuckets"],"Resource":"*"}]}`

// scopeFile writes doc to a file and returns its path.
func scopeFile(t *testing.T, doc string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scope.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestImportAWSScoped(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	log := fakeAWS(t, "eu-west-1")
	stderr := captureImportStderr(t)
	path := scopeFile(t, scopeDoc)
	var out bytes.Buffer
	if err := importSecrets(&out, []string{"devbox", "aws-creds", "--aws-profile", "dev", "--scope-policy", path}); err != nil {
		t.Fatal(err)
	}
	want := `{"kind":"aws","awsProfile":"dev","mode":"scoped","scopePolicy":` + strconv.Quote(scopeCompact) + `}`
	if got := string(store.items["aws-creds"]); got != want {
		t.Errorf("stored %s\nwant   %s", got, want)
	}
	got := calls(t, log)
	if n := strings.Count(got, "sts get-scoped-credentials"); n != 1 {
		t.Errorf("get-scoped-credentials ran %d times, want 1:\n%s", n, got)
	}
	for _, w := range []string{"--scoped-session-description brig-import-check", "--policy " + scopeCompact, "--duration-seconds 1800"} {
		if !strings.Contains(got, w) {
			t.Errorf("the check did not pass %q:\n%s", w, got)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(got), "\n") {
		if !strings.Contains(line, "--profile dev") {
			t.Errorf("an aws call did not carry --profile dev: %q", line)
		}
		if strings.Contains(line, "export-credentials") || strings.Contains(line, "assume-role") {
			t.Errorf("a scoped import ran %q", line)
		}
	}
	for _, v := range []string{awsSecret, awsSessionToken} {
		if strings.Contains(string(store.items["aws-creds"]), v) || strings.Contains(out.String(), v) || strings.Contains(stderr.String(), v) {
			t.Errorf("a vended value reached the store or the output")
		}
	}
	if !strings.Contains(stderr.String(), "your own identity "+awsCaller+", narrowed by the scope policy in "+path) {
		t.Errorf("stderr = %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "can do what you can") {
		t.Errorf("a scoped import claims your whole identity: %q", stderr.String())
	}
}

// A scope policy and another mode are two answers. Picking one would give
// the sandbox something other than what was typed.
func TestImportAWSScopedNeedsOneAnswer(t *testing.T) {
	for _, args := range [][]string{
		{"--role-arn", roleARN},
		{"--identity", "self"},
	} {
		awsProfiles(t)
		store := newAnnotating(t)
		log := fakeAWS(t, "eu-west-1")
		line := append([]string{"devbox", "--aws-profile", "dev", "--scope-policy", scopeFile(t, scopeDoc)}, args...)
		err := importSecrets(&bytes.Buffer{}, line)
		if err == nil || !strings.Contains(err.Error(), "--scope-policy are two answers; pass one") {
			t.Errorf("%v: err = %v", args, err)
		}
		if len(store.items) != 0 {
			t.Errorf("%v: stored %v", args, store.items)
		}
		if got := calls(t, log); got != "" {
			t.Errorf("%v: aws ran for a refused import:\n%s", args, got)
		}
	}
}

// The policy becomes the value of --policy. A file that holds file:// or
// anything else that is not one JSON object is refused before aws runs.
func TestImportAWSScopePolicyMustBeAJSONObject(t *testing.T) {
	big := `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::` + strings.Repeat("b", 2048) + `"}]}`
	for name, tc := range map[string]struct{ path, want string }{
		"file reference": {scopeFile(t, "file:///etc/passwd"), "is not valid JSON"},
		"array":          {scopeFile(t, `[{"Effect":"Allow"}]`), "must be a JSON object"},
		"two documents":  {scopeFile(t, `{"a":1} {"b":2}`), "is not valid JSON"},
		"over the limit": {scopeFile(t, big), "at most 2048"},
		"empty file":     {scopeFile(t, ""), "is not valid JSON"},
		"missing file":   {filepath.Join(t.TempDir(), "nope.json"), "--scope-policy"},
		"empty value":    {"", "--scope-policy needs a file"},
		"huge file":      {scopeFile(t, `{"a":"`+strings.Repeat("x", 70<<10)+`"}`), "--scope-policy"},
	} {
		t.Run(name, func(t *testing.T) {
			awsProfiles(t)
			store := newAnnotating(t)
			log := fakeAWS(t, "eu-west-1")
			err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--scope-policy", tc.path})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
			if err != nil && strings.Contains(err.Error(), "bbbbbbbb") {
				t.Errorf("the refusal quotes the policy: %.80s", err)
			}
			if len(store.items) != 0 {
				t.Errorf("stored %v", store.items)
			}
			if got := calls(t, log); got != "" {
				t.Errorf("aws ran for a refused import:\n%s", got)
			}
		})
	}
}

// A scoped session keeps the caller's source identity and takes one inline
// policy, so the role flags are refused, not dropped.
func TestImportAWSScopedRefusesRoleFlags(t *testing.T) {
	for args, want := range map[string]string{
		"--source-identity me":     "--source-identity goes with --role-arn",
		"--policy-arns " + policyA: "--policy-arns requires --role-arn",
	} {
		awsProfiles(t)
		store := newAnnotating(t)
		log := fakeAWS(t, "eu-west-1")
		line := append([]string{"devbox", "--aws-profile", "dev", "--scope-policy", scopeFile(t, scopeDoc)}, strings.Fields(args)...)
		err := importSecrets(&bytes.Buffer{}, line)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", args, err, want)
		}
		if len(store.items) != 0 {
			t.Errorf("%s: stored %v", args, store.items)
		}
		if got := calls(t, log); got != "" {
			t.Errorf("%s: aws ran for a refused import:\n%s", args, got)
		}
	}
}

// scopedFailingAWS is a fake aws whose get-scoped-credentials fails with
// stderr, and whose other answers are fakeAWS's.
func scopedFailingAWS(t *testing.T, stderr string) (log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "calls")
	script := `#!/bin/sh
echo "$*" >> "` + log + `"
case "$1 $2" in
"sts get-caller-identity") echo '{"Arn":"` + awsCaller + `"}' ;;
"configure get") echo eu-west-1 ;;
"sts get-scoped-credentials") echo "` + stderr + `" >&2; exit 254 ;;
*) echo "fake aws: unexpected $*" >&2; exit 2 ;;
esac
`
	installFakeAWS(t, dir, script)
	return log
}

// STS refuses a malformed policy at the import's one call, so nothing is
// stored, and no other command runs in its place.
func TestImportAWSScopedFailedCheckStoresNothing(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	log := scopedFailingAWS(t, "An error occurred (MalformedPolicyDocument) when calling the GetScopedCredentials operation: Syntax error at position (-1,-1)")
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--scope-policy", scopeFile(t, `{"x":1}`)})
	if err == nil || !strings.Contains(err.Error(), "MalformedPolicyDocument") {
		t.Errorf("err = %v", err)
	}
	if len(store.items) != 0 {
		t.Errorf("stored %v", store.items)
	}
	if got := calls(t, log); strings.Contains(got, "export-credentials") || strings.Contains(got, "assume-role") {
		t.Errorf("a failed scoped check ran another command:\n%s", got)
	}
}

func TestImportAWSScopedOldCLINamesTheUpgrade(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	scopedFailingAWS(t, "aws: [ERROR]: An error occurred (ParamValidation): argument operation: Found invalid choice 'get-scoped-credentials'")
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--scope-policy", scopeFile(t, scopeDoc)})
	if err == nil || !strings.Contains(err.Error(), "upgrade the AWS CLI to 2.41.2 or later") {
		t.Errorf("err = %v", err)
	}
	if len(store.items) != 0 {
		t.Errorf("stored %v", store.items)
	}
}

func TestImportAWSScopedSessionDuration(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	log := fakeAWS(t, "eu-west-1")
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--scope-policy", scopeFile(t, scopeDoc), "--session-duration", "45m"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := awscred.ParsePointer(store.items["aws-creds"])
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != awscred.ModeScoped || p.SessionSeconds != 2700 {
		t.Errorf("pointer = %+v", p)
	}
	if !strings.Contains(calls(t, log), "--duration-seconds 2700") {
		t.Errorf("the check did not ask for 2700 seconds:\n%s", calls(t, log))
	}
	// Out of range is refused before aws runs, as in role mode.
	awsProfiles(t)
	store = newAnnotating(t)
	log = fakeAWS(t, "eu-west-1")
	err = importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--scope-policy", scopeFile(t, scopeDoc), "--session-duration", "2h"})
	if err == nil || !strings.Contains(err.Error(), "--session-duration") || len(store.items) != 0 || calls(t, log) != "" {
		t.Errorf("a 2h scoped session: err = %v, stored %v, calls %q", err, store.items, calls(t, log))
	}
}

func TestImportAWSScopedDryRunWritesNothing(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	log := fakeAWS(t, "eu-west-1")
	err := importSecrets(&bytes.Buffer{}, []string{"devbox", "--aws-profile", "dev", "--scope-policy", scopeFile(t, scopeDoc), "--dry-run"})
	if err != nil {
		t.Fatal(err)
	}
	if len(store.items) != 0 || len(store.calls) != 0 {
		t.Errorf("dry run wrote: %v %v", store.items, store.calls)
	}
	if !strings.Contains(calls(t, log), "get-scoped-credentials") {
		t.Error("dry run skipped the checks")
	}
}

func TestImportScopePolicyNeedsAWSSource(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	useHost(t, nil)
	err := importSecrets(&bytes.Buffer{}, []string{"claude-code", "--scope-policy", scopeFile(t, scopeDoc)})
	if err == nil || !strings.Contains(err.Error(), "--scope-policy is for a secret whose source is aws") {
		t.Errorf("err = %v", err)
	}
	if len(store.items) != 0 {
		t.Errorf("stored %v", store.items)
	}
}

// fromCommandThatLeavesAMark is a --from-command whose running is visible: it
// creates marker before it prints a value. A refused line must not get as far
// as running the user's command, and the marker is how a test tells.
func fromCommandThatLeavesAMark(t *testing.T) (command, marker string) {
	t.Helper()
	marker = filepath.Join(t.TempDir(), "ran")
	return "touch '" + marker + "'; printf %s from-the-command", marker
}

// --from-command stores what the command prints and builds no pointer, so an
// aws flag beside it would be dropped without a word -- on a secret that does
// have an aws source, where checkCloudFlags is satisfied. --policy-arns is the
// one that costs most: the user believes the session is narrowed. Each flag is
// refused by name, nothing is stored, and neither the command nor aws runs.
func TestImportAWSFlagsRefuseFromCommand(t *testing.T) {
	awsProfiles(t)
	store := newAnnotating(t)
	useHost(t, nil)
	log := fakeAWS(t, "eu-west-1")
	command, marker := fromCommandThatLeavesAMark(t)
	for flag, value := range map[string]string{
		"--aws-profile":      "dev",
		"--role-arn":         roleARN,
		"--source-identity":  "me",
		"--session-duration": "30m",
		"--policy-arns":      "arn:aws:iam::aws:policy/ReadOnlyAccess",
		"--scope-policy":     scopeFile(t, scopeDoc),
	} {
		err := importSecrets(&bytes.Buffer{}, []string{"devbox", "aws-creds", "--from-command", command, flag, value})
		want := flag + " does not combine with --from-command"
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", flag, err, want)
		}
	}
	if len(store.items) != 0 || len(store.calls) != 0 {
		t.Errorf("stored %v (calls %v)", store.items, store.calls)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Errorf("the command ran for a refused import (stat: %v)", err)
	}
	if got := calls(t, log); got != "" {
		t.Errorf("aws ran for a refused import: %q", got)
	}
}
