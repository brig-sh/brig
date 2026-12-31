package wrap

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/profile"
)

// gcloudDir is the directory gcloud reads its logins from in the guest's
// home, and the directory of the application default credentials the Google
// client libraries read. A login there is a Google identity besides the gcp
// route's, which the run did not name: gcloud uses it whenever the guest has
// not pointed it at the route's token file, and a client library, which
// never reads that file, uses it to reach Google directly wherever egress
// allows. So on a run with a gcp route nothing the host hands the guest may
// put one there. A guest that gets one in some other way still reaches the
// listed services only through the broker, which takes the session token
// alone, and under deny egress no Google host directly.
const gcloudDir = ".config/gcloud"

// gcpShadowVars are the variables that hand gcloud or a Google client library
// an identity, pick one, or move where it reads one from: the identity
// variables the broker drops when it runs gcloud (gcpcred.droppedEnv),
// CLOUDSDK_CONFIG, which moves ~/.config/gcloud, and GCE_METADATA_*, which
// points a client at another metadata server. A name that ends in _ is a
// prefix. The preset's own variables, CLOUDSDK_API_ENDPOINT_OVERRIDES_* and
// CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE, are not on it.
//
// CLOUDSDK_AUTH_ACCESS_TOKEN_FILE is on it too, although brig sets it to the
// file it writes the route's token to: from the profile it would name another
// file, such as a token that a files: binding puts in the guest, which gcloud
// would use in place of the route while the run names the route's identity.
var gcpShadowVars = []string{
	"GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_CONFIG", "CLOUDSDK_CORE_ACCOUNT",
	"CLOUDSDK_ACTIVE_CONFIG_NAME", "CLOUDSDK_AUTH_", "GCE_METADATA_",
}

// gcpShadow reports whether name is on gcpShadowVars.
func gcpShadow(name string) bool {
	return slices.ContainsFunc(gcpShadowVars, func(v string) bool {
		if strings.HasSuffix(v, "_") {
			return strings.HasPrefix(name, v)
		}
		return name == v
	})
}

// gcpRoute reports whether this run has a gcp route.
func (c *Config) gcpRoute() bool {
	return slices.ContainsFunc(c.routes, isGCPRoute)
}

func isGCPRoute(r v1alpha1.Route) bool { return r.Preset == v1alpha1.PresetGCP }

// gcpList names each gcp route, with the policy that declares it.
func (c *Config) gcpList() string {
	var names []string
	for _, r := range c.routes {
		if isGCPRoute(r) {
			names = append(names, fmt.Sprintf("%s (policy %s)", r.Name, c.routePolicy[r.Name]))
		}
	}
	return strings.Join(names, ", ")
}

// gcpShadowRefusal refuses a run with a gcp route when the guest would also
// get a variable from gcpShadowVars, from the profile or BRIG_FORWARD_ENV. It
// refuses HOME too, unless the profile sets it to the guest home itself: HOME
// moves ~/.config/gcloud as CLOUDSDK_CONFIG does, and the checks of the
// profile and of the workspace look only at the guest home's.
func (c *Config) gcpShadowRefusal() error {
	if !c.gcpRoute() {
		return nil
	}
	var shadow []string
	for _, b := range c.Env {
		if (gcpShadow(b.Name) || c.movesHome(b)) && !slices.Contains(shadow, b.Name) {
			shadow = append(shadow, b.Name)
		}
	}
	if len(shadow) == 0 {
		return nil
	}
	it := "it"
	if len(shadow) > 1 {
		it = "them"
	}
	msg := fmt.Sprintf("gcp route %s: %s hands the guest %s, which can select a Google identity other than "+
		"the route's; remove %s from the profile and BRIG_FORWARD_ENV", c.gcpList(), c.subject(), strings.Join(shadow, ", "), it)
	if slices.Contains(shadow, v1alpha1.GCPTokenFileVar) {
		msg += "; brig sets " + v1alpha1.GCPTokenFileVar + " to " + injector.GuestGCPTokenPath + " itself"
	}
	if slices.Contains(shadow, "HOME") {
		msg += "; HOME must be the guest home, " + c.Profile.GuestHome
	}
	return errors.New(msg)
}

// movesHome reports whether b sets HOME to anything but the guest home. A
// value from a ref is not known before the run, so it counts as moving it.
func (c *Config) movesHome(b profile.EnvBinding) bool {
	if b.Name != "HOME" {
		return false
	}
	return b.Value == "" || len(b.RefList()) > 0 || slashClean(b.Value) != slashClean(c.Profile.GuestHome)
}

// onGCloudDir reports whether rel, relative to the guest home, is
// .config/gcloud, inside it, or holds it: .config or the home itself. Names
// are compared as sameName does.
func onGCloudDir(rel string) bool {
	rel = slashClean(filepath.ToSlash(rel))
	return rel == "." || foldedUnder(rel, gcloudDir) || foldedUnder(gcloudDir, rel)
}

// foldedUnder reports whether the slash path p is base or inside it,
// comparing each component with sameName.
func foldedUnder(p, base string) bool {
	ps, bs := strings.Split(p, "/"), strings.Split(base, "/")
	if len(ps) < len(bs) {
		return false
	}
	for i, b := range bs {
		if !sameName(ps[i], b) {
			return false
		}
	}
	return true
}

// sameName reports whether a macOS file system can take the names a and b
// for one. It folds case, so .Config is .config, and some letters that are
// not ASCII into ASCII ones, so .conﬁg, with the ligature ﬁ, is .config too.
// Rather than copy its tables, a name with such letters is taken for an ASCII
// name when its own ASCII letters appear there in order: a fold keeps ASCII
// letters ASCII, so no other name can fold into it. A name with no ASCII
// letter is not taken: the folds that give ASCII give only f, i, k, l, s and
// t, which spell none of the names checked here. On Linux this refuses a few
// more paths, never fewer.
func sameName(a, b string) bool {
	if strings.EqualFold(a, b) {
		return true
	}
	if isASCII(a) == isASCII(b) {
		return false
	}
	if isASCII(a) {
		a, b = b, a
	}
	rest, seen := strings.ToLower(b), false
	for i := 0; i < len(a); i++ {
		if c := a[i]; c < 0x80 {
			j := strings.IndexByte(rest, toLowerASCII(c))
			if j < 0 {
				return false
			}
			rest, seen = rest[j+1:], true
		}
	}
	return seen
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func toLowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// gcpHomeRefusal refuses a run with a gcp route whose profile would put
// something at ~/.config/gcloud in the guest, or at ~/.config or the home,
// which hold it: a volume, a files: binding, a host config seed, or the
// onboarding file.
// A seed may not copy the host's own ~/.config/gcloud either, or a directory
// that holds it. A tmpfs at its own path is allowed: it carries nothing from
// the host, and over ~/.config/gcloud it keeps a login made in the guest in
// memory. A tmpfs with at: needs no check here: profile validation
// refuses an at: that is the guest home or overlaps it (tmpfsAt), so one
// cannot land on ~/.config/gcloud. It reads the profile only;
// guestIdentityRefusal checks what the image put in the home.
func (c *Config) gcpHomeRefusal() error {
	if !c.gcpRoute() {
		return nil
	}
	var why []string
	for _, v := range c.Profile.Volumes {
		if v.Kind != profile.VolumeTmpfs && v.Path != "" && onGCloudDir(v.Path) {
			why = append(why, fmt.Sprintf("a %s volume at %s", v.Kind, v.Path))
		}
	}
	for _, f := range c.Profile.Files {
		if onGCloudDir(f.Path) {
			why = append(why, fmt.Sprintf("the file %s from %s", f.Path, f.Ref))
		}
	}
	// seedOnboarding writes the seed after the workspace refusals have run,
	// so a seed there would boot on a fresh home.
	if ob := c.Profile.Onboarding; ob != nil && ob.File != "" && onGCloudDir(ob.File) {
		why = append(why, fmt.Sprintf("the onboarding file %s", ob.File))
	}
	hostGCloud := ""
	if h, err := os.UserHomeDir(); err == nil {
		hostGCloud = filepath.Join(h, filepath.FromSlash(gcloudDir))
	}
	for _, s := range c.HostConfig {
		switch {
		case slashClean(s.Rel) == ".":
			why = append(why, fmt.Sprintf("a copy of %s into the guest home", s.Host))
		case onGCloudDir(s.Rel):
			why = append(why, fmt.Sprintf("a copy of %s at %s", s.Host, s.Rel))
		case hostGCloud != "" && hostOverlaps(filepath.Clean(s.Host), hostGCloud):
			why = append(why, fmt.Sprintf("a copy of your %s", s.Host))
		}
	}
	if len(why) == 0 {
		return nil
	}
	return fmt.Errorf("gcp route %s: %s writes to ~/%s, where gcloud reads its identity, with %s; "+
		"remove it from the profile", c.gcpList(), c.subject(), gcloudDir, strings.Join(why, " and "))
}

// overlapsFolded reports whether one of the clean host paths a and b is the
// other or holds it, with the case folded (see foldedUnder).
func overlapsFolded(a, b string) bool {
	a, b = filepath.ToSlash(a), filepath.ToSlash(b)
	return foldedUnder(a, b) || foldedUnder(b, a)
}

// hostOverlaps reports whether the host directories a and b are one or one
// holds the other, by spelling or by the directory each resolves to: a seed
// copies through links, and one directory has many spellings, such as /var
// and /private/var on macOS.
func hostOverlaps(a, b string) bool {
	if overlapsFolded(a, b) {
		return true
	}
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)
	if errA != nil || errB != nil {
		return false
	}
	return insideDir(ra, rb) || insideDir(rb, ra)
}

// insideDir reports whether the resolved path p is the directory dir or
// inside it, comparing each directory above p with dir by identity.
func insideDir(p, dir string) bool {
	d, err := os.Stat(dir)
	if err != nil {
		return false
	}
	for {
		if i, err := os.Stat(p); err == nil && os.SameFile(i, d) {
			return true
		}
		up := filepath.Dir(p)
		if up == p {
			return false
		}
		p = up
	}
}

// gcloudIdentityFiles are the files in ~/.config/gcloud that hold an
// identity: gcloud's stored logins and tokens, and the application default
// credentials. A configuration can point at one elsewhere; see
// gcloudConfigDir. The rest is what gcloud in the guest writes there itself
// on its first run, such as active_config and logs/.
var gcloudIdentityFiles = []string{
	gcloudDir + "/credentials.db",
	gcloudDir + "/access_tokens.db",
	gcloudDir + "/application_default_credentials.json",
	gcloudDir + "/legacy_credentials",
}

// gcloudConfigDir holds gcloud's named configurations, config_<name>, and
// gcloudLegacyProperties is the file gcloud turns into config_default when it
// finds no configuration. An [auth] property in either, such as
// credential_file_override or impersonate_service_account, hands gcloud an
// identity from elsewhere in the home, as credential_process does in
// .aws/config. The CLOUDSDK_AUTH_ variables that set the same properties are
// refused by gcpShadowRefusal.
const (
	gcloudConfigDir        = gcloudDir + "/configurations"
	gcloudLegacyProperties = gcloudDir + "/properties"
)
