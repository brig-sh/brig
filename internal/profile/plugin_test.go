package profile

import (
	"reflect"
	"strings"
	"testing"
)

const pluginProfile = "name: x\nbinary: x\nimage: example.com/x:1\nguestHome: /root\nmem: 1024\ncpus: 1\n"

func TestProfilePluginsDecode(t *testing.T) {
	p, err := Parse([]byte(pluginProfile + "pluginInstall: \"true\"\nplugins:\n" +
		"  - {name: nofire, repo: NOFireAI/skills, ref: release/v1.2}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []Plugin{{Name: "nofire", Repo: "NOFireAI/skills", Ref: "release/v1.2"}}; !reflect.DeepEqual(p.Plugins, want) {
		t.Errorf("plugins = %+v, want %+v", p.Plugins, want)
	}
	p.clone().Plugins[0].Ref = "other"
	if p.Plugins[0].Ref != "release/v1.2" {
		t.Error("a clone shares its plugins with the original")
	}
}

// The values become arguments of a command in the guest and path segments
// under its home, so one that reads as a flag, or climbs, is refused.
func TestProfilePluginsRefused(t *testing.T) {
	for name, tc := range map[string]struct{ list, want string }{
		"no name":          {"{repo: a/b}", "name is required"},
		"no repo":          {"{name: x}", "repo is required"},
		"name is a flag":   {"{name: --help, repo: a/b}", "must start with"},
		"name climbs":      {"{name: .., repo: a/b}", "must start with"},
		"name with shell":  {"{name: 'x;id', repo: a/b}", "use only"},
		"name with line":   {"{name: \"x\\n\", repo: a/b}", "use only"},
		"repo is a flag":   {"{name: x, repo: --upload-pack/b}", "owner/name"},
		"repo climbs":      {"{name: x, repo: a/..}", "owner/name"},
		"repo is a URL":    {"{name: x, repo: 'https://github.com/a/b'}", "owner/name"},
		"repo has no name": {"{name: x, repo: a}", "owner/name"},
		"repo with a ref":  {"{name: x, repo: a/b@main}", "owner/name"},
		"ref is a flag":    {"{name: x, repo: a/b, ref: --upload-pack=id}", "must be a branch"},
		"ref with shell":   {"{name: x, repo: a/b, ref: 'x;id'}", "must be a branch"},
		"ref is a range":   {"{name: x, repo: a/b, ref: a..b}", "must be a branch"},
		"listed twice":     {"{name: x, repo: a/b}, {name: x, repo: a/c}", "listed twice"},
		"unknown field":    {"{name: x, repo: a/b, version: 1}", "version"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(pluginProfile + "pluginInstall: \"true\"\nplugins: [" + tc.list + "]\n"))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to say %q", err, tc.want)
			}
		})
	}
	_, err := Parse([]byte(pluginProfile + "plugins: [{name: x, repo: a/b}]\n"))
	if err == nil || !strings.Contains(err.Error(), "pluginInstall") {
		t.Errorf("plugins with no installer: err = %v", err)
	}
}

func TestMergePlugins(t *testing.T) {
	base := []Plugin{{Name: "a", Repo: "o/a"}, {Name: "b", Repo: "o/b"}}
	got := MergePlugins(base, []Plugin{{Name: "b", Repo: "o/b", Ref: "v1"}, {Name: "c", Repo: "o/c"}})
	want := []Plugin{{Name: "a", Repo: "o/a"}, {Name: "b", Repo: "o/b", Ref: "v1"}, {Name: "c", Repo: "o/c"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("merged = %+v, want %+v", got, want)
	}
	if base[1].Ref != "" {
		t.Error("the merge changed its base")
	}
}
