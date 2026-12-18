package brigfile

import (
	"path/filepath"
	"strings"
	"testing"
)

// process.execHostDir names a directory on the reader's machine that a
// process sandbox on Linux shares, so a repository profile may not set it,
// with execHost or without, in either declaration form. The refusal of the
// whole process: block is what covers it.
func TestARepositoryProfileMayNotSetExecHostDir(t *testing.T) {
	const refusedProcess = "isolation and process choose a boundary that shares the host kernel"
	for name, extra := range map[string]string{
		"with execHost": "isolation: process\nprocess: {execHost: /opt/tools/tool, execHostDir: /opt/tools}\n",
		"alone":         "isolation: process\nprocess: {execHostDir: /opt/tools}\n",
		"no isolation":  "process: {execHost: /opt/tools/tool, execHostDir: /opt/tools}\n",
	} {
		t.Run(name, func(t *testing.T) {
			l, err := loadRepoProfile(t, repoProfileBase+extra)
			if err == nil {
				t.Fatalf("Load accepted %q", extra)
			}
			if l != nil {
				t.Error("a refused load returned a result")
			}
			if !strings.Contains(err.Error(), "profiles.tool") || !strings.Contains(err.Error(), refusedProcess) {
				t.Errorf("error %q does not name profiles.tool and refuse the process: block", err)
			}
		})
	}

	doc := `apiVersion: brig.sh/v1alpha1
profiles:
  tool:
    inline:
      name: tool
      binary: tool
      image: example.com/tool:1
      guestHome: /root
      mem: 1024
      cpus: 1
      isolation: process
      process: {execHost: /opt/tools/tool, execHostDir: /opt/tools}
targets:
  dev: {profile: tool}
`
	l, err := Load(filepath.Join(project(t, map[string]string{FileName: doc}), FileName))
	if err == nil || l != nil {
		t.Fatalf("an inline profile with execHostDir loaded: %v", err)
	}
	if !strings.Contains(err.Error(), "profiles.tool.inline") || !strings.Contains(err.Error(), refusedProcess) {
		t.Errorf("inline: %v", err)
	}
}
