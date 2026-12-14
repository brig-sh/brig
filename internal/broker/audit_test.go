package broker

import (
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// An error status the upstream sends reaches the guest as sent, and its
// audit line carries that status and no check: the broker refused nothing.
// A reader of the log tells it from the broker's own 400, 403 or 502 by the
// check alone, which every refusal and failure of the broker's carries.
func TestAuditLineOfAnUpstreamErrorHasNoCheck(t *testing.T) {
	for _, status := range []int{
		http.StatusBadRequest, http.StatusForbidden, http.StatusTooManyRequests,
		http.StatusInternalServerError, http.StatusBadGateway,
	} {
		up := newUpstream(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
		r := newRig(t, up, claudeRoutes(t, up))
		resp, _ := r.do("POST", "/brig-a/r/anthropic/v1/messages", bearer(r.mint("brig-a", "anthropic")), "{}")
		wantStatus(t, resp, status)
		line := r.lastAudit()
		wantAudit(t, line, "msg=broker", "workload=", "sandbox=brig-a", "route=anthropic", "path=/v1/messages",
			"status="+strconv.Itoa(status))
		for _, absent := range []string{"check=", "rule=", "policy="} {
			if strings.Contains(line, absent) {
				t.Errorf("the audit line of an upstream %d holds %q: %s", status, absent, line)
			}
		}
	}
}

// Anything that reaches the broker's port can send a request without a
// token. Its audit line carries the method, the status and the check, and
// nothing the sender wrote into the path. A request with a valid token
// carries the path, cut to 256 bytes.
func TestAuditLineOfAnUnverifiedRequestCarriesNoPath(t *testing.T) {
	up := newUpstream(t, nil)
	r := newRig(t, up, claudeRoutes(t, up))
	long := "/" + strings.Repeat("x", 4096)
	for _, path := range []string{"/brig-a/r/anthropic" + long, "/nobody/r/none" + long, long} {
		r.do("POST", path, nil, "")
		line := r.lastAudit()
		for _, absent := range []string{"path=", "sandbox=", "route=", "xxxx"} {
			if strings.Contains(line, absent) {
				t.Errorf("the audit line of an unverified request holds %q: %.200s", absent, line)
			}
		}
		wantAudit(t, line, "method=POST", "status=")
		// The fields are these and no others: the logger's own three, then
		// method, status, dur and check.
		if got, want := auditKeys(line), []string{"time", "level", "msg", "method", "status", "dur", "check"}; !slices.Equal(got, want) {
			t.Errorf("the audit line of an unverified request has the fields %v, want %v: %.200s", got, want, line)
		}
	}
	resp, _ := r.do("POST", "/brig-a/r/anthropic/v1/messages"+long, bearer(r.mint("brig-a", "anthropic")), "{}")
	wantStatus(t, resp, http.StatusOK)
	line := r.lastAudit()
	wantAudit(t, line, "sandbox=brig-a", "route=anthropic", "path=/v1/messages/xxx")
	if len(line) > 1024 {
		t.Errorf("the audit line of a verified request is %d bytes, want the path cut to 256", len(line))
	}
}

// auditKeys returns the keys of an audit line, in order.
func auditKeys(line string) []string {
	var keys []string
	for _, m := range auditKey.FindAllStringSubmatch(line, -1) {
		keys = append(keys, m[1])
	}
	return keys
}

// auditKey matches a key of the logger's text format. No value these tests
// log holds a space followed by a key.
var auditKey = regexp.MustCompile(`(?:^| )([A-Za-z_.]+)=`)

// A sandbox id is a path segment and an audit field, so it is a plain name.
func TestSandboxIDsArePlainNames(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "a/b", "a%2f", "a b", "a\nb", "a\rb", strings.Repeat("a", 256), "é"} {
		if err := ValidID(bad); err == nil {
			t.Errorf("ValidID(%q) accepted it", bad)
		}
	}
	for _, good := range []string{"brig-claude-code", "brig-a.b_c", strings.Repeat("a", 255)} {
		if err := ValidID(good); err != nil {
			t.Errorf("ValidID(%q): %v", good, err)
		}
	}
}
