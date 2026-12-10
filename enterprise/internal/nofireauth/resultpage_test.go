// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package nofireauth

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const signedInStatus = "Signed in. You can close this page and return to the terminal."

func renderPage(t *testing.T, status int, p page) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	resultPage(rec, status, p)
	return rec
}

// pinVariant makes successPage return variant i for the rest of the test.
func pinVariant(t *testing.T, i int) {
	t.Helper()
	old := pickVariant
	pickVariant = func(int) int { return i }
	t.Cleanup(func() { pickVariant = old })
}

// allPages is every page the callback can serve: each success variant and
// each error page.
func allPages(t *testing.T) map[string]page {
	t.Helper()
	pages := map[string]page{
		"wrong state":      pageWrongState,
		"already received": pageAlreadyReceived,
		"failed":           pageFailed,
	}
	for i := range successVariants {
		pinVariant(t, i)
		pages["success "+successVariants[i].Heading] = successPage()
	}
	return pages
}

func TestResultPageEveryVariantRenders(t *testing.T) {
	for i, v := range successVariants {
		pinVariant(t, i)
		body := renderPage(t, http.StatusOK, successPage()).Body.String()
		if !strings.Contains(body, html.EscapeString(v.Heading)) {
			t.Errorf("variant %d: page lacks heading %q:\n%s", i, v.Heading, body)
		}
		if !strings.Contains(body, html.EscapeString(v.Body)) {
			t.Errorf("variant %d: page lacks body %q", i, v.Body)
		}
		if !strings.Contains(body, signedInStatus) {
			t.Errorf("variant %d: page lacks the signed-in status line", i)
		}
		if n := strings.Count(body, "<svg"); n != 2 {
			t.Errorf("variant %d: page has %d <svg> elements, want 2 (escaped markup?)", i, n)
		}
	}
}

// The callback page runs on the loopback with the authorization code in its
// URL. It must run nothing and fetch nothing, so no other origin learns that
// URL from a request the page makes.
func TestResultPageLoadsNothing(t *testing.T) {
	forbidden := []string{"<script", "src=", "href=", "url(", "@import", "http://", "https://"}
	for name, p := range allPages(t) {
		body := renderPage(t, http.StatusOK, p).Body.String()
		for _, f := range forbidden {
			if strings.Contains(body, f) {
				t.Errorf("%s: page contains %q", name, f)
			}
		}
	}
}

func TestResultPageCSPMatchesStyle(t *testing.T) {
	for name, p := range allPages(t) {
		rec := renderPage(t, http.StatusOK, p)
		body := rec.Body.String()
		start := strings.Index(body, "<style>")
		end := strings.Index(body, "</style>")
		if start < 0 || end < start {
			t.Fatalf("%s: no <style> block", name)
		}
		sum := sha256.Sum256([]byte(body[start+len("<style>") : end]))
		want := "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; frame-ancestors 'none'"
		if got := rec.Header().Get("Content-Security-Policy"); got != want {
			t.Errorf("%s: CSP = %q, want %q", name, got, want)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", name, got)
		}
	}
}

func TestResultPageErrorTextsUnchanged(t *testing.T) {
	for p, want := range map[*page]string{
		&pageWrongState:      "This sign-in response is not for this brig login. Brig is still waiting.",
		&pageAlreadyReceived: "Brig has already received a sign-in response.",
		&pageFailed:          "Sign-in failed. Return to the terminal for details.",
	} {
		body := renderPage(t, http.StatusBadRequest, *p).Body.String()
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q:\n%s", want, body)
		}
		if strings.Contains(strings.ToLower(body), "signed in") {
			t.Errorf("error page %q says signed in", want)
		}
	}
}
