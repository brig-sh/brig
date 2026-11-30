// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package nofireauth

import (
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"math/rand/v2"
	"net/http"
)

// page is what the loopback callback shows. Every field is a package
// constant: nothing the browser or the authorization server sent is shown.
type page struct {
	Status  string // a short line above the heading; success only
	Heading string
	Body    string
	OK      bool
}

const signedIn = "Signed in. You can close this page and return to the terminal."

// successVariants are the lines a successful sign-in ends on, one at random.
// Each stays within what docs/security.md promises: the agents get the
// folders and credentials the user names, not "nothing else". They say
// "sandbox", not "their own microVM": a run can join a sandbox that is
// already up, and on the docker path the isolation is not known.
var successVariants = [...]struct{ Heading, Body string }{
	{"You're in.", "Your agents are boxed up in the sandbox, with only the folders and keys you hand them. Head back to the terminal and let them loose."},
	{"All aboard.", "Brig has your sign-in. Your agents sail in the sandbox, and only the folders and keys you name come aboard. Back to the terminal, captain."},
	{"Hatches battened.", "Your agents can make all the mess they like inside the sandbox. Your folders and keys stay put unless you name them. The terminal is waiting."},
	{"Ready to sail.", "Your agents set off in the sandbox with only the cargo you load. Return to the terminal and set a course."},
	{"Sandbox open for play.", "Your agents get a sandbox to dig around in, with only the folders and keys you hand them. Go back to the terminal and let them build."},
}

// pickVariant chooses the success variant. Tests replace it to render each.
var pickVariant = rand.IntN

func successPage() page {
	v := successVariants[pickVariant(len(successVariants))]
	return page{Status: signedIn, Heading: v.Heading, Body: v.Body, OK: true}
}

var (
	pageWrongState      = page{Heading: "Not this sign-in", Body: "This sign-in response is not for this brig login. Brig is still waiting."}
	pageAlreadyReceived = page{Heading: "Response already received", Body: "Brig has already received a sign-in response."}
	pageFailed          = page{Heading: "Sign-in did not finish", Body: "Sign-in failed. Return to the terminal for details."}
)

// pageCSS follows the dashboard's sign-in approval page, so the sign-in ends
// on a page that looks like the one the user approved it on.
const pageCSS = `*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:48px 16px;background:#fbfbf9;color:#0b0c0d;font:14px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{width:100%;max-width:480px;text-align:center}
.marks{display:flex;align-items:center;justify-content:center;gap:12px;margin-bottom:24px}
.marks svg{width:40px;height:40px;display:block}
.sep{width:1px;height:24px;background:rgba(8,9,10,0.16)}
.status{margin:0 0 8px;font-size:12px;color:rgba(11,12,13,0.62)}
h1{margin:0 0 16px;font-size:28px;font-weight:600;letter-spacing:-0.02em}
.card{margin:0;padding:12px 16px;background:#fff;border:1px solid rgba(8,9,10,0.08);border-radius:8px;text-align:left}`

// The marks are inline so the page fetches nothing.
const (
	nofireMark = template.HTML(`<svg viewBox="0 0 32 32" fill="none" role="img" aria-label="NOFire AI"><rect width="32" height="32" rx="5.33333" fill="#0B0C0D"/><path d="M16.0131 6.49563C15.7652 6.30448 15.4385 6.24911 15.1414 6.34792C14.8444 6.44673 14.6159 6.68677 14.5319 6.98834C14.0259 8.80405 12.9883 9.80361 11.6548 11.0883C11.4751 11.2614 11.2901 11.4396 11.1002 11.6258L11.0995 11.6264C10.5068 12.2088 9.895 12.8685 9.39244 13.6161C7.90093 15.8361 7.53436 18.3509 8.65121 20.8791L8.65164 20.8801C10.5133 25.0815 14.6805 26.2917 18.1616 25.2267C21.6563 24.1576 24.5219 20.7918 23.9196 15.941C23.7335 14.4301 23.2228 12.8679 21.9605 11.6373C21.7622 11.444 21.4888 11.3478 21.2132 11.3744C20.9375 11.401 20.6876 11.5476 20.5299 11.7752C20.398 11.9656 20.0976 12.3327 19.7376 12.757C19.6753 12.0018 19.5181 11.2753 19.2511 10.5738C18.6654 9.03498 17.5862 7.70846 16.0131 6.49563Z" fill="white"/><rect x="1.33594" y="12.1406" width="1.33333" height="26.6667" transform="rotate(-45 1.33594 12.1406)" fill="#0B0C0D"/><rect x="2.66992" y="9.47412" width="1.33333" height="26.6667" transform="rotate(-45 2.66992 9.47412)" fill="#0B0C0D"/><rect x="4.00293" y="6.80713" width="1.33333" height="26.6667" transform="rotate(-45 4.00293 6.80713)" fill="#0B0C0D"/></svg>`)
	brigMark   = template.HTML(`<svg viewBox="24 24 144 144" role="img" aria-label="Brig" shape-rendering="crispEdges"><path d="M48 32h32v128h-32zM80 80h64v32h-64zM112 80h32v80h-32zM80 128h64v32h-64z" fill="#0E2233"/></svg>`)
)

// pageTemplate has no whitespace around {{.CSS}}: resultCSP hashes pageCSS,
// and the browser hashes exactly the text between the style tags.
var pageTemplate = template.Must(template.New("result").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Brig</title><style>{{.CSS}}</style><main><div class="marks">{{.NOFire}}<span class="sep"></span>{{.Brig}}</div>` +
	`{{with .Page}}{{if .OK}}<p class="status" role="status">{{.Status}}</p>{{end}}<h1>{{.Heading}}</h1><p class="card"{{if not .OK}} role="alert"{{end}}>{{.Body}}</p>{{end}}</main></html>`))

// resultCSP lets exactly pageCSS through by its hash. The page keeps the rule
// it had as a bare paragraph: it runs no script and loads nothing, so no
// other origin sees a request from a page whose URL holds the authorization
// code. 'unsafe-inline' would let any injected style through as well.
var resultCSP = func() string {
	sum := sha256.Sum256([]byte(pageCSS))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; frame-ancestors 'none'"
}()

// resultPage writes p as a static page with no script and no external
// resource.
func resultPage(w http.ResponseWriter, status int, p page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", resultCSP)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	// The status is already sent; a write error here means the browser went
	// away, and the sign-in result does not depend on the page.
	_ = pageTemplate.Execute(w, struct {
		CSS          template.CSS
		NOFire, Brig template.HTML
		Page         page
	}{template.CSS(pageCSS), nofireMark, brigMark, p})
}
