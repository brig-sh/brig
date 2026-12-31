// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// inbound finds what could take a connection in the source of a package: a
// listener, a server, or the server's half of a WebSocket.
func inbound(file *ast.File) (found []string) {
	client := []string{"Conn", "Dialer", "CloseError", "ErrBadHandshake", "ErrReadLimit", "TextMessage", "BinaryMessage", "CloseMessage",
		"PongMessage", "FormatCloseMessage", "CloseNormalClosure", "CloseGoingAway", "CloseAbnormalClosure", "CloseTryAgainLater"}
	packages := map[string]string{}
	for _, i := range file.Imports {
		path, _ := strconv.Unquote(i.Path.Value)
		name := path[strings.LastIndex(path, "/")+1:]
		if i.Name != nil {
			name = i.Name.Name
		}
		packages[name] = path
	}
	ast.Inspect(file, func(n ast.Node) bool {
		s, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		x, ok := s.X.(*ast.Ident)
		if !ok {
			return true
		}
		name := s.Sel.Name
		listens := strings.Contains(name, "Listen") || strings.HasPrefix(name, "Serve") || strings.HasPrefix(name, "Accept") || name == "Bind" || name == "Server"
		switch packages[x.Name] {
		case "net", "net/http", "crypto/tls", "syscall", "golang.org/x/sys/unix":
			if listens {
				found = append(found, x.Name+"."+name)
			}
		case "net/http/httptest", "net/rpc":
			found = append(found, x.Name+"."+name)
		case "github.com/gorilla/websocket":
			if !slices.Contains(client, name) {
				found = append(found, x.Name+"."+name)
			}
		}
		return true
	})
	return found
}

// The agent takes no connection: it dials the deployment, and nothing else can
// reach it over a network. The library for the terminal connection is used as a
// client alone, and brings no other module with it.
func TestTheAgentOpensNoListener(t *testing.T) {
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset, looked, dials := token.NewFileSet(), 0, false
	for _, f := range files {
		if !strings.HasSuffix(f.Name(), ".go") || strings.HasSuffix(f.Name(), "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, f.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		looked++
		for _, i := range parsed.Imports {
			dials = dials || strings.Contains(i.Path.Value, "gorilla/websocket")
			if i.Name != nil && i.Name.Name == "." {
				t.Errorf("%s imports %s without its name, which hides what it uses", f.Name(), i.Path.Value)
			}
		}
		if found := inbound(parsed); len(found) != 0 {
			t.Errorf("%s uses %q, which takes connections", f.Name(), found)
		}
	}
	if looked < 20 || !dials {
		t.Errorf("%d files were looked at, with the WebSocket client among them: %v", looked, dials)
	}
	// The look finds each kind.
	for _, bad := range []string{"net.Listen", "net.ListenConfig", "http.ListenAndServe", "http.Server", "tls.NewListener", "unix.Accept4", "websocket.Upgrader"} {
		src := `package p
import ("net"; "net/http"; "crypto/tls"; "golang.org/x/sys/unix"; "github.com/gorilla/websocket")
var _ = ` + bad
		parsed, err := parser.ParseFile(fset, "bad.go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		if found := inbound(parsed); !slices.Equal(found, []string{bad}) {
			t.Errorf("%s was found as %q", bad, found)
		}
	}

	out, err := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{.Path}}{{end}}", "github.com/gorilla/websocket").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	if got := strings.Fields(string(out)); !slices.Equal(got, []string{"github.com/gorilla/websocket"}) {
		t.Errorf("the WebSocket library brings the modules %q", got)
	}
}
