package v1alpha1

import (
	"encoding/json"
	"strings"
	"testing"
)

// grantedRoute is customRoute with its credential granted at run time.
func grantedRoute() Route {
	r := customRoute()
	r.Credential = &CredentialRef{Grant: GrantRequired}
	return r
}

func TestRouteTakesAGrantedCredential(t *testing.T) {
	r := grantedRoute()
	if err := r.Validate(); err != nil {
		t.Fatalf("a route with credential.grant: required was refused: %v", err)
	}
	if !r.Credential.Granted() {
		t.Error("Granted() is false on a credential with grant: required")
	}
	if (&CredentialRef{SecretRef: SecretRef{Name: "s"}}).Granted() || (*CredentialRef)(nil).Granted() {
		t.Error("Granted() is true on a credential that names a secret, or on none")
	}
}

// A grant names no secret, so nothing that reads one stands beside it. Each
// refusal names credential.grant and the field that cannot stay.
func TestCredentialGrantRefusesWhatStandsBesideIt(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*Route)
		want string
	}{
		{"secretRef", func(r *Route) { r.Credential.SecretRef.Name = "inventory-token" }, "credential.secretRef"},
		{"field", func(r *Route) { r.Credential.Field = "token" }, "credential.field"},
		{"lifecycle", func(r *Route) { r.Credential.Lifecycle = LifecycleAnthropicOAuth }, "credential.lifecycle"},
		{"a lifecycle a preset set", func(r *Route) { r.SetLifecycleFromPreset(LifecycleAnthropicOAuth) },
			"credential.lifecycle"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := grantedRoute()
			c.edit(&r)
			for form, err := range map[string]error{"expanded": r.Validate(), "written": r.validateWritten()} {
				if err == nil {
					t.Fatalf("%s: credential.grant beside %s was accepted", form, c.name)
				}
				if !strings.Contains(err.Error(), "credential.grant cannot be set beside "+c.want) {
					t.Errorf("%s: the refusal %q does not name credential.grant and %s", form, err, c.want)
				}
			}
		})
	}
}

func TestCredentialGrantHasOneValue(t *testing.T) {
	r := grantedRoute()
	r.Credential.Grant = "optional"
	err := r.Validate()
	if err == nil || !strings.Contains(err.Error(), `credential.grant "optional" is not "required"`) {
		t.Fatalf("Validate = %v, want a refusal that names credential.grant and its one value", err)
	}
}

// Where a granted credential cannot work the route is refused, and the
// sentence says why.
func TestCredentialGrantIsRefusedWhereItCannotWork(t *testing.T) {
	for _, c := range []struct {
		name  string
		route func() Route
		want  string
	}{
		{"the aws preset", func() Route {
			return Route{Name: "aws", Preset: PresetAWS, Credential: &CredentialRef{Grant: GrantRequired}}
		}, "credential.grant cannot be set on the aws preset: the route vends keys"},
		{"a passthrough route", func() Route {
			r := grantedRoute()
			r.Passthrough = true
			r.Inject = nil
			r.Guest = &Guest{Env: map[string]string{"INVENTORY_URL": "{route.url}"}}
			return r
		}, "credential.grant cannot be set on a passthrough route: the guest sends its own credential"},
		{"a certificate-only route", func() Route {
			r := certOnlyRoute()
			r.Credential = &CredentialRef{Grant: GrantRequired}
			return r
		}, "credential.grant cannot be set on a route that presents only a client certificate"},
		{"a route with inject.tls", func() Route {
			r := grantedRoute()
			r.Inject.TLS = &TLSInject{CA: certRef("example-root-ca")}
			return r
		}, "credential.grant cannot be set on a route with inject.tls"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := c.route()
			err := r.validateWritten()
			if err == nil {
				t.Fatalf("credential.grant on %s was accepted", c.name)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("the refusal %q does not say %q", err, c.want)
			}
		})
	}
}

// A granted credential is written with no secretRef, so the document names no
// secret, and what is written decodes to the same credential. One that names
// a secret is written as it always was.
func TestAGrantedCredentialIsWrittenWithNoSecretRef(t *testing.T) {
	blob, err := json.Marshal(CredentialRef{Grant: GrantRequired})
	if err != nil {
		t.Fatal(err)
	}
	if string(blob) != `{"grant":"required"}` {
		t.Errorf("a granted credential is written as %s", blob)
	}
	var back CredentialRef
	if err := UnmarshalStrict(blob, &back); err != nil || back != (CredentialRef{Grant: GrantRequired}) {
		t.Errorf("it decodes to %+v, %v", back, err)
	}
	blob, err = json.Marshal(&CredentialRef{SecretRef: SecretRef{Name: "s"}, Field: "f"})
	if err != nil {
		t.Fatal(err)
	}
	if string(blob) != `{"secretRef":{"name":"s"},"field":"f"}` {
		t.Errorf("a credential with a secret is written as %s", blob)
	}
	// The empty secretRef of a preset's credential stays, as before grants.
	blob, _ = json.Marshal(CredentialRef{Field: "f"})
	if string(blob) != `{"secretRef":{"name":""},"field":"f"}` {
		t.Errorf("a credential with no secret yet is written as %s", blob)
	}
}

func TestDecodeTakesCredentialGrant(t *testing.T) {
	doc := `
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: granted}
spec:
  routes:
    - name: inventory
      upstream: https://inventory.internal.example.com
      credential: {grant: required}
      inject:
        headers:
          set: [{name: X-Api-Key, value: "{value}"}]
      guest:
        env: {INVENTORY_URL: "{route.url}", INVENTORY_TOKEN: "{session.token}"}
  mcp:
    - name: docs
      transport: http
      url: https://mcp.example.com/mcp
      credential: {grant: required}
      inject:
        headers:
          set: [{name: Authorization, value: "Bearer {value}"}]
      tools: {allow: [search]}
`
	p, err := Decode([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !p.Spec.Routes[0].Credential.Granted() || !p.Spec.MCP[0].Credential.Granted() {
		t.Errorf("the credentials decoded as %+v and %+v", p.Spec.Routes[0].Credential, p.Spec.MCP[0].Credential)
	}
}

// An MCP server takes a grant with a preset or without one, and refuses the
// same fields beside it as a route.
func TestMCPCredentialGrant(t *testing.T) {
	preset := "name: nofire\npreset: nofire\ncredential: {grant: required}\ntools: {allow: [search]}\n"
	if err := decodeValidate(t, mcpPolicy(preset)); err != nil {
		t.Errorf("a preset server with credential.grant was refused: %v", err)
	}
	inline := `
name: docs
transport: http
url: https://mcp.example.com/mcp
credential: {grant: required%s}
inject:
  headers:
    set: [{name: Authorization, value: "Bearer {value}"}]
tools:
  allow: [search]
`
	if err := decodeValidate(t, mcpPolicy(strings.Replace(inline, "%s", "", 1))); err != nil {
		t.Errorf("a server with credential.grant and no preset was refused: %v", err)
	}
	for beside, want := range map[string]string{
		", secretRef: {name: docs-token}":   "credential.grant cannot be set beside credential.secretRef",
		", field: token":                    "credential.grant cannot be set beside credential.field",
		", lifecycle: anthropic-oauth":      "credential.grant cannot be set beside credential.lifecycle",
		"ed":                                `credential.grant "requireded" is not "required"`,
		", secretRef: {name: docs-token}, ": "credential.grant cannot be set beside credential.secretRef",
	} {
		wantMCPError(t, mcpPolicy(strings.Replace(inline, "%s", beside, 1)), want)
	}
	// With a grant, {value} still has to go somewhere.
	noInject := "name: docs\ntransport: http\nurl: https://mcp.example.com/mcp\ncredential: {grant: required}\n" +
		"tools: {allow: [search]}\n"
	wantMCPError(t, mcpPolicy(noInject), "credential needs inject.headers.set")
}
