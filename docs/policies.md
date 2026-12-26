# Networking and egress policy

You control what a sandbox reaches in two ways. A network posture sets which
network the sandbox is on. An egress policy sets what the agent can reach
outbound, and you bind it to a profile or to one session.

## Quick example

A complete policy:

```yaml
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: locked-down
  description: only Anthropic's API and one internal range
spec:
  egress:
    default: deny
    allow:
      - host: api.anthropic.com
      - cidr: 10.0.0.0/8
```

<p align="center">
  <img alt="The locked-down policy on hull's hvi backend. Every connection from the sandbox goes through its network gateway, which enforces the policy. api.anthropic.com and 10.0.0.0/8 are allowed. A name the policy does not allow does not resolve, and a connection to an address it does not allow does not open." src="../assets/egress-policy.svg" width="820">
</p>

Brig enforces a policy on Linux with hull or nerdctl, and on macOS with the
`hvi` backend. It refuses a policy-bound run anywhere else. See
[Where a policy is enforced](#where-a-policy-is-enforced-and-where-it-is-not).

Create the policy, attach it to a profile, and check it:

```bash
brig policy create locked-down   # writes ~/.config/brig/policies/locked-down.yaml
brig policy attach locked-down claude-code
brig policy check claude-code
```

`brig policy create` writes a starter document and opens it in your editor.
Fill it in as shown above. With a document on stdin, such as a heredoc, it
checks and writes that document instead and opens no editor.
`brig policy check` names each policy bound to the profile, and says where
Brig can enforce it. On a host where a run of the profile cannot enforce the
egress rules, check refuses them with exit status `7`, as the run does. On
Linux with nerdctl, or on macOS on `hvi`, the default backend, it prints:

```
locked-down
note: enforced on the hvi backend and on Linux with nerdctl or hull, which give the sandbox a network of its own; a run on any other backend is refused rather than left unenforced
```

Then run the agent as usual, with `brig run claude`. A sandbox that is
already running restarts to take the policy.

To remove the policy from the profile again:

```bash
brig policy detach locked-down claude-code
```

## Network postures

Every sandbox runs under one of three postures:

| posture | what it permits |
| --- | --- |
| `shared` | one network for every sandbox using this posture on the host. Opt-in, except for the `vz` profiles and retained older sessions |
| `isolated` | a network of this sandbox's own. The default for new `hvi` and nerdctl sandboxes |
| `offline` | no route out. The agent runs, the guest home is mounted, nothing leaves |

```bash
brig run claude                         # a new sandbox gets its own network
brig run --network shared claude@shared # explicitly share one with other sandboxes
```

Both `shared` and `isolated` permit internet access. Isolation separates
sandboxes. It applies no outbound allow list, and it does not promise that
host services are unreachable. An egress policy is a separate choice.

Sandboxes on `shared` reach each other on `hvi` and on Linux. `vz` is not
measured on a current hull. `--network isolated` keeps a sandbox off that
network. The measurements for each backend are in
[Things Brig does not claim](security.md#things-brig-does-not-claim).

### Set a posture

Brig uses the first posture that it finds in this order:

1. The `--network` flag.
2. The `BRIG_NETWORK` setting.
3. The posture that the sandbox was started with.
4. The `network:` field of the profile.
5. The default for the backend.

Brig refuses a run with an unrecognized value, and names where the value
came from:

```console
$ BRIG_NETWORK=bogus brig info claude-code
brig: BRIG_NETWORK "bogus" is not a posture: use shared, isolated or offline
```

### Posture by backend and profile

On macOS, `isolated` needs the `hvi` backend. On Linux, nerdctl and hull both provide it. hull gives the sandbox a network gateway of its own, as `hvi` does, and needs the `hvi` monitor for it.

| Case | Posture |
| --- | --- |
| A new sandbox on `hvi`, or on Linux with nerdctl or hull | `isolated` |
| [The `hvi` profiles](profiles.md#the-hvi-profiles) | `isolated`. Each profile names that posture |
| `claude-desktop` | `shared`. The profile names that posture, because its GUI requires `vz`, where Brig cannot give a sandbox its own network |
| The unpublished `cursor` profile | The profile names no posture. It gets `isolated` on nerdctl, `hvi` and hull on Linux, and the `shared` fallback on `vz` and `qemu` |
| A custom profile with no `network:` field, on `vz` or `qemu` | `shared`, only when no flag, environment setting or retained posture names a network. The `NETWORK` row in `brig info` names that backend fallback |
| An explicit `isolated`, such as `--network isolated`, on `vz` or `qemu` | Refused |
| One of the `hvi` profiles overridden to `vz` or `qemu` | Needs `--network shared` or `BRIG_NETWORK=shared`, because the profile asks for isolation |
| A networked run on hull on Linux on a monitor other than `hvi` | Refused. Only `hvi` joins a network gateway. Unset `BRIG_HYPERVISOR`, or run it with `--network offline` |

On `hvi`, the network of each isolated sandbox used about 28.7 MB of memory
in the measurement recorded in
[#369](https://github.com/brig-sh/brig/issues/369). The pool of isolated
networks holds 64, and Brig refuses another boot when it is empty.
`brig rm <ref>` frees the network of an unused sandbox. Linux does not use
this pool.

### Read the posture

`brig info` prints the posture as one of these three lines:

```
NETWORK      shared (one network for every sandbox on this host)
NETWORK      isolated (a network of this sandbox's own)
NETWORK      offline (no egress)
```

The row names the posture of the running sandbox. When the next boot gets a
different posture, for example after you attach or detach a policy, the row
names that posture too:

```
NETWORK      isolated (a network of this sandbox's own); shared from its next boot
```

### Change the posture

A sandbox keeps the posture that it was started with. A later command that
names no posture, such as `brig sh`, `brig info` or a bare `brig run`, uses
that posture. The `network:` field of the profile does not change it.

To change the posture, name a different one with `--network` or
`BRIG_NETWORK`. Brig restarts the sandbox, and says which posture it leaves
and which posture it goes to:

```console
$ brig run claude --network shared
brig: this sandbox was started with the isolated posture and --network asks for shared
  ↳ rules are fixed when a sandbox boots, so brig restarts it
  ↳ any other session using this sandbox will be disconnected
```

### Postures and policies

An egress policy bound to a sandbox forces the `isolated` posture, whether
or not `--network` asked for it. An `offline` run stays `offline`. Brig
keeps a record of the posture that you asked for, and the sandbox goes back
to it after you detach the policy. Until the next boot, `brig info` names
`isolated`, the posture that the sandbox runs with.

To keep `isolated` after a detach, ask for it with `--network isolated`
while the policy is attached. Brig restarts the sandbox to record that
posture.

<details>
<summary>Sessions with no posture record, and other rare cases</summary>

A session from an older release can have no posture record. Brig then reads
the posture from the runtime, and a run that reuses the sandbox records it.

When Brig cannot establish the posture, `brig info` reports it as unknown,
and Brig refuses a run that names no posture. Name the posture with
`--network` or `BRIG_NETWORK` to recreate the sandbox. That disconnects any
session that uses it. If you removed the VM with `hull rm`, `brig ls` prunes
the stale session, and `brig rm <ref>` forgets it.

If you changed `BRIG_GATEWAY_DIR` or `BRIG_GATEWAY_SOCK` since the sandbox
booted, Brig cannot find its network records. Restore the settings, or name
`--network`. Brig rejects a `BRIG_GATEWAY_SOCK` override named
`sandbox-*.sock`, because isolated gateways use that name. Older releases
allowed a shared override with that name, and Brig can report a sandbox
started that way as `isolated` when it is shared.

An older release that boots the sandbox again does not update the record,
so `brig info` can name a posture that the sandbox no longer has. A
`brig stop` and a `brig run` from the current release write a new one.

</details>

## Write a policy

A policy is a named YAML (or JSON) document that declares what an agent can
reach outbound. It sets a default of `allow` or `deny`, and `host` or `cidr`
exceptions on either side. `brig policy create` writes a starter and opens
it in your editor, the same way `brig agent edit` does:

```bash
brig policy create locked-down   # writes ~/.config/brig/policies/locked-down.yaml
brig policy edit locked-down     # change the rules
```

## Where policies live

Brig keeps one file for each policy in a flat directory, for example
`~/.config/brig/policies/locked-down.yaml`.

| Setting | Policy directory |
| --- | --- |
| default | `~/.config/brig/policies` |
| `$XDG_CONFIG_HOME` | `$XDG_CONFIG_HOME/brig/policies` |
| `BRIG_POLICY_DIR` | the value as given, relative or not. It overrides the other two |

An empty or relative `$XDG_CONFIG_HOME` counts as unset, as the
[XDG Base Directory Specification, version 0.8](https://specifications.freedesktop.org/basedir/latest/)
requires.

The directory starts empty. Brig writes there only when you run `brig
policy create`, `edit`, `rm`, `attach` or `detach`.

`metadata.name:` inside the file wins over the filename, as it does for a
profile.

One file that fails to parse does not stop the other files from loading.
`brig policy ls` reports that file on stderr and lists every policy that did
load. It reports two files that declare the same name in the same way.

## Policy fields

The [quick example](#quick-example) shows a complete document. It uses the
Kubernetes envelope: `apiVersion`, `kind`, `metadata` and `spec`.

| field | required | what it is |
| --- | --- | --- |
| `apiVersion` | yes | Pins the document shape. `brig.sh/v1alpha1` is the only value this build knows. Anything else is refused |
| `kind` | yes | `Policy`. Brig refuses a document without `kind`. See [The flat form](#the-flat-form) |
| `metadata.name` | yes | The policy's identifier. Wins over the filename, and follows the same character rule as a profile name. See [Naming a policy](#naming-a-policy) |
| `metadata.description` | no | One line, shown by `brig policy ls` |
| `metadata.labels`, `metadata.annotations` | no | Maps of strings. Brig does not read them |
| `spec.mcp` | no | The remote MCP servers the run attaches. See [MCP servers](#mcp-servers) |
| `spec.egress.default` | yes | `allow` or `deny`, applied to any traffic neither list below names |
| `spec.egress.allow` | no | Exceptions to a `deny` default |
| `spec.egress.deny` | no | A host or range to refuse regardless. Where the rules are enforced, `deny` takes priority over `allow` and over `default`. See [Where a policy is enforced](#where-a-policy-is-enforced-and-where-it-is-not) |

Each entry in `allow` or `deny` names one of `host:` or `cidr:`. Brig
refuses an entry that names both, and an entry that names neither.

| Key | Value | What Brig checks |
| --- | --- | --- |
| `host:` | a domain, or a glob such as `"*.githubusercontent.com"` | Brig refuses a host only for whitespace or a control character |
| `cidr:` | a network range such as `10.0.0.0/8` | Brig refuses a value that is not a valid range, such as `10.0.0/8` (an octet short) |

A `host:` glob matches the name that the guest looks up. `*` spans dots,
and `*.example.com` does not cover `example.com` itself.

A rule names a host or a range, never an HTTP method or path. So
`host: api.github.com` allows every GitHub GraphQL request, reads and writes
alike. To limit what `gh` may do, send it through a `github-api` route with
`request.allow.graphql` (see [Routes](#routes)).

Parsing is strict. A field that the format does not recognize fails to
parse, such as `engine:` under `spec` or a typo such as `descripton:`. A key
must match the field name byte for byte, so `Spec:`, or a key with a
lookalike letter such as `ſpec:`, is refused too. So is a block or a list
with no value, such as `allow:` with every rule under it commented out. Give
it a value, or leave the key out. A file holds one document, and Brig
refuses a second one after `---`.

### The flat form

Older policies leave out `kind` and put `name`, `desc` and `egress` at the
top level. v0.7.0 removed that form. Brig refuses a file that still uses it,
and the error names the keys to move.
[Policy documents](migration.md#policy-documents) has the mapping and an
example.

## Routes

A route is a brokered endpoint. The agent in the guest is pointed at the
route, and the broker forwards each request upstream with the credential
added on the host. The guest holds a session token for the route, never the
credential.
[broker.md](broker.md) describes how the broker handles each request.

> [!NOTE]
> A guest on `hvi`, or on Linux with nerdctl or hull, reaches a route at
> `https://brig.internal`, with the brig CA (see
> [Transports](broker.md#transports)). On hull on `vz` or `qemu`, and on
> docker, Brig refuses a run bound to a policy with routes before anything
> boots, with exit `7`:
>
> ```
> brig: policy claude-only (route anthropic) declares a route in mode endpoint, which the guest reaches at brig.internal: a policy applies to this sandbox, and hull on vz cannot enforce the route mode endpoint: vz takes its network from vmnet, and brig routes brig.internal at the user-mode network gateway that only the hvi backend uses. Run it on hvi (BRIG_HYPERVISOR=hvi), or detach the policy. brig will not boot a sandbox under a policy nothing enforces
> ```
>
> [Use it](broker.md#use-it) walks through a first run.

A policy with one route:

```yaml
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: claude-only
  description: Claude Code through the broker; no other egress
spec:
  egress:
    default: deny
  routes:
    - name: anthropic
      preset: claude-code
      credential:
        secretRef: { name: claude-credentials }
```

A policy needs `spec.egress`, `spec.routes`, or both.

### Route fields

| field | required | what it is |
| --- | --- | --- |
| `name` | yes | The path segment of the route URL, and unique across the policies bound to a run. Lowercase letters, digits and dashes, starting with a letter: the name also names the guest variable `BRIG_ROUTE_<NAME>_TOKEN`, with `-` read as `_`, so Brig refuses a dot and an underscore |
| `preset` | no | A route type that Brig ships. See [Presets](#presets) |
| `mode` | no | `endpoint`, the default: the tool is pointed at the route URL. `host`: the guest reaches the route at `https://<route>.brig.internal`, so `name` is at most 63 characters and does not end with a dash. This build of Brig refuses a route in any other mode before boot. See [Route modes](broker.md#route-modes) |
| `passthrough` | no | `true` for a route that holds no credential: the guest sends its own, and the broker forwards it after the request rules. It takes no `credential`, no `inject` but `inject.headers.allow`, no `guest.git`, no `{session.token}` in `guest.env`, and only the `anthropic-api-key` and `claude-code` presets, or none. See [Passthrough routes](#passthrough-routes) |
| `upstream` | unless a preset sets it | A bare `https://` origin in canonical form, such as `https://api.example.com:8443`. Brig refuses a path (a lone `/` too), a query, a fragment, a user name, upper case, a wildcard, an IPv6 zone, a trailing dot, a host that is not a DNS name or an IP address, and a port outside 1-65535 |
| `credential.secretRef.name` | yes, unless the route is certificate-only or passthrough, or sets `credential.grant` | A secret in Brig's store. It is never delivered to the guest. On an `aws` route the guest gets temporary keys made from it. See [The aws preset](#the-aws-preset). A route is certificate-only when `inject` sets `tls.clientCertificate` and neither `headers.set` nor `basicAuth` |
| `credential.field` | no | For a document-shaped secret, the field that is injected |
| `credential.grant` | no | `required`, the only value: the credential is placed with the broker while the sandbox runs, and no secret is named or read. It is refused beside `secretRef`, `field` and `lifecycle`. See [Granted credentials](#granted-credentials) |
| `inject.headers.set` | unless a preset sets it, `basicAuth` is set, or the route is certificate-only | `{name, value}` pairs. Each replaces a guest header of the same name. A value holds `{value}` at most once, and at least one value holds it. A value never holds `{route.url}` or `{session.token}` |
| `inject.headers.remove` | no | Guest headers dropped before the request goes upstream, and before `set` applies. `Authorization` is always in the list, because the guest's own `Authorization` carries a session token |
| `inject.headers.allow` | no | `{name, values}` pairs. Brig keeps only the listed values of that guest header, and drops the rest |
| `inject.basicAuth.username` | unless a preset sets it, `headers.set` is set, or the route is certificate-only | Sends `Authorization: Basic base64(username:{value})` |
| `inject.tls.clientCertificate.secretRef.name` | no | A secret in Brig's store that holds a client certificate chain and its one private key, in PEM. The broker presents it to the upstream, and the key never reaches the guest. See [Client certificates](#client-certificates) |
| `inject.tls.ca.secretRef.name` | no | A secret in Brig's store that holds the CA certificates of the upstream. On this route they replace the system roots. See [Client certificates](#client-certificates) |
| `services` | on the `gcp` preset | The Google APIs the route reaches. Each is `{name, request.allow}`, with a `name` from the table in [The gcp preset](#the-gcp-preset), listed once. Only the `gcp` preset takes it |
| `guest.env` | unless a preset sets it, or `guest.git` is set | `{NAME: value}`. Each value is one of the guest placeholders below |
| `guest.git.insteadOf` | no | URL prefixes that git in the guest rewrites to the route |
| `request.allow.methods` | no | HTTP methods, in upper case |
| `request.allow.paths` | no | Globs on the path after the route prefix, or on the whole path on a `host` route. Each starts with `/` |
| `request.allow.rules` | no | A list of `{methods, paths}`, each with at least one of the two. A request must match one rule. It replaces `methods` and `paths`, and Brig refuses it beside either. See [Rules](#rules) |
| `request.allow.repos` | no | `owner/name` globs, matched without ASCII case, as GitHub matches names. The glob is lowered too, so `[A-Z]` reads as `[a-z]`. Only the `github-token` preset takes them, and the `github-api` preset refuses them |
| `request.allow.graphql.queries` | no | Top-level fields a GraphQL query may select, such as `repository`. `*` allows any. Only the `github-api` preset takes `graphql` |
| `request.allow.graphql.mutations` | no | Mutations a GraphQL request may call, such as `addComment`. `*` allows any |
| `request.allow.graphql.repos` | no | `owner/name` globs that each root `repository` field, and the repository of each node ID a mutation names (both repositories of a pull request), must match. With it, `queries` may list only `repository` and `rateLimit` |
| `request.body.models` | no | Model names that the request's `model` may name, exact or with `*` as a wildcard. A request for another model is a 403. Only the `claude-code` and `anthropic-api-key` presets take it |
| `request.body.tools.allow` | no | Exact tool names that the request's `tools` may name. A request that names another tool is a 403. With `tools.deny` alone, every other name passes |
| `request.body.tools.deny` | no | Exact tool names that the request's `tools` may not name. A request that names one is a 403. Deny wins over allow |
| `request.body.maxTokens` | no | The largest `max_tokens` a request may ask for. A larger value is a 403, and a request without `max_tokens` passes. Zero, or leaving the key out, sets no limit |
| `request.body.toolResultDeny` | no | RE2 patterns matched against every string in the body, keys included, at any depth. A match is a 403, and the matched text is never logged |
| `request.body.toolUse.deny` | no | Exact tool names that the model may not call. A `tool_use` block of one of them in the answer is rewritten, and the request still goes upstream |
| `request.body.toolUse.action` | no | `refuse`, the default, replaces the rewritten block with a text block that says the tool was refused. `drop` removes the block |

On a `gcp` route `request.allow` belongs to each entry of `services`, and
Brig refuses one on the route itself.

Each `request.allow` list that is set must match. Brig refuses an empty
list, such as `repos: []`. Leave the key out to allow any.

#### Rules

`methods` applies to every path of `paths`. To give paths their own
methods, list `rules` instead. A request must match the `methods` and
`paths` of one rule, and every other list of `request.allow`, such as
`repos`, as before:

```yaml
request:
  allow:
    rules:
      - methods: [GET]
        paths: [/v1/items, /v1/items/*]
      - methods: [POST]
        paths: [/v1/items]
```

This allows `GET` on an item and `POST` to `/v1/items`, and refuses
`POST /v1/items/1`. A request that matches no rule gets a 403 with the
check `request.allow.rules`. Brig refuses a rule with neither list, which
would match every request.

`inject` sets one of `headers.set` and `basicAuth`, unless
`tls.clientCertificate` stands alone. `tls` can also sit beside one of them.
Brig refuses a route that sets both `headers.set` and `basicAuth`, and a
route with a `credential` and neither, whatever `tls` says. Brig also
refuses `tls` on a route with a `preset`.

`remove` applies before `set`, so Brig refuses a header named in both. The
exception is `Authorization`, which is always removed and which a route may
set. No header list names `Host`, `Connection`, `Content-Length`,
`Transfer-Encoding`, `Upgrade`, `Keep-Alive`, `TE`, `Trailer` or a `Proxy-`
header, because the broker sets or drops those itself.

### Body rules for the Messages API

`request.body` limits a `POST /v1/messages` by its body, and the tool calls
in its answer. Only the `claude-code` and `anthropic-api-key` presets take
it. Brig refuses it on any other preset, and on a route with no preset. A
compressed body on that path is refused with 415, because the broker reads
the body as plain JSON.

In `models`, `*` is the only wildcard. It matches any run of characters,
including none, and every other glob character is refused. `tools` names are
exact. Where an allow list and a deny list both match a tool, deny wins.
`toolResultDeny` takes RE2 patterns. The broker matches them against every
string in the body, each key and each value, at any depth, after it decodes
JSON escapes. That covers the system prompt, the history the agent sends back,
tool inputs and results, documents, search results and thinking blocks. It
skips the `model` when `models` names it exactly, and the tool names when
`tools.allow` is set, because the policy named those values. A model that
only a `*` entry let through is text, and the patterns read it. It never
writes the matched text to a log. A pattern finds text as it is written: it
does not stop an agent that encodes the text first.

`tools` reads the top-level `tools` of the request. The `Anthropic-Beta`
values `inline-tools-2026-09-15` and `mid-conversation-tool-changes-2026-07-01`
may let a request declare or change tools inside `messages`, in shapes the
rule does not read. On a route with `tools`, the broker drops those two
values before it forwards the request, as the presets drop a value outside
their reviewed list. The audit line counts them in `dropped.anthropic-beta`.

A route with the body rules, and the tool calls the model may not make:

```yaml
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: claude-body
  description: Claude Code with the model, the tools and the tool calls limited
spec:
  egress:
    default: deny
  routes:
    - name: anthropic
      preset: claude-code
      credential:
        secretRef: { name: claude-credentials }
      request:
        body:
          models: [claude-sonnet-4-5, "claude-haiku-*"]  # any other model is a 403
          tools:
            deny: [WebSearch]                # a request naming it is a 403
          maxTokens: 8192                    # a larger max_tokens is a 403
          toolResultDeny: ['(?i)BEGIN [A-Z ]*PRIVATE KEY']  # a match is a 403
          toolUse:
            deny: [Bash]                     # a Bash call in the answer is rewritten
            action: refuse                   # the default; drop removes the block
```

On a route with `toolUse`, the agent does not get the tool call. The answer
carries a text block in its place, which says that the policy of the route
refused the tool. When no other tool call remains in the answer, `stop_reason`
reads `end_turn` rather than `tool_use`, so the agent carries on without the
tool. Under `drop`, the block is gone, and `stop_reason` is set the same way.
When the tool call was the only block of the answer, `drop` leaves the
assistant turn empty, and the Messages API refuses an empty turn when the agent
sends its history back. `refuse` is the default for that reason.

A route with `request.body` serves three calls. It checks `POST
/v1/messages`, and it passes `GET /v1/models` and `GET /v1/models/{id}`,
which take no body and answer with no tool call. The path and the query of
each call reach the upstream as sent, so `toolResultDeny` reads them too.
With `models` set, a `GET /v1/models/{id}` for a model the rule does not
take is refused. A path or query that a pattern matched is withheld from the
audit line, which records `(withheld: matches request.body.toolResultDeny)`
in its place. It refuses every other call with 403, such as
`/v1/messages/batches`, `/v1/messages/count_tokens`, `/v1/chat/completions`
and `/v1/complete`. Those calls take a model, tools and a prompt in shapes
the rules do not read, or answer where the rewrite does not look. The method
of the checked call is read in any case, so `post` is checked as `POST`. A
trailing slash, a `;parameter` or a path in another case does not change
which call a request is.

### Passthrough routes

A passthrough route checks the requests of a guest that holds its own key.
The broker applies `request.allow` and `request.body`, and forwards the
guest's credential as it was sent. It holds no secret for the route.

```yaml
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: anthropic-checked
spec:
  egress:
    default: deny
  routes:
    - name: anthropic
      preset: anthropic-api-key
      passthrough: true
      request:
        allow:
          methods: [POST]
          paths: ["/v1/messages"]
        body:
          models: ["claude-sonnet-4-5*"]
          maxTokens: 8192
          toolUse:
            deny: [Bash]
```

The preset still sets the upstream, `ANTHROPIC_BASE_URL` and the
`Anthropic-Beta` allow list. It no longer sets `ANTHROPIC_API_KEY`, so the
guest keeps its own.

The egress has no `allow` for `api.anthropic.com`. The guest holds its own
key, so an `allow` for the host would let it send the key there directly,
past `request.body`. Brig refuses a policy that allows the upstream of its
own passthrough route, and tells you to remove that `allow`. It also refuses
a run whose merged egress would let the guest reach the upstream: with no
`spec.egress`, under `default: allow`, with an `allow` from another bound
policy that covers the host, or with any `allow` cidr. The starter from
`brig policy create` allows `api.anthropic.com`, so remove that `allow`
before you add a passthrough route to it.

A policy from a Brigfile may not declare a passthrough route. See
[What a repository policy may not set](brigfile.md#what-a-repository-policy-may-not-set).

The route has no session token, so the broker serves it only for a request
that arrived bound to the sandbox: on its divert socket, or from the address
it registered on a node broker. See [Passthrough
routes](broker.md#passthrough-routes) for what the broker checks, and what it
leaves to the egress rules.

### Client certificates

An upstream that asks for a client certificate is served by a route with
`inject.tls`. This policy serves a read-only inventory API that wants one:

```yaml
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: inventory-mtls
  description: read-only access to the inventory service, which wants a client certificate
spec:
  routes:
    - name: inventory
      upstream: https://inventory.internal.example.com
      inject:
        tls:
          clientCertificate: { secretRef: { name: inventory-client } }
          ca: { secretRef: { name: example-root-ca } }
      guest:
        env:
          INVENTORY_URL: "{route.url}"
          INVENTORY_TOKEN: "{session.token}"
      request:
        allow:
          methods: [GET]
          paths: ["/v2/items/*", "/v2/search"]
```

Store the two secrets from the files that hold them:

```bash
brig secret create inventory-client --type tls -f inventory-client.pem
brig secret create example-root-ca --type ca -f example-root-ca.pem
```

`--type tls` reads one or more PEM files, in any order: the client
certificate, any intermediates and its one private key. Brig checks that the
key matches the certificate, and that the certificate is neither expired nor
not yet valid. `--type ca` reads one or more CA certificates.
[Getting a value in](secrets.md#getting-a-value-in) lists each refusal.

`clientCertificate` names the secret that the broker presents to the upstream.
`ca` names the certificates that the upstream's certificate must chain to. On
this route, `ca` replaces the system roots, so a certificate that chains only
to a system root is refused. Other routes keep the system roots.

The guest gets the route URL and a session token, never the certificate or
its key.

A route names one secret for `clientCertificate`, and every sandbox of the
user presents that certificate. Brig does not choose between certificates.

### Granted credentials

A route or an MCP server with `credential.grant: required` names no secret.
Its credential is a grant: a value that a process on the host places with
the broker on its control socket, for that one route or server of one
registered sandbox. The broker keeps it in memory only, uses it in place of a
secret of the store, and drops it on demand, at its expiry, and when the
sandbox goes. It is for a host where something other than you, such as a
control plane that starts sandboxes, hands out a credential for the life of
one sandbox.

```yaml
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: inventory-granted
spec:
  routes:
    - name: inventory
      upstream: https://inventory.example.com
      credential:
        grant: required
      inject:
        headers:
          set:
            - name: X-Api-Key
              value: "{value}"
      guest:
        env:
          INVENTORY_URL: "{route.url}"
          INVENTORY_TOKEN: "{session.token}"
  mcp:
    - name: nofire
      preset: nofire
      credential:
        grant: required
      tools:
        allow: [nofire_search_entities]
```

`required` is the only value. Until a grant is placed, and after it ends,
the broker refuses every request of the route with a 403, and every call of
the server, with `check=grant.missing`. It reads no secret for the target,
then or ever. [Grants](broker.md#grants) describes the control calls, what
ends a grant, and `brig broker grant`, which places one from a terminal.
[Granted credentials](security.md#granted-credentials) says who can place
one, and what that changes.

A grant is one value, sent as it is in the header that `inject` names. So
`credential.grant` is allowed where the broker sends a whole secret as one
static value, and Brig refuses it elsewhere when the policy is loaded:

| where | why Brig refuses it |
| --- | --- |
| beside `credential.secretRef`, `credential.field` or `credential.lifecycle` | a grant names no secret, has no fields, and is not refreshed by the broker |
| on the `claude-code` preset | the preset keeps its credential fresh from a document in the store |
| on the `aws` preset | the route vends keys that the host's `aws` CLI makes from a pointer document in the store |
| on a route with `inject.tls` | the certificate and the CA are secrets of the store, and a route with a granted credential reads none |
| on a passthrough route | the guest sends its own credential, and the broker holds none |

The `anthropic-api-key`, `github-token`, `github-api` and `gcp` presets take
it, and so does a route with no preset that sets `inject.headers.set` or
`inject.basicAuth`. On a `gcp` route the grant is the access token itself.
The broker mints nothing for a granted route, and it refuses a grant whose
value is a JSON document, such as a gcloud pointer.

No profile binding hands a granted credential to the guest. A binding names
a secret of the store, and a grant is in no store, so there is nothing for
an `env` or `files` binding to name.

`brig policy show` prints a granted credential with no `secretRef`, under a
comment that says where it comes from:

```console
$ brig policy show inventory-granted
...
  routes:
  - credential:
      # grant: the credential is granted at run time on the broker's control socket; no secret is named, and none is read
      grant: required
...
```

`brig policy check` prints a `credential` row under such a route, and says
the same of an MCP server in place of the name of a secret:

```console
$ brig policy check claude-code
inventory-granted
  route inventory  preset (none)  mode endpoint
    credential  granted at run time on the broker's control socket; no secret is read
    ...
  mcp nofire  https://mcp.nofire.ai/mcp  credential granted at run time  tools: nofire_search_entities
```

Neither row names a secret, because there is none to look for in the store.
`brig plan` writes `with a credential granted at
run time, and no secret of yours` where a `BROKER` row would name a secret,
and its first `BROKER` row lists the targets after `credential granted at
run time, with no secret of yours:`. An approval that a Brigfile asks for
shows the same words, and a target that starts or stops taking a granted
credential asks again.

### Placeholders

A route names values that the guest never holds through five placeholders:

| Placeholder | Where | What it stands for |
| --- | --- | --- |
| `{value}` | an `inject.headers.set` value | the credential |
| `{route.url}` | a `guest.env` value | the URL of the route |
| `{session.token}` | a `guest.env` value | the session token of the route |
| `{route.region}` | a `guest.env` value of a route on the `aws` preset | the region of the route's AWS profile |
| `{route.host}` | a `guest.env` value of a route in `mode: host` | the host name of the route, `<route>.brig.internal` |

A `guest.env` value is one of the last four placeholders, and nothing else.
Brig refuses `{route.region}` on a route that is not on the `aws` preset, and
`{route.host}` on a route that is not in `mode: host`.
Brig refuses a literal, so a route cannot put a value of its own into the
guest's environment:

```console
$ brig policy edit claude-only
brig: not saved, /home/you/.config/brig/policies/claude-only.yaml is unchanged: route anthropic: guest.env ANTHROPIC_API_KEY is a literal; a value is {route.url}, {session.token}, {route.region} or {route.host}, never a literal
your edit is still at /tmp/brig-policy-edit-2427992151.yaml
```

A route does not set `BRIG_PROJECT`. Brig sets that name itself to the guest
path of the project, so it ignores a `guest.env` entry of that name with a
warning. See
[profiles.md](profiles.md#brig_project).

### Presets

A preset is a route written in full, and shipped with Brig. A route that
names one takes every field it does not set from the preset.

| Preset | Upstream | Inject | Guest | Credential lifecycle |
| --- | --- | --- | --- | --- |
| `claude-code` | `https://api.anthropic.com` | `Authorization: Bearer {value}` from `claudeAiOauth.accessToken`. Removes `X-Api-Key`. Keeps only the reviewed `Anthropic-Beta` values | `ANTHROPIC_BASE_URL={route.url}`, `CLAUDE_CODE_OAUTH_TOKEN={session.token}` | `anthropic-oauth`: the OAuth pair is refreshed on the host and written back to the store |
| `anthropic-api-key` | `https://api.anthropic.com` | `x-api-key: {value}`. Keeps only the reviewed `Anthropic-Beta` values, without `oauth-2025-04-20` | `ANTHROPIC_BASE_URL={route.url}`, `ANTHROPIC_API_KEY={session.token}` | none, the key is static |
| `github-token` | `https://github.com` | `basicAuth` with the username `x-access-token` | git rewrites `https://github.com/` and `git@github.com:` to the route | none, the token is static |
| `github-api` | `https://api.github.com`. `host` mode only. The broker maps `/api/v3` and `/api/graphql` to the API paths and refuses any other | `Authorization: Bearer {value}` | `GH_HOST={route.host}`, `GH_ENTERPRISE_TOKEN={session.token}` | none, the token is static. See [The github-api preset](broker.md#the-github-api-preset) |
| `aws` | none. The route answers the guest itself | none. The guest sends its session token as the whole `Authorization` value, as the AWS SDK does | `AWS_CONTAINER_CREDENTIALS_FULL_URI={route.url}`, `AWS_CONTAINER_AUTHORIZATION_TOKEN={session.token}`, `AWS_REGION={route.region}`, `AWS_DEFAULT_REGION={route.region}` | none. The broker fetches temporary keys through the host's `aws` CLI. See [The aws preset](#the-aws-preset) |
| `gcp` | none. Each service is forwarded to `https://<service>.googleapis.com` | `Authorization: Bearer {value}` | `BRIG_GCP_URL={route.url}`, `BRIG_GCP_TOKEN={session.token}`, and the gcloud variables of [The gcp preset](#the-gcp-preset) | none, the access token is static. See [The gcp preset](#the-gcp-preset) |

A `github-api` route needs only the credential:

```yaml
- name: github-api
  preset: github-api
  credential:
    secretRef: { name: brig-gh-token }
```

To limit what `gh` may do, add `request.allow.graphql`. On this route, a
GraphQL request may read pull requests and issues in one repository and
comment on them:

```yaml
- name: github-api
  preset: github-api
  credential:
    secretRef: { name: brig-gh-token }
  request:
    allow:
      graphql:
        queries: [repository]
        mutations: [addComment]
        repos: [brig-sh/brig]
```

On a route with `request.allow.graphql`, the REST API is read-only: `GET`
and `HEAD` stay open on every path the token reaches, such as `/user` and
`/search`, unless `request.allow.methods` or `request.allow.paths` narrows
them. A query can also follow an edge, such as
an issue's `parent`, into another repository. The token's scope is the limit
for both, so use a fine-grained token. See
[GraphQL requests](broker.md#graphql-requests) for what the broker checks,
which `gh` commands work, and the limits.

The reviewed `Anthropic-Beta` values are `oauth-2025-04-20`,
`claude-code-20250219`, `interleaved-thinking-2025-05-14`,
`fine-grained-tool-streaming-2025-05-14`, `context-1m-2025-08-07`,
`context-management-2025-06-27`, `advanced-tool-use-2025-11-20`,
`advisor-tool-2026-03-01`, `afk-mode-2026-01-31`,
`dangerous-tool-use-2026-09-03`, `effort-2025-11-24`,
`extended-cache-ttl-2025-04-11`, `inline-tools-2026-09-15`,
`mid-conversation-system-2026-04-07`,
`mid-conversation-tool-changes-2026-07-01`, `per-turn-control-2026-07-01`,
`prompt-caching-scope-2026-01-05` and `thinking-token-count-2026-05-13`.
They are the values Claude Code 2.1.292, 2.1.301 and 2.1.309 send. The
`claude-code` preset does not set the header. It only drops the values
outside the list.
Both Anthropic presets take `request.body`, which limits the model, the tools
and the tool calls of the answer. See
[Body rules for the Messages API](#body-rules-for-the-messages-api). On a
route with `request.body.tools`, the broker also drops
`inline-tools-2026-09-15` and `mid-conversation-tool-changes-2026-07-01`.

A value outside the list costs each session two `400` answers from the
upstream. Claude Code then retries without the features the value names. The
broker's audit line counts the dropped values as `dropped.anthropic-beta`.

Print a preset, or a policy with its presets expanded:

```bash
brig policy show --preset claude-code
brig policy show claude-only
```

`brig policy show --preset` prints the route modes of the preset under
`modes:`. Every preset lists `endpoint`.

A field that the route sets overrides the value of the preset:

- A struct, such as `credential`, merges field by field.
- `guest.env` merges name by name.
- `inject.headers.remove` is the union of both lists, so a route cannot stop
  a preset from dropping a header.
- Any other list, such as `inject.headers.set` or `services`, is replaced
  whole.

`credential.lifecycle` comes from the preset alone. Brig refuses a policy
that names it. Brig refuses a route that changes the `upstream` or the
`credential.field` of a preset with a lifecycle, such as `claude-code`.

The git rewrites of a preset follow its upstream. `github-token` with
`upstream: https://ghe.example.com` rewrites `https://ghe.example.com/` and
`git@ghe.example.com:`, and no longer the two `github.com` forms. That is
all a GitHub Enterprise host needs. To keep the `github.com` forms on a
route with another upstream, such as a mirror, write `guest.git.insteadOf`
out.

`request.allow.repos` ignores ASCII case, as GitHub does. On an upstream
that tells names apart by case, such as a mirror, a glob also covers each
name that differs from it only in case.

A policy that a Brigfile holds is limited further. See
[What a repository policy may not set](brigfile.md#what-a-repository-policy-may-not-set).

`brig policy show` leaves `credential.lifecycle` out, and names it in a
comment under `credential:`. Its output is a policy that Brig reads back:

```yaml
  routes:
  - credential:
      # lifecycle: anthropic-oauth, set by preset claude-code
      field: claudeAiOauth.accessToken
      secretRef:
        name: claude-credentials
```

### The aws preset

A route on the `aws` preset vends credentials instead of forwarding a
request. It answers the guest's AWS SDK with temporary keys, and the guest
calls AWS with them itself. [Routes that vend](broker.md#routes-that-vend)
says why, and [The aws route](security.md#the-aws-route) states what that
hands the guest.

The route's secret holds a pointer, not keys: the AWS profile on your host,
and whether the sandbox assumes a role, gets your own identity, or gets your
own identity narrowed by a scope policy.
`brig secret import` writes it. See
[An AWS profile behind a route](secrets.md#an-aws-profile-behind-a-route).

```yaml
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: aws-sandbox
spec:
  egress:
    default: deny
    allow:
      - host: "*.amazonaws.com"
  routes:
    - name: aws
      preset: aws
      credential:
        secretRef: { name: aws-creds }
```

The guest calls AWS directly, so a `default: deny` policy needs an `allow`
rule for the AWS endpoints the agent uses. A host rule does not make the
access read-only. `*.amazonaws.com` lets the guest make every call the keys
allow, writes included, and reach resources in other accounts, such as an
S3 bucket that someone else owns. The role's policy limits the calls, and
the secret's session policies, if it names any, limit them further. In
scoped mode, your own identity and the secret's scope policy limit them.

The route itself needs no `allow` rule. The guest fetches keys from
`169.254.170.2`, which Brig sends to the broker. The rest of
`169.254.0.0/16` stays refused. See [Transports](broker.md#transports).

The route takes no `upstream` and no `inject`, and Brig refuses either. The
preset's `request.allow` allows `GET` alone, and a route that sets its own
`request.allow` replaces it. The guest gets the four variables of the
preset. See
[What the guest gets](broker.md#what-the-guest-gets).

### The gcp preset

A route on the `gcp` preset forwards the requests of one sandbox to several
Google APIs with one session token. Each service has its own
`request.allow`. The broker replaces the guest's session token with a Google
access token, so the guest never holds a Google token.

The route's secret holds a pointer or an access token. A pointer names the
gcloud configuration on your host, and the service account the sandbox acts
as. For a pointer, `brig-broker` mints the token with the host's `gcloud`
and mints a new one before it expires. See
[Minted tokens](broker.md#minted-tokens). A secret that is not a pointer is
injected as it is.

Impersonate a service account whose IAM roles are what the sandbox needs:

```bash
brig secret import <profile> gcp-creds --gcloud-configuration default \
  --impersonate-service-account brig-readonly@my-project.iam.gserviceaccount.com
```

`--identity self` in place of `--impersonate-service-account` hands the
sandbox your own identity, so it can do what you can. See
[A gcloud login behind a route](secrets.md#a-gcloud-login-behind-a-route).

```yaml
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: gcp-readonly
spec:
  egress:
    default: deny
  routes:
    - name: gcp
      preset: gcp
      credential:
        secretRef: { name: gcp-creds }
      services:
        - name: storage
          request:
            allow:
              methods: [GET]
              paths: [/storage/v1/b, /storage/v1/b/*, /storage/v1/b/*/o, /storage/v1/b/*/o/*,
                      /storage/v1/b/*/storageLayout]
        - name: cloudresourcemanager
          request:
            allow:
              methods: [GET]
              paths: [/v1/projects/*, /v3/projects/*]
        - name: compute
          request:
            allow:
              methods: [GET]
              paths: [/compute/v1/projects/*/zones/*/instances, /compute/v1/projects/*/aggregated/instances]
        - name: logging
          request:
            allow:
              methods: [POST]
              paths: [/v2/entries:list]
        - name: iam
          request:
            allow:
              methods: [GET]
              paths: [/v1/projects/*/serviceAccounts, /v1/roles/*]
```

A service is one of these. A name outside the table is refused when the
policy loads, and so is a `gcp` route with no service, a service listed
twice, an `upstream`, and a `request.allow` on the route.

| `name` | Upstream | gcloud endpoint override ends in |
| --- | --- | --- |
| `storage` | `https://storage.googleapis.com` | `/storage/v1/` |
| `cloudresourcemanager` | `https://cloudresourcemanager.googleapis.com` | `/` |
| `compute` | `https://compute.googleapis.com` | `/compute/v1/` |
| `logging` | `https://logging.googleapis.com` | `/` |
| `iam` | `https://iam.googleapis.com` | `/` |

The guest reaches a service at
`https://brig.internal/<sandbox>/r/gcp/<service>/<rest>`. Brig matches the
service's `request.allow` against `<rest>`. A service with no `request`
allows every request to it. For `storage` that includes the XML API,
`/storage/<bucket>/<object>`, so give each service `paths`. A service that
the list does not name gets a 403. The broker refuses a method override
(`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`,
`$httpMethod`, `httpMethod`) and a batch request, `/batch` under a service.
[The gcp route](security.md#the-gcp-route) says why, and
[Errors](broker.md#errors) lists the audit checks.

`request.allow` matches methods and paths, and `*` also matches a `:verb`
suffix. A service that allows `POST` has to list paths that name their verb
exactly, such as `/v2/entries:list`. `methods: [GET, POST]` with
`/v1/projects/*` also allows `POST /v1/projects/x:setIamPolicy`; give `POST`
its own [rule](#rules) instead. See
[The gcp route](security.md#the-gcp-route).

Brig refuses a second route with `services` across the policies bound to a
run.

The guest gets `BRIG_GCP_URL`, `BRIG_GCP_TOKEN`, one
`CLOUDSDK_API_ENDPOINT_OVERRIDES_<SERVICE>` for each service,
`CLOUDSDK_AUTH_ACCESS_TOKEN_FILE`, and, on the `brig.internal` transport,
`CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE`. Brig refuses a `guest.env` entry on any
bound route that names one of these, or any other
`CLOUDSDK_API_ENDPOINT_OVERRIDES_` variable. gcloud reads its access token
from a file, not from a variable. Brig writes the session token to
`/brig/gcp/token`, owned by the guest user (root when the guest has no
account of that name) and mode `0600`, and sets
`CLOUDSDK_AUTH_ACCESS_TOKEN_FILE` to that path, so gcloud in the guest works
with no setup. Tools that read the token themselves still get
`BRIG_GCP_TOKEN`. A run whose profile or `BRIG_FORWARD_ENV` sets
`CLOUDSDK_AUTH_ACCESS_TOKEN_FILE` is refused, as below.

A run is refused when the profile or `BRIG_FORWARD_ENV` hands the guest a
variable that picks another Google identity, such as
`GOOGLE_APPLICATION_CREDENTIALS` or `CLOUDSDK_CONFIG`, or when the guest
home or the profile puts a gcloud login, or a configuration that points
gcloud at one, under `~/.config/gcloud`, or the profile moves `HOME`. Bind the route with `egress: default: deny`, and no
`allow` for Google's hosts, so that a guest that logs in to gcloud itself
reaches Google only through the broker. See [The gcp route](security.md#the-gcp-route).

The secret can also be a static access token, which is quicker to try.
It is your own identity, and it expires in about an hour, after which you
store a new one:

```bash
gcloud auth print-access-token | brig secret create gcp-creds
```

The JSON API of `storage` sends an object name as one segment, with its
slashes escaped: `dir/file` is `o/dir%2Ffile`. `request.allow` matches the
name that way, so `*` matches the whole name, slashes included, and a
prefix ends in `%2F`. Write it in upper case: the broker matches `%2f` from
the guest as `%2F`, so a rule with `%2f` matches nothing.

An existing rule that ends in `o/*` now also covers nested names, such as
`secrets%2Fkey`, which the broker refused before. To keep such a rule to a
prefix, end it in `o/<prefix>%2F*`.

```yaml
paths:
  - /storage/v1/b/my-bucket/o/*                     # every object
  - /download/storage/v1/b/my-bucket/o/reports%2F*  # downloads under reports/
```

A prefix limits only the requests whose path names the object. An upload
names it in the query or the body (`/upload/storage/v1/b/<bucket>/o?name=`),
a compose (`o/<object>/compose`) names its sources in the body, and a
listing (`/storage/v1/b/<bucket>/o`) returns every name in the bucket. A
rule that allows any of them covers every object in the bucket.

`gcloud storage` reads a bucket's `/storage/v1/b/<bucket>/storageLayout`
before it reads an object, and fails with a 404 when the list does not
allow it.

gcloud sends a download and an upload to `brig.internal` without the route
prefix. It downloads from the path of the object's `mediaLink`, starts an
upload at a path of its own, and sends each part of a resumable upload to
the path the upload's `Location` names, each time on the host of the
endpoint override. The broker serves these paths on bare `brig.internal`,
for the sandbox whose divert socket the request arrived on, or, on the
[address listener](broker.md#the-address-listener), for the sandbox that
registered the request's IP, on its route with `services`, and with that
route's session token:

| Method | Path that gcloud sends | Matched as |
| --- | --- | --- |
| `GET`, `HEAD` | `/download/storage/v1/…` | `storage` `/download/storage/v1/…` |
| `POST`, `PUT` | `/upload/storage/v1/…` | `storage` `/upload/storage/v1/…` |
| `POST`, `PUT` | `/resumable/upload/storage/v1/…` | `storage` `/resumable/upload/storage/v1/…` |

Each is checked as the same path with the prefix, under the `storage`
service's `request.allow`. Any other path without the prefix, or another
method on one of these, is a 404, as before.

`gcloud storage cat` and `gcloud storage cp` download with this list:

```yaml
- name: storage
  request:
    allow:
      methods: [GET]
      paths: [/storage/v1/b/my-bucket/storageLayout,
              /storage/v1/b/my-bucket/o/*,
              /download/storage/v1/b/my-bucket/o/*]
```

To let `gcloud storage cp` upload too, add the listing, and give `POST`
and `PUT` the upload paths alone in their own [rule](#rules):

```yaml
- name: storage
  request:
    allow:
      rules:
        - methods: [GET]
          paths: [/storage/v1/b/my-bucket/storageLayout,
                  /storage/v1/b/my-bucket/o, /storage/v1/b/my-bucket/o/*,
                  /download/storage/v1/b/my-bucket/o/*]
        - methods: [POST, PUT]
          paths: [/upload/storage/v1/b/my-bucket/o,
                  /resumable/upload/storage/v1/b/my-bucket/o]
```

This refuses `PUT` on `/storage/v1/b/my-bucket/o/*`, the object update,
which can change an object's ACL, and on `/storage/v1/b/my-bucket`, the
bucket update. One `methods: [GET, POST, PUT]` list with the same paths
would allow the object update. Do not list the bucket's own path,
`/storage/v1/b/my-bucket`, beside `PUT`: there it allows the bucket
update, which can change the bucket's ACLs, lifecycle rules and retention.
`gcloud storage cp` does not need it. It reads the bucket only before it
retries a resumable upload, and before a parallel composite upload, and
goes on without it after a 403.

The upload rule doesn't stop an upload from setting the new object's ACL,
either with the `predefinedAcl` query parameter or with an `acl` field in a
multipart request body. It also doesn't stop an upload from replacing an
existing object that has the same name. To block ACL changes, enable
uniform bucket-level access on the bucket. To block replacements, grant
the credential `storage.objects.create` without `storage.objects.delete`.

The broker takes an escaped slash only in an object name of the JSON API,
and refuses a name with a `.`, `..` or empty piece, such as `a/../b` or
`a//b`. A name that ends in `/`, such as a folder placeholder `dir%2F`, is
a name. The preset serves HTTP/1.1 REST APIs only, so a gRPC client, such
as Pub/Sub or Firestore, does not work through it.
[The gcp route](security.md#the-gcp-route) lists what Brig does not yet do
for this route.

### Several policies with routes

Every route of every policy bound to a run applies to that run. Brig
refuses four clashes between routes:

- Two routes with one name.
- Two routes that set one `guest.env` name. The gcloud variables that Brig
  writes for a route with `services` count as names of that route. See
  [The gcp preset](#the-gcp-preset).
- Two routes that rewrite one `guest.git.insteadOf` prefix.
- Two routes with `services`.

`brig policy check` refuses each of them:

```console
$ brig policy check claude-code
claude-only
  route anthropic  preset claude-code  mode endpoint
claude-api-key
  route anthropic  preset anthropic-api-key  mode endpoint
brig: the policies bound to claude-code cannot apply together: route anthropic is declared by both claude-only and claude-api-key; a route name is unique across the policies bound to a run
```

### What check prints for routes

`check` prints each route under the policy that declares it, with its preset
and its mode. When any route applies, it ends with the posture that the run
would get. The route rows and the `posture:` line go to stderr, so stdout
stays one policy name per line. With two policies attached to one profile:

```bash
brig policy attach claude-only claude-code
brig policy attach github-brig-sh claude-code
```

Each route gets a row per run path under it, with the answer of the
[route mode table](runtimes.md#route-mode-answers) and the transport where
its mode is served:

```console
$ brig policy check claude-code
claude-only
  route anthropic  preset claude-code  mode endpoint
    hull on hvi  enforced: hull's gateway answers brig.internal with its own address and diverts port 443 of it to the broker, which serves it with TLS under the brig CA; transport: brig.internal
    hull on vz  cannot enforce: vz takes its network from vmnet, and brig routes brig.internal at the user-mode network gateway that only the hvi backend uses
    ...
github-brig-sh
  route github  preset github-token  mode endpoint
    ...
posture: isolated
note: enforced on the hvi backend and on Linux with nerdctl or hull, which give the sandbox a network of its own; a run on any other backend is refused rather than left unenforced
```

A run with a route needs the `isolated` posture. The `posture:` line is that
plan.

A route with `request.allow` has a row for its rules: `allow` with its
`methods`, `paths` and `repos`, `allow rule` for each of its `rules`, and
`allow graphql` with its `queries`,
`mutations` and `repos`. A GraphQL list that is left out allows nothing and
prints as `(none)`. A route with `services` has a row for each service with
rules:

```console
  route github-api  preset github-api  mode host
    allow graphql  queries repository  mutations addComment  repos brig-sh/brig
```

A route with `credential.grant` has a `credential` row that names no secret.
See [Granted credentials](#granted-credentials).

A route with `inject.tls` has a `tls` row that names the secrets the route
uses:

```console
$ brig policy check inventory-mtls
inventory-mtls
  route inventory  preset (none)  mode endpoint
    tls  clientCertificate inventory-client  ca example-root-ca
    ...
```

`check` then asks the runtime and hypervisor the run would use. Where the
run would refuse a route, `check` exits non-zero with the reason on stderr,
and plans no posture. On a hull that is too old to serve routes:

```
brig: policy claude-only (route anthropic) declares a route in mode endpoint, and brig refuses the run before boot: a policy applies to this sandbox, and hull on hvi cannot enforce the route mode endpoint: `network-gateway` of /opt/homebrew/bin/hull has no --divert. Upgrade hull, or detach the policy. brig will not boot a sandbox under a policy nothing enforces
```

`brig plan` and `brig run` report the same refusal.

## MCP servers

`spec.mcp` lists remote MCP servers that the agent in the guest can call.
The credential of a server stays on the host. The broker stands in front of
the server: it adds the credential, lets only the tools you name run, and
audits each call. The guest reaches a server at
`https://brig.internal/<sandbox-id>/mcp/<name>` with a token of its own.
Only the `claude-code` profile takes MCP servers, and Brig refuses a run of
any other profile whose policies declare one. A run with an MCP server
needs `brig.internal`, so it runs where a route in mode `endpoint` does, and
is isolated as a run with a route is. On hull on Linux that is the `hvi`
monitor: Brig refuses the run before boot on another. `brig policy check`
refuses the same runs, with the same words, before a run is tried.

In Brig Enterprise, the organization of an enrolled host can add one MCP
server to your runs through the host lease: the `nofire` preset, with the
tools the lease lists. A server from a lease differs from one of yours in
three ways. It names no secret, because its credential is your `brig login`.
It takes the place of a `nofire` server of your own, and leaves your other
servers and your routes as they are. A run of another profile starts without
it, where a server of your own refuses that run. See
[What Brig takes from a lease policy](cli-enterprise.md#what-brig-takes-from-a-lease-policy)
and, for what it means for your credentials,
[The host lease](security.md#the-host-lease).

```yaml
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: nofire
spec:
  mcp:
    - name: nofire
      preset: nofire
      credential:
        secretRef: { name: nofire-mcp }
      tools:
        allow:
          - nofire_search_entities
          - nofire_get_entity_dependencies
          - nofire_get_entity_changes
          - nofire_get_entity_metrics
          - nofire_assess_deployment_risk
          - nofire_analyze_blast_radius
          - nofire_find_related_incidents
          - nofire_get_cluster_summary
          - nofire_get_recent_deploys
```

Store the token first, with `brig secret create nofire-mcp`. See
[Secrets](secrets.md). The `nofire` preset points at the NOFire AI MCP
server. Brig Enterprise can use your `brig login` in place of the secret:
see [The nofire MCP server](cli-enterprise.md#the-nofire-mcp-server). The [NOFire AI documentation](https://docs.nofire.ai/mcp/getting-started) lists
its tools, all read-only. The example names all nine. Name only the ones
the agent needs.

### The nofire preset

The `nofire` preset sends the server two things from the host: the
credential, as `Authorization: Bearer {value}`, and the name of the sandbox
that makes the call, as `Brig-Sandbox`, such as `Brig-Sandbox: brig-7f3a`.
The name is the one in the `SANDBOX` column of `brig ls`. It lets NOFire AI
tell which sandbox made each call. No other server gets `Brig-Sandbox`, and
no policy field turns it on: the preset fixes it, as it fixes the url. The
broker never forwards a `Brig-Sandbox` that the guest sends. The name is one
the host states, not proof. See [MCP servers](security.md#mcp-servers).

### MCP server fields

| field | required | what it is |
| --- | --- | --- |
| `name` | yes | The name of the server. It is the last segment of the guest's URL, and unique across the policies bound to a run. `brig-memory` is reserved |
| `preset` | no | `nofire`. Sets `transport`, `url` and `inject`. The preset fixes where the credential goes, so a server with a `preset` may not set `url` or `inject`. The `nofire` preset also sends the sandbox's name in a `Brig-Sandbox` header. See [The nofire preset](#the-nofire-preset) |
| `transport` | with no preset | `http`, the only value. `stdio` is refused |
| `url` | with no preset | The upstream, `https://`, with no userinfo and no query string, as the upstream of a route |
| `credential.secretRef.name` | with a preset, unless the build supplies the credential or the server sets `credential.grant`, or when `inject` uses `{value}` | The secret in your store that the broker sends. The whole secret: `credential.field` is refused, and so is a secret that is a JSON document, as on a route without `credential.field`, since it would send every token in it. Brig refuses a header that holds `{value}` when the server names no credential |
| `credential.grant` | no | `required`, the only value: the credential is placed with the broker while the sandbox runs, and no secret is named or read. It is refused beside `secretRef`. A server that sets it never takes a credential the build supplies. See [Granted credentials](#granted-credentials) |
| `inject.headers` | with no preset | The headers to set, with `{value}` standing for the secret, as for a [route](#route-fields). `inject.headers` is the only part of `inject` an MCP server accepts |
| `tools.allow` | yes | The tools the agent may call, at least one. A preset never sets it. `"*"` allows every tool and is the only wildcard |

`"*"` allows a tool the server adds after you wrote the policy.
`brig policy check` warns for it, and `brig plan` says "all tools (*)".
List the tools instead.

### What the broker forwards

| Request | What the broker does |
| --- | --- |
| `initialize` | Forwards it, after removing `sampling`, `elicitation` and `roots` from the client capabilities |
| `ping`, `notifications/*` | Forwards them |
| `tools/list` | Forwards it, and cuts the answer down to the allowed tools, on every page |
| `tools/call` | Forwards a call of an allowed tool. Any other tool gets a JSON-RPC error, and the request never reaches the server |
| any other method, such as `resources/read` or `prompts/get` | Refuses it with `-32601` |
| a batch | Refuses it whole with `-32600` |

`POST` and `DELETE` go to the server. `GET` gets 405, so the server has no
stream of its own to the agent. The broker also drops a request that the
server sends the agent, such as sampling, inside a response. It asks the
server for an uncompressed response and refuses a compressed one with 502,
because it cannot filter one. A request is at most 1 MiB. A sandbox has at
most 8 MCP calls in flight, and a call ends after 10 minutes.

Brig writes the servers into `/brig/mcp/mcp.json`, and starts `claude` with `--mcp-config` for it. The file holds
no token: it names `BRIG_MCP_TOKEN`, which Claude Code expands when it reads
the file. The token reaches the guest in the environment of the exec, never
in argv, and it opens the MCP servers of that sandbox and nothing else. A
route refuses it. See [the broker](broker.md#mcp-servers) and
[MCP servers](security.md#mcp-servers).

A profile that binds the secret an MCP server's credential names, as an
`env` or `files` binding, does not hand it to the guest. Brig drops the
binding and never reads the secret for it, because a copy in the guest
could reach the server around the tool allowlist.

### In a repository

A policy that a [Brigfile](brigfile.md) supplies may declare an MCP server
only through a preset, and may not set `url` or `inject`. A repository can
attach NOFire AI, and your token goes only to the preset's address. It may
still name any secret in your store, so `brig plan` and the approval show
the secret name of each server, and a change to a server asks again. A
policy in your own policy directory has no such limit.

### What check and plan print for MCP servers

`check` prints each server under its policy, with its upstream, the name of
the secret it sends there, and its tools:

```console
$ brig policy check claude-code
nofire
  mcp nofire  https://mcp.nofire.ai/mcp  secret nofire-mcp  tools: nofire_search_entities, nofire_get_entity_dependencies
```

`brig plan` has one row for each server in its `BROKER` rows, in the form
`mcp nofire to https://mcp.nofire.ai/mcp with your secret nofire-mcp, tools
nofire_search_entities, from nofire`. It prints the name of the secret and
never its value. A server with `credential.grant` prints `credential granted
at run time` in place of the secret in both. See
[Granted credentials](#granted-credentials).

### Schema for editors

`brig policy create` writes a `# yaml-language-server: $schema=` line as the
first line of the file. It points at
`api/policy/v1alpha1/policy.schema.json`, a JSON Schema (draft 2020-12) for
the whole document, which an editor with the YAML language server uses to
complete `spec.mcp` and flag a wrong key. `egress` and `routes` are typed
loosely. The schema is help for the editor: `brig policy check` and the run
apply the rules above, and they win if the two differ.

## Naming a policy

A policy name follows the same character rule as a profile name: lowercase
letters, digits, dot, dash and underscore, starting with a letter or digit.

One rule applies only to policies. Unquoted YAML reads a bare word such as
`no`, `true` or `123` as a boolean or a number, so a policy named `no` gets
the name `false`. `brig policy create` refuses such a name:

```console
$ brig policy create no
brig: name "no" reads as false when written unquoted in YAML, not as itself; pick a different name
```

## Commands

| verb | what it does |
| --- | --- |
| `brig policy ls` | every policy that parses, by name and description, and, for one bound to anything, what binds it |
| `brig policy create <name> [--force]` | write a starter document, then open it: `$VISUAL`, then `$EDITOR`, then `vi`. With a pipe or a file on stdin, write that document instead. Brig refuses it, and writes nothing, if it is empty, does not parse or validate, or names another policy in `metadata.name` |
| `brig policy edit <name> [--force]` | open an existing one, and only replace it if the save still parses and validates. Refuses a rename that orphans anything bound to it, inline or attached, unless `--force` |
| `brig policy show <name> [--json]` | print the parsed document, with each route's preset expanded |
| `brig policy show --preset <preset> [--json]` | print the route that a preset expands to. See [Presets](#presets) |
| `brig policy rm <name> [--force]` | delete it. Refuses one that is bound to anything, inline or attached, unless `--force` |
| `brig policy attach <policy> <profile> [-n NAME]` | bind it to every run of a profile, or, with `-n`, to one session by name instead |
| `brig policy detach <policy> <profile> [-n NAME]` | reverse an attach |
| `brig policy check <profile> [-n NAME]` | list what is effectively bound to a run of the profile (or `-n` session) with its routes, and report whether Brig can enforce anything against it at all |
| `brig policy render-cilium <file> [--name N] [--namespace NS] [--selector k=v] [--pod-identity] [--cluster] [--broker-address ADDR] [--dns-search DOMAIN] [--cluster-cidr CIDR]` | print the `spec.egress` section of a policy file as a CiliumNetworkPolicy. See [render-cilium](#render-cilium) |

Complete command lines for all nine:

```bash
brig policy ls
brig policy create locked-down
brig policy edit locked-down
brig policy show locked-down --json
brig policy show --preset claude-code
brig policy attach locked-down claude-code
brig policy detach locked-down claude-code
brig policy check claude-code
brig policy rm locked-down --force
brig policy render-cilium locked-down.yaml --name locked-down
```

A policy is bound in one of three ways: an inline entry in the `policy:`
list of a profile, an attach to a profile, or an attach to one session.

A target of a repository's [Brigfile](brigfile.md#which-policies-apply) can
also name policies. Brig reads those from the repository, not from your
policy directory.

### ls

`brig policy ls` prints what binds a policy under the policy. A session
binding shows as `<profile> -n <session>`:

```console
$ brig policy ls
locked-down     only Anthropic's API and one internal range
                bound to: claude-code, claude-code -n refactor
```

### create

| Case | Result |
| --- | --- |
| A file is already at the target path | Refused, unless you pass `--force` |
| A different file already declares the name | Refused, with or without `--force`. Otherwise two files declare the same name |

### attach and detach

`attach` and `detach` write to `attachments.yaml` in the policy directory.
They do not change the policy or the profile.

`attach` refuses, and writes nothing, in three cases:

- The policy or the profile does not exist.
- The profile is `kind: shell` or `kind: gui`, which has no agent to hook an
  egress rule into.
- The profile already declares the policy inline in its `policy:` list.

```console
$ brig policy attach locked-down claude-code
attached locked-down to claude-code
note: enforced on the hvi backend and on Linux with nerdctl or hull, which give the sandbox a network of its own; a run on any other backend is refused rather than left unenforced
$ brig policy attach locked-down claude-code -n refactor
attached locked-down to claude-code -n refactor
note: enforced on the hvi backend and on Linux with nerdctl or hull, which give the sandbox a network of its own; a run on any other backend is refused rather than left unenforced
$ brig policy attach locked-down ubuntu
brig: cannot attach locked-down to ubuntu: ubuntu is kind: shell, which has no agent to hook an egress rule into. Nothing was written
```

`attach` and `check` print the `note:` line on stderr. "Attached", or a
policy name from `check`, does not mean that a rule is in force.

`detach` reverses `attach`:

```console
$ brig policy detach locked-down claude-code -n refactor
detached locked-down from claude-code -n refactor
```

`detach` refuses a policy that the profile declares inline. To remove that
binding, edit the `policy:` list of the profile. A `-n` detach is
unaffected, because an inline entry and a session attach are separate
bindings.

### check

`check` lists every policy that applies to one profile or, with `-n`, to one
of its sessions. It covers inline, profile-level and session-level bindings.
It also runs the same refusal as `attach`. On Linux with hull or nerdctl, or on
macOS on `hvi`, the default backend:

```console
$ brig policy check claude-code
locked-down
note: enforced on the hvi backend and on Linux with nerdctl or hull, which give the sandbox a network of its own; a run on any other backend is refused rather than left unenforced
$ brig policy check ubuntu
no policy applies to ubuntu
brig: cannot enforce any policy on ubuntu: ubuntu is kind: shell, which has no agent to hook an egress rule into
```

`check` does five checks:

1. Is the profile `kind: shell` or `kind: gui`? Such a profile can never
   enforce a policy.
2. Does every bound name still resolve to a policy that loaded?
3. Can the routes of the bound policies apply together? See
   [Several policies with routes](#several-policies-with-routes).
4. Does the merged egress refuse the upstream of every passthrough route?
   See [Passthrough routes](#passthrough-routes).
5. Can a run of the profile on this host enforce the egress rules? Where it
   cannot, on `vz`, `qemu` or docker, `check` refuses them
   with exit status `7`, as the run does. An offline run passes, and with no
   runtime on the host this check is skipped.

For a policy with routes, `check` also prints the routes and the posture.
See [What check prints for routes](#what-check-prints-for-routes).

`check` reads which run paths enforce the rules, and not the probes a boot
runs. So a run that `check` passes can still be refused: on `hvi`, when the
runtime is too old to enforce the rules, and on Linux, when Brig cannot check
that the host enforces them. See
[Where a policy is enforced, and where it is not](#where-a-policy-is-enforced-and-where-it-is-not).

`--force` on `rm`, or on a rename, can leave a binding that points at a name
no policy loads under:

```console
$ brig policy rm locked-down --force
removed /home/you/.config/brig/policies/locked-down.yaml
$ brig policy check claude-code
locked-down (not loaded)
brig: claude-code is bound to locked-down, which no policy loads under -- nothing can enforce what did not load
```

"Not loaded" means that no file declares that name, or that the file that
declares it did not parse. In the second case, Brig names the file and its
parse error on stderr.

### rm

`rm` refuses a policy that is bound to anything, unless you pass `--force`.
With `--force`, Brig removes the file, and each binding to it then points at
nothing:

```console
$ brig policy rm locked-down
brig: locked-down is bound to claude-code. Detach it first, or pass --force to remove it anyway
$ brig policy rm locked-down --force
removed /home/you/.config/brig/policies/locked-down.yaml
```

The message names the fix for each binding:

| Binding | Message |
| --- | --- |
| an attach | "Detach it" |
| an inline entry | "Edit the profile's policy: list" |
| both | both fixes |

### edit

`edit` opens a scratch copy, and replaces the original only if that copy
still parses and validates. A crash or a full disk cannot leave the real
file half written:

```console
$ brig policy edit locked-down
brig: not saved, /home/you/.config/brig/policies/locked-down.yaml is unchanged: cidr "10.0.0/8" is not a valid CIDR: netip.ParsePrefix("10.0.0/8"): ParseAddr("10.0.0"): IPv4 address too short
your edit is still at /tmp/brig-policy-edit-2427992151.yaml
```

If the old name is bound to anything, `edit` refuses a rename (a change of
`name:`) the same way, because the binding would point at a name that
nothing declares:

```console
$ brig policy edit locked-down
brig: not saved, /home/you/.config/brig/policies/locked-down.yaml is unchanged: renaming locked-down to totally-new would leave claude-code pointing at a name nothing declares. Detach it first, or pass --force to rename it anyway
your edit is still at /tmp/brig-policy-edit-2427992151.yaml
```

### render-cilium

A cluster that runs Brig's broker enforces egress at the CNI, not in Brig.
`brig policy render-cilium` turns the `spec.egress` section of a policy file
into a CiliumNetworkPolicy and prints it on stdout. It reads the path you
give it, so the policy does not have to be installed.

```bash
brig policy render-cilium deny-default.yaml --namespace agents --selector app=claude
```

The object name defaults to `metadata.name`, and it must be a valid
Kubernetes name. `--name` replaces it. `--namespace` must be a valid
namespace name. `--selector` is repeatable and sets the pod labels the policy
applies to. With none, it applies to every pod in the namespace.
`--pod-identity` adds a rule to the EKS Pod Identity agent at
`169.254.170.23/32` and `fd00:ec2::23/128` on port 80. `--cluster` adds a
rule to the cluster entity, every pod and node of the cluster on every port.
A brig policy's egress names the hosts a sandbox reaches outside. A pod on a
cluster also talks to the services beside it, a database or a queue, which
the policy does not name. Without the flag a deny default cuts those off.
`--broker-address` takes the node broker's address, when it is not
`169.254.171.1`. A range is refused, because the rule would open port 443 to
all of it. `--dns-search` is repeatable and adds a search domain of
the pod's resolver, as described below. `--cluster-cidr` is repeatable and
names a range the cluster's pods and nodes take their addresses from, as
described below. A flag value Kubernetes or Cilium would not take is refused
as a usage error, before anything is printed: a `--name` that is not an
object name, a `--selector` label Kubernetes would refuse, or the same
`--selector` key given twice, also as `app` and `k8s:app`. A passthrough
route that the policy's egress reaches is refused as a run refuses it,
since the pod would send its own key straight to the upstream, and so is
one whose upstream is inside the cluster under `--cluster`: an address, a
name under `cluster.local` or a `--dns-search` domain, or a short name the
pod's resolver completes to a Service, such as `llm-gateway` or
`llm-gateway.ai.svc`. A `--broker-address` of the EC2 metadata service is
refused.

The mapping:

| policy | CiliumNetworkPolicy |
| --- | --- |
| `default: deny` | `enableDefaultDeny: {egress: true}` and the allow rules |
| `default: allow` | `enableDefaultDeny: {egress: false}` and the deny rules only. Cilium then allows everything else |
| allow `host` | `toFQDNs` with `matchName`, or `matchPattern` for a glob. Cilium's `*` does not cross a dot, so a leading `*.` becomes `**.` and then `*.`, `*.*.` and so on, up to five labels. See below |
| allow `cidr` | `toCIDR`, masked. An IPv4-mapped CIDR such as `::ffff:10.0.0.0/104` is written as the IPv4 CIDR it names, `10.0.0.0/8`, as brig's enforcer reads it. Allow CIDRs that cover every `--cluster-cidr` range, in each family the cluster has, also open the cluster entity. On a dual-stack cluster, an allow of one family's ranges leaves it closed, because the entity would open the other family too, and stderr says so. See below |
| deny `cidr` | `egressDeny` with `toCIDR`, written the same way. One that covers every `--cluster-cidr` range also denies every pod and node. See below. With `spec.routes` or `spec.mcp`, one that covers the broker's address, such as `169.254.0.0/16`, is written as `toCIDRSet` with the broker in `except`: brig reaches the broker before it reads the deny, and Cilium applies a deny before any allow. A deny of the broker's address alone is refused |
| deny `host` | refused, because `egressDeny` has no `toFQDNs`. Under a deny default, a host that no allow host reaches is dropped, because it is already denied, and stderr names it. See below. It is refused when the policy has any allow `cidr`, because the renderer cannot tell whether the CIDR contains the host. It is refused under `--cluster`, because the cluster rule lets through any pod or node the host may name, such as one under `*.svc.cluster.local` |
| `spec.routes`, `spec.mcp` | a rule to the broker's address (`169.254.171.1/32`, or `--broker-address`) on port 443, where the node broker serves `brig.internal`. A CIDR rule, not the `host` entity: the address has link scope on the node and Cilium does not count it as the host |
| every policy | `egressDeny` of `169.254.0.0/16`, `fd00:ec2::/64` and `fe80::/10`. The first holds the cloud metadata service and the EKS Pod Identity agent, the second their IPv6 addresses and the VPC resolver's, the third IPv6 link-local. Brig refuses all three with or without a policy, and without the deny a pod under an allow default reads the node's credentials from `169.254.169.254`. The broker's address is cut out with `spec.routes` or `spec.mcp`, and the Pod Identity agent's with `--pod-identity`, on their one port: a second deny keeps their other ports closed |

Cilium matches a pod or a node of the cluster by its identity, and applies
no CIDR rule to its address. A `toCIDR` rule alone neither denies nor opens
them, where brig's enforcer would. So the renderer needs the cluster's own
ranges, given with `--cluster-cidr`: on EKS with ENI addressing, the VPC's
CIDR; elsewhere, the pod and node CIDRs. Name the ranges of pods and nodes,
not the service range. Cilium sends a service address to a pod before the
policy applies.

| `cidr` and the cluster's ranges | deny | allow, under a deny default |
| --- | --- | --- |
| outside them | `toCIDR` | `toCIDR` |
| covers all of them | `toCIDR`, and a deny of every pod in every namespace, of kube-dns on every port but 53, and of the `host`, `remote-node`, `kube-apiserver`, `health`, `init`, `ingress` and `unmanaged` entities | `toCIDR`, and a rule to the `cluster` entity |
| covers part of them | refused: Cilium cannot tell those pods and nodes from the others by address | `toCIDR`. The pods and nodes in it stay closed, and stderr says so |
| private, with no `--cluster-cidr` | refused under an allow default or `--cluster`, where the pod reaches the cluster. Rendered as `toCIDR` under a deny default without `--cluster` | `toCIDR`, with a warning on stderr |
| IPv6, and `--cluster-cidr` names no IPv6 range | refused under an allow default, under `--cluster`, or when an allow `cidr` opens the cluster entity: the pods and nodes of an IPv6 cluster have global addresses | `toCIDR` |
| private, outside the given ranges | `toCIDR`, with a warning on stderr where the pod reaches the cluster: if the cluster uses the range, add it to `--cluster-cidr` | `toCIDR` |

Name every range the cluster's pods and nodes use, in both families: a
secondary pod range, and the IPv6 range of a dual-stack cluster. A CIDR is
read against the ranges of its own family. A range left out is not denied.
On a cluster with no IPv6, a policy's IPv6 deny reaches no pod, so render a
policy without it.

kube-dns stays reachable on port 53 under a deny of the cluster, because the
DNS rule sends every lookup there. The private ranges are `10.0.0.0/8`,
`172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10` and `fc00::/7`. For
example, on a cluster in the VPC `10.2.0.0/16`:

```bash
brig policy render-cilium lan.yaml --cluster-cidr 10.2.0.0/16
```

A policy with `default: allow` and a deny of `10.0.0.0/8` then blocks every
pod, node and the API server, as brig does, and still reaches the world.
Without the flag it is refused.

A dropped deny host stays denied only while no other CiliumNetworkPolicy
that selects the same pods allows it. Cilium joins the allow rules of every
policy that selects a pod, and a denial here is only the absence of an allow
rule. brig applies `deny` over `allow` across every bound policy, and it
refuses every name on an address it denies for one name. Neither holds once
the objects are applied side by side. Render one object for the policies
bound to a set of pods, or keep the deny host out of the others' allows.

The same holds within one object. A deny host that shares an address with
an allow host, as two names on one CDN do, is refused by brig on that
address, and Cilium lets the address through for the allow host. stderr
says so for each dropped deny host.

The first rule is always a DNS rule to kube-dns. Cilium's DNS proxy is what
makes `toFQDNs` work. Under an allow default the rule answers every lookup.
Under a deny default it answers only the allow hosts, `brig.internal` when
the policy has routes or MCP servers, `*.brig.internal` for the routes in
mode `host`, and the names under the resolver's search domains.
The proxy refuses any other lookup, so a sandbox cannot carry data out in
the names it looks up, as in `<data>.attacker.example`. Brig's own resolver
refuses those names too.

A pod's resolver, with the usual `ndots:5`, looks a name up under each search
domain before it looks it up as written. glibc moves on to the next name when
the proxy refuses one. musl does not: it waits for another answer until it
times out, and the lookup fails. So the DNS rule answers every name under
`cluster.local`, which kube-dns serves itself. Pass any other search domain
in the pod's `/etc/resolv.conf` with `--dns-search`. On EKS that is the
node's domain, such as `us-east-2.compute.internal`. Without it, a name the
policy allows does not resolve in an image built on musl, such as Alpine.

The rule to the `cluster` entity under `--cluster` also reaches kube-dns, on
every port. On Cilium 1.17.3 the DNS rule still applies to that traffic: a
lookup of a name the policy does not allow is refused, through the kube-dns
service or straight to a kube-dns pod, over UDP and TCP.

The DNS rule reaches kube-dns, the pods labeled `k8s-app: kube-dns` in
`kube-system`. A cluster that runs NodeLocal DNSCache sends lookups to the
cache on the node instead, and the rule does not reach it, so no allow host
resolves. The cache usually listens on `169.254.20.10`, which the object
denies with the rest of `169.254.0.0/16` under either default, so on such
a cluster no lookup is answered until the object is edited to take that
address out of the deny and add a rule for the cache.

Two things brig's enforcer refuses are left to the policy here. Brig
refuses all IPv6, and the object denies only the IPv6 ranges above, so an
IPv6 allow `cidr`, or an allow host that resolves to IPv6, is opened on a
cluster with IPv6. Brig carries only TCP, UDP and ping, and an allow rule
here opens every protocol to its destination.

Only `*` is accepted as a wildcard in a host glob.
`?`, `[` and `\` are refused, and the error names the rule. A `*` inside a label, as in `a*.example.com`, matches within one label in Cilium, which is narrower than brig.

A leading `*.` matches names of any depth in brig. Cilium 1.17 reads `**.` as one label: under `**.amazonaws.com` alone, it lets `sts.amazonaws.com` through and drops `sts.us-east-2.amazonaws.com`. So the renderer writes `**.` for a release that spans labels with it, and one pattern for each depth from one to five labels for one that does not. A name more than five labels deep under the glob is dropped on such a release. None of the patterns matches the apex, as `*.` does not in brig.

This is the output for a deny default with a host, a glob, a CIDR and a
route:

```yaml
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: deny-default
  namespace: agents
spec:
  egress:
  - toEndpoints:
    - matchLabels:
        k8s:io.kubernetes.pod.namespace: kube-system
        k8s:k8s-app: kube-dns
    toPorts:
    - ports:
      - port: "53"
        protocol: ANY
      rules:
        dns:
        - matchName: api.anthropic.com
        - matchPattern: '**.githubusercontent.com'
        - matchPattern: '*.githubusercontent.com'
        - matchPattern: '*.*.githubusercontent.com'
        - matchPattern: '*.*.*.githubusercontent.com'
        - matchPattern: '*.*.*.*.githubusercontent.com'
        - matchPattern: '*.*.*.*.*.githubusercontent.com'
        - matchName: brig.internal
        - matchPattern: '*.brig.internal'
        - matchPattern: '**.cluster.local'
        - matchPattern: '*.cluster.local'
        - matchPattern: '*.*.cluster.local'
        - matchPattern: '*.*.*.cluster.local'
        - matchPattern: '*.*.*.*.cluster.local'
        - matchPattern: '*.*.*.*.*.cluster.local'
        - matchPattern: '*.*.*.*.*.*.cluster.local'
        - matchPattern: '*.*.*.*.*.*.*.cluster.local'
        - matchPattern: '*.*.*.*.*.*.*.*.cluster.local'
        - matchPattern: '*.*.*.*.*.*.*.*.*.cluster.local'
  - toCIDR:
    - 169.254.171.1/32
    toPorts:
    - ports:
      - port: "443"
        protocol: TCP
  - toFQDNs:
    - matchName: api.anthropic.com
  - toFQDNs:
    - matchPattern: '**.githubusercontent.com'
    - matchPattern: '*.githubusercontent.com'
    - matchPattern: '*.*.githubusercontent.com'
    - matchPattern: '*.*.*.githubusercontent.com'
    - matchPattern: '*.*.*.*.githubusercontent.com'
    - matchPattern: '*.*.*.*.*.githubusercontent.com'
  - toCIDR:
    - 10.0.0.0/8
  egressDeny:
  - toCIDRSet:
    - cidr: 169.254.0.0/16
      except:
      - 169.254.171.1/32
  - toCIDR:
    - fd00:ec2::/64
  - toCIDR:
    - fe80::/10
  - toCIDR:
    - 10.1.0.0/16
  - toCIDR:
    - 169.254.171.1/32
    toPorts:
    - ports:
      - endPort: 442
        port: "1"
        protocol: ANY
      - endPort: 65535
        port: "444"
        protocol: ANY
  enableDefaultDeny:
    egress: true
  endpointSelector:
    matchLabels:
      app: claude
```

## Bind one session

Pass `-n NAME` to bind, unbind or check one session:

| Command | With `-n NAME` |
| --- | --- |
| `policy attach` | binds one session, not every run of the profile |
| `policy detach` | unbinds one session |
| `policy check` | reports on that session, not on the profile as a whole |

For `attach`, `NAME` must already be the slug form of the name: lowercase
letters, digits, dot, dash and underscore. Brig refuses `attach -n Refactor`
and names the slug that it must become.

The slug names the sandbox and the workspace, and selects the policy. For
the slug `refactor`:

| You type | Result |
| --- | --- |
| `claude@refactor` | Accepted. A ref follows the same slug rule in the `<agent>@<label>` form |
| `claude@Refactor` | Refused. A ref can only name a session whose stored name is `refactor` |

A session opened before v0.5.0 with `brig run claude --name Refactor` <!-- retired-ok --> has the slug `refactor`.
Brig looks up the policy under that slug, so
`brig policy attach locked-down claude-code -n refactor` covers that session
too.

`brig policy check -n` reads the name the same way, so it reports what the
run gets. Unlike `attach -n`, it accepts any spelling, so you can inspect a
key that an earlier build or a hand edit left behind. Brig says that no run
reaches such a key:

```console
$ brig policy check claude-code -n "My Work"
brig: no-net is recorded under "My Work", which no run reaches
  ↳ a session named "My Work" starts "my-work"
  → to remove it:  brig policy detach no-net claude-code -n "My Work"
no-net
note: enforced on the hvi backend and on Linux with nerdctl or hull, which give the sandbox a network of its own; a run on any other backend is refused rather than left unenforced
```

One gap remains. `attach -n` refuses a name that any reserved profile ends
in, but a session is refused only a name reserved for its own agent. So
`claude@desktop` opens an ordinary session, but
`brig policy attach locked-down claude-code -n desktop` is refused because
it collides with `claude-desktop`. That session cannot have a policy of its
own.

## Worked example

Start with no policies:

```console
$ brig policy ls
no policies yet; your own live in /home/you/.config/brig/policies
brig policy create <name> writes a starter one
```

Create one. The starter opens in your editor. In this example it is already
filled in:

```console
$ brig policy create locked-down
/home/you/.config/brig/policies/locked-down.yaml created
$ brig policy ls
locked-down     only Anthropic's API and one internal range
```

Show it, as YAML or as JSON:

```console
$ brig policy show locked-down
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  description: only Anthropic's API and one internal range
  name: locked-down
spec:
  egress:
    allow:
    - host: api.anthropic.com
    - cidr: 10.0.0.0/8
    default: deny
$ brig policy show locked-down --json
{
  "apiVersion": "brig.sh/v1alpha1",
  "kind": "Policy",
  "metadata": {
    "name": "locked-down",
    "description": "only Anthropic's API and one internal range"
  },
  "spec": {
    "egress": {
      "default": "deny",
      "allow": [
        { "host": "api.anthropic.com" },
        { "cidr": "10.0.0.0/8" }
      ]
    }
  }
}
```

`show` prints the parsed document, so the field order differs from the file
that you typed. The YAML output sorts keys.

Edit it, and remove it:

```console
$ brig policy edit locked-down
/home/you/.config/brig/policies/locked-down.yaml updated
$ brig policy rm locked-down
removed /home/you/.config/brig/policies/locked-down.yaml
```

## Errors

| what Brig says | what happened |
| --- | --- |
| ``unknown policy "x". `brig policy ls` lists them`` | `show`, `edit` or `rm` on a name that is not there |
| `name "x" may use only lowercase letters, digits, dot, dash and underscore, and must start with a letter or digit` | see [Naming a policy](#naming-a-policy) |
| `name "x" reads as false when written unquoted in YAML, not as itself; pick a different name` | the name is a bare YAML boolean, null or number word. See [Naming a policy](#naming-a-policy) |
| ``<path> already exists. Edit it directly with `brig policy edit x`, or pass --force to replace it with a fresh starter`` | `create` on a name whose file is already there |
| ``policy "x" already exists, declared in <path>. Edit it directly with `brig policy edit x`, or remove that file first`` | `create` on a name a *different* file already declares. `--force` does not help here |
| `a rule needs host: or cidr:` | a rule in `allow:`/`deny:` named neither |
| `a rule takes host: or cidr:, not both …` | a rule named both |
| `cidr "x" is not a valid CIDR: …` | a typo in a `cidr:` value, such as a missing octet |
| `host "x" contains whitespace or a control character` | a `host:` value that cannot be a domain or glob under any grammar |
| `apiVersion is required, and must be "brig.sh/v1alpha1"` | a document with no `apiVersion:`, or the wrong one |
| `unknown field "Spec"` | a key that is not the exact name of a field, such as `Spec` or a lookalike letter |
| `the file holds more than one YAML document; one file is one document` | a second document after `---` |
| `route x: mode: name "…" may use only lowercase letters, …` | a route's `mode` is not a name |
| `policy x (route y) declares a route in mode m, and brig refuses the run before boot: … route mode m is not part of this build of brig. …` | `check` on a profile bound to a route in a mode this build does not serve. A run, `sh` or plan refuses it the same way, and exits `7` |
| `route x: guest.env NAME is a literal; a value is {route.url}, {session.token}, {route.region} or {route.host}, never a literal` | a `guest.env` value that is not one of the placeholders. The error leaves the value out |
| `route x: upstream "…" has a path; write the bare origin, https://host[:port]` | an `upstream` with a path, a query or a fragment, or not in canonical form |
| `route x: inject.headers.set names NAME, which inject.headers.remove drops first; …` | a header named in both `set` and `remove` |
| `route x: … names Host, which the broker sets itself` | a header list names a header that the broker owns |
| `route x: preset claude-code keeps its credential fresh (anthropic-oauth) …` | a route changes the `upstream` or `credential.field` of a preset with a lifecycle |
| `guest.git.insteadOf PREFIX is rewritten by route x of a and by route y of b; …` | two bound routes rewrite the same git prefix |
| `policy x (route y) declares a route in mode endpoint, which the guest reaches at brig.internal: …` | a run, `sh` or plan of a profile bound to a policy with routes, on hull on `vz` or `qemu`, on docker, or on a hull whose gateway takes no `--divert`. It exits `7` |
| `policy x (route y) declares a route in mode endpoint, and brig refuses the run before boot: …` | `check` on a profile bound to such a route |
| `policy x (route y) declares routes, and this run has no network (BRIG_NETWORK=none) to reach them on; …` | a run with routes and `--offline` |
| `could not register the routes of brig-x with the credential broker: …` | `brig-broker` is not installed, did not start, or refused the routes. `broker.log` in `~/.brig/host/broker` says why |
| `policy x (route y) injects a secret that brig's secret store does not hold: missing secret "s" …` | a run or `sh` of a profile bound to a route whose secret is not in the store. It exits `6`. The message names the import or create command |
| `policy x (route y) injects s, which the broker reads from brig's secret store on the host, and the store is not available: …` | the same, on a host whose store does not open, such as Linux with no Secret Service. It exits `6` |
| `… another process holds the credential broker's port, 127.0.0.1:N, so brig refuses the run. …` | another process listens on the broker's port. See [The port](broker.md#the-port) |
| `route x: inject takes headers.set or basicAuth, not both` | a route, or a route and its preset, set both |
| `route x: credential.lifecycle is set by a preset, and a policy does not name it` | a policy names `credential.lifecycle` |
| `route x: credential.grant "y" is not "required", its only value` | `credential.grant` with any other value. An MCP server says `mcp x:` in place of `route x:` |
| `route x: credential.grant cannot be set beside credential.secretRef: …` | a credential names a secret and a grant. `credential.field` and `credential.lifecycle` are refused beside a grant the same way |
| `route x: credential.grant cannot be set on preset claude-code: the preset keeps its credential fresh (anthropic-oauth) …` | a grant on a preset with a credential lifecycle |
| `route x: credential.grant cannot be set on the aws preset: …` | a grant on a route that vends keys |
| `route x: credential.grant cannot be set on a route with inject.tls: …` | a grant on a route with a client certificate or a CA. A certificate-only route says `on a route that presents only a client certificate` |
| `route x: credential.grant cannot be set on a passthrough route: …` | a grant on a route that holds no credential |
| `route x is declared by both a and b; …` | two bound policies declare a route of the same name |
| `guest.env NAME is set by route x of a and by route y of b; …` | two bound routes set the same `guest.env` name, or a route sets a gcloud variable that Brig writes for a route with `services` |
| `guest.env NAME is set by route x of a; brig writes the gcloud endpoint overrides for route y of b` | a route sets a `CLOUDSDK_API_ENDPOINT_OVERRIDES_` variable while a route with `services` is bound |
| `guest.env NAME: brig writes the gcloud endpoint overrides itself` | a `gcp` route sets a `CLOUDSDK_API_ENDPOINT_OVERRIDES_` variable in its own `guest.env` |
| `guest.env CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE: brig writes the gcloud CA variable itself` | a `gcp` route sets the gcloud CA variable in its own `guest.env` |
| `kind is required, and must be "Policy"` | a document with `kind:` and no value, or with `metadata:` or `spec:` and no `kind:` |
| ``the flat policy form, a document with no `kind:`, was removed in v0.7.0; …`` | a document with none of `kind:`, `metadata:` and `spec:`. See [The flat form](#the-flat-form) |
| `not saved, <path> is unchanged: …` | `edit`'s save did not parse or validate, or renamed a name that is bound to something, without `--force`. The real file is untouched. The error names where your edit still is |
| ``unknown profile "x". `brig agent ls` lists them`` | `attach`, `detach` or `check` naming a profile that is not there |
| `cannot attach x to y: y is kind: shell, which has no agent to hook an egress rule into. Nothing was written` | `attach` to a `kind: shell` or `kind: gui` profile |
| `cannot enforce any policy on x: x is kind: shell, which has no agent to hook an egress rule into` | `check` on a `kind: shell` or `kind: gui` profile |
| `x is bound to y, which no policy loads under -- nothing can enforce what did not load` | `check` on a profile bound to a name nothing loads under: either `--force` on `rm` or a rename left no policy behind it, or the file that declares it did not parse (named separately on stderr) |
| `x is already declared inline in y's policy: list, which binds every run already. Nothing was written` | `attach` naming a policy the profile's own `policy:` list already declares |
| `x is declared inline in y's policy: list, not attached; edit the profile directly to remove it` | `detach` naming a policy the profile's own `policy:` list declares, without `-n` |
| `x is bound to y. Detach it first, or pass --force to remove it anyway` | `rm` on a policy attached to a profile or a session (a policy declared only inline says "edit the profile's policy: list" instead) |
| `a policy applies to this sandbox, and hull on vz cannot enforce the egress policy: …` | a policy on a run path whose answer is `cannot enforce`: hull's `vz` or `qemu` backend, or docker. See [Where a policy is enforced](#where-a-policy-is-enforced-and-where-it-is-not) |
| `a policy applies to this sandbox, and whether nerdctl on <shim> enforces the egress policy is unknown: brig cannot find the network namespace of the container network: …` | rootless containerd is not running, `XDG_RUNTIME_DIR` is not set, or `nsenter` is not installed |
| `… is unknown: brig puts the sandbox's rules in place with nftables: nft is not installed` | `nft` is not installed |
| ``… is unknown: the probe `<nsenter …> /usr/sbin/nft -f -` could not install a scratch copy of the sandbox's nftables table brig_probe: …`` | nft ran in the namespace and the kernel refused the table, for instance a kernel without nftables' `inet` family (`CONFIG_NF_TABLES_INET`), which reports `Operation not supported`. `brig policy check` runs the same probe, so it refuses the run too |
| `… is unknown: brig could not start the egress resolver: …` | the resolver cannot install the table or bind the bridge address. The error quotes its log |
| `… is unknown: the sandbox's bridge is not where brig put the rules: …` | `BRIG_RUNTIME_BIN` reaches a containerd other than the rootless one Brig found. Brig removes the container |
| `a policy applies to this sandbox, and whether nerdctl on <shim> enforces the route mode endpoint is unknown: …` | a run with routes and no egress policy, whose [brig.internal routing](#routing-briginternal) Brig could not put in place. The reasons are those of the egress policy rows above |
| `<sandbox> is already running, so brig leaves its egress rules alone` | another `brig` booted the sandbox between this one's check and its boot. Run the command again |
| `a policy applies to this sandbox, and nerdctl on <shim> cannot enforce the egress policy: its rules need a network of its own, and the run asks for the shared network` | a run reached nerdctl with a policy and the `shared` posture, which a policy normally narrows to `isolated`. Run it with `--network isolated`. It exits `7` |
| `a policy applies to this sandbox, and hull on hvi cannot enforce the egress policy: the network-gateway of <bin> has no --egress-default. Upgrade the runtime, or detach the policy` | hull is too old to enforce a policy. Upgrade it |
| ``a policy applies to this sandbox, and whether hull on hvi enforces the egress policy is unknown: the probe `<bin> network-gateway --help` failed: …`` | the probe of the runtime did not run, exited non-zero, or gave no answer within 30 seconds |
| `a policy applies to this sandbox, and whether hull on krun enforces the egress policy is unknown: brig holds no answer for this run path. Run it on hull's hvi backend (BRIG_HYPERVISOR=hvi), or detach the policy` | `BRIG_HYPERVISOR` names a backend brig holds no record for, such as `krun` |

## No policy by default

A sandbox with no policy attached has unrestricted egress. No profile that
Brig ships binds a policy, so `brig run <agent>` on a fresh install filters
nothing. The default `isolated` posture does not filter outbound traffic
either.

Two defaults are easy to confuse:

| You attach | Result |
| --- | --- |
| no policy | no filtering |
| a policy whose `default:` is `deny` | Brig refuses everything except what the `allow` list names |
| a policy whose `default:` is `deny`, with an empty `allow` list | the sandbox has no way out |

## Where a policy is enforced, and where it is not

Brig holds one answer for each run path, which is a runtime with one
backend. The answer is `enforced`, `cannot enforce` or `unknown`. On `hvi`
and on nerdctl, a check at boot confirms the answer or overturns it.
[Egress policy answers](runtimes.md#egress-policy-answers) lists each check.

| Run path | Egress policy | Why | What the host needs |
|---|---|---|---|
| hull on `hvi` (macOS) | `enforced` | the rules apply at the network gateway of the sandbox, its only way out | macOS 15 or newer, and a hull recent enough to enforce a policy |
| nerdctl (Linux), on any shim | `enforced` | Brig applies the rules on the sandbox's own network, and answers its DNS | `nft` (the nftables package) and `nsenter` (util-linux) |
| hull on `vz` | `cannot enforce` | Brig does not filter the network of `vz` | |
| hull on `qemu` | `cannot enforce` | Brig does not filter the network of `qemu` | |
| hull on Linux, on `hvi` (its default) | `enforced` | the rules apply at the network gateway of the sandbox, its only way out. A run on 2026-11-18 refused `github.com` and `one.one.one.one` and served `example.com` and `www.example.com` ([measured](manual-tests/egress-policy-hull-linux.md)) | a hull whose gateway passes the same probe as on `hvi` |
| hull on Linux, on another monitor | `cannot enforce` | urunc joins only `hvi` to a network gateway, so Brig refuses a networked run there with exit 7 | |
| docker, on any shim | `cannot enforce` | Brig does not filter docker's network | |
| hull on any other backend | `unknown` | Brig holds no answer for it | |

Enforcement on nerdctl is measured on rootless nerdctl. Brig treats nerdctl
as rootful when Brig runs as root, and that case is not measured yet.

What Brig does with a run:

| Run | Result |
| --- | --- |
| A policy, on an `enforced` run path | Brig boots the sandbox |
| A policy, on a `cannot enforce` or `unknown` run path | Brig refuses the boot with exit code `7`. The refusal names the property, the runtime and the backend. `vz`, `qemu` and docker also name the backend that does enforce |
| A policy, with `--network offline`, on any run path | Brig does not refuse the run. A sandbox with no route out reaches no network, so it satisfies every rule set |
| No policy | Brig asks nothing of the run path |

Brig checks for the refusal before anything starts, and again when it finds
the sandbox already running.

Every runtime that Brig ships refuses a policy that it cannot enforce. See
[Network egress](security.md#network-egress).

### How hull enforces a policy

On the `hvi` backend, Brig puts the rules of every policy bound to the run
on the network gateway of that sandbox, which is its only way out. Brig
refuses a hull that is too old to enforce the rules:

```console
$ brig policy attach locked-down claude-code
attached locked-down to claude-code
note: enforced on the hvi backend and on Linux with nerdctl or hull, which give the sandbox a network of its own; a run on any other backend is refused rather than left unenforced
$ brig run claude
brig: a policy applies to this sandbox, and hull on hvi cannot enforce the egress policy: the network-gateway of /opt/homebrew/bin/hull has no --egress-default. Upgrade the runtime, or detach the policy. brig will not boot a sandbox under a policy nothing enforces
```

If Brig cannot check the hull binary, the answer is `unknown` and Brig
refuses the boot. The refusal names the binary and the error.

### How nerdctl enforces a policy

On nerdctl, Brig enforces a policy itself. A sandbox under a policy always
has its own network. Before it boots, Brig puts an nftables table and a
DNS resolver on the bridge of that network. If `nft` or `nsenter` is missing or fails, or
the kernel refuses the table, Brig refuses the boot with exit code `7`. `brig policy check`
runs the same probe, so it reports the refusal before a run.

| Policy default | What the resolver does |
| --- | --- |
| `default: deny` | It answers only names that an `allow` glob covers. The guest can connect to an address that it resolved there for two minutes |
| `default: allow` | It answers every name. The guest cannot connect to the addresses of a name that a `deny` glob covers |

The table limits what leaves the sandbox:

- It refuses a connection to an address that no rule allows. TCP gets a
  reset, and anything else is dropped.
- It carries TCP, UDP and ping, and refuses every other protocol.
- It refuses IPv6 and `169.254.0.0/16`. On a run with a route that vends,
  port 80 of `169.254.170.2` goes to the broker, and the rest of that range
  stays refused. See [Routing brig.internal](#routing-briginternal).
- DNS for any server other than Brig's resolver is ordinary traffic under
  the policy, as it is on `hvi`.

| nerdctl | Host addresses |
| --- | --- |
| rootless | the rules treat them like any other address |
| rootful | every address of the host is refused under either default |

#### Differences from `hvi`

A rule means the same on nerdctl and on `hvi`. Ping differs. On nerdctl, it
reaches an address that the rules allow and no other. On `hvi`, the gateway
answers every ping itself. On nerdctl, a refused connection is not logged,
and a refused name is.

#### While the sandbox runs

`brig stop` and `brig rm` remove the rules only after the sandbox is
confirmed stopped. A stop that failed leaves them in place. A connection
left from an earlier boot is judged again under the new rules.

| Failure | Result |
| --- | --- |
| Something removes the table, such as a `flush ruleset` on a rootful host | The sandbox is not filtered for up to 5 seconds, until the resolver installs the table again. Under `default: deny`, the addresses that the guest looked up before are refused until it asks for them again |
| The resolver dies | Within 15 seconds, every new connection is refused under either default. Connections that are already open stay open. The next `brig run` or `brig sh` reboots the sandbox |
| The resolver and the table are both gone | The sandbox is not filtered until the next `brig run` or `brig sh` reboots it |

#### Resolver log

The resolver logs to `~/.brig/egress/<sandbox>.log`, or under
`BRIG_GATEWAY_DIR` when that is set. The log starts afresh at each boot, and
`brig stop` removes it. It logs a refused name at most once every 30
seconds, at most 20 such lines every 30 seconds, and at most 4 MiB of them
in all.

#### Routing brig.internal

A guest of nerdctl reaches its routes at `brig.internal` (see
[Transports](broker.md#transports)). The run needs the `isolated` posture. A
sandbox with routes and no policy gets the same resolver and table, which
then filter nothing else.

The resolver answers `brig.internal`, and each host route's
`<route>.brig.internal`, with the bridge address, under any policy.
The table sends a connection to port 443 of that address to a
relay of the resolver, which passes it to the broker. On a run with a route
that vends, it also sends a connection to port 80 of `169.254.170.2` to the
relay. Under a policy with a default, every other address and port of
`169.254.0.0/16` stays refused.
The table refuses every other port of the bridge address, except DNS.
The relay passes the bytes on unchanged, and never logs them.

| Failure | Result |
| --- | --- |
| The run is not `isolated`, or it runs on docker | Brig refuses the run |
| The broker is not running, or refuses the connection | The guest's connection is reset |
| 256 connections are already open | The new connection is reset |
| The resolver dies | The guest's connection is refused |

### Properties of a bound policy

- **The rules are fixed when the sandbox boots.** An edit to a policy
  changes what the next boot enforces. A sandbox that is already up when the
  rules change does not continue under the old rules. Brig stops, removes
  and reboots the sandbox, and warns that any other session on the sandbox
  will be disconnected.
- **A policy sets the network posture.** Rules cover every sandbox on one
  network, so a sandbox with its own rules runs `isolated`. See
  [Postures and policies](#postures-and-policies).
- **Several policies at once are unioned.** A rule in any of the policies is
  a rule of the run. The default is the strictest that any of them names:
  one `deny` makes the run deny-by-default. A host that the second policy
  allows is reachable even when the first policy alone denies it. `deny`
  still takes priority over `allow` across the whole set.

### Limits

**`attach` and `check` do not inspect rules.** They refuse a `kind: shell`
or `kind: gui` profile, and a name bound to nothing. They can tell you that
the document parses, not that an `allow` glob matches what you meant. The one
exception is a passthrough route: `check` refuses egress that would let the
guest reach its upstream.

**Brig's merge applies no priority.** It concatenates the `allow` and `deny`
lists from every bound policy. On `hvi` and on hull on Linux, the gateway
orders deny, allow and default. On nerdctl, Brig's table does.

**The manual tests cover these cases:**

| Test | Guest | Covers | Does not cover |
| --- | --- | --- | --- |
| [Egress policy on `hvi`](manual-tests/egress-policy.md) | a real guest on `hvi` | a `default: deny` policy with one `host` allow. The allowed name reaches, a denied name fails to resolve, and an address dialed directly fails to connect | a `deny` rule that overrides an `allow` rule, and a `default: allow` policy |
| [Egress policy on Linux](manual-tests/egress-policy-linux.md) | a urunc guest on rootless nerdctl | the cases of the network conformance suite under both defaults, including a `deny` glob inside an `allow` glob and a `deny` cidr inside an `allow` cidr | |
| [Egress policy on hull on Linux](manual-tests/egress-policy-hull-linux.md) | a urunc guest on hull on Linux, on hvi | a `default: deny` policy with `host` allows. The allowed names reach and the others fail to resolve | the run drove hull directly, not `brig run` |
| [Egress conformance on nerdctl, bundle v0.1.0-rc17, rootless](manual-tests/egress-conformance-nerdctl-v0.1.0-rc17-rootless.md) | a urunc guest on rootless nerdctl, from the runtime bundle | the network conformance suite run by `script/egress-conformance.sh`, every case against a guest with no policy | a rootful nerdctl, an arm64 host |
| [Egress conformance on nerdctl, bundle v0.1.0-rc21, rootless](manual-tests/egress-conformance-nerdctl-v0.1.0-rc21-rootless.md) | a urunc guest on rootless nerdctl, from the runtime bundle | the network conformance suite run by `script/egress-conformance.sh`, every case against a guest with no policy | a rootful nerdctl, an arm64 host |
| [Egress conformance on `hvi`, hull v0.2.0](manual-tests/egress-conformance-hvi-v0.2.0.md) | a real guest on `hvi`, probes under `brig sh` | the network conformance suite under both defaults, including a `deny` rule that overrides an `allow` rule | the `vz` and `qemu` backends |
| [Egress conformance on hull on Linux, bundle v0.1.0-rc23, rootless](manual-tests/egress-conformance-hull-linux-v0.1.0-rc23-rootless.md) | a urunc guest on hull on Linux, on hvi, from the runtime bundle, probes under `brig sh` | the network conformance suite under both defaults, including a `deny` rule that overrides an `allow` rule | a rootful runtime bundle, an arm64 host |
| [Egress conformance on hull on Linux, bundle v0.1.0-rc26, rootless](manual-tests/egress-conformance-hull-linux-v0.1.0-rc26-rootless.md) | a urunc guest on hull on Linux, on hvi, from the runtime bundle, probes under `brig sh` | the network conformance suite under both defaults, including a `deny` rule that overrides an `allow` rule | a rootful runtime bundle, an arm64 host |
| [Egress conformance on hull on Linux, bundle v0.1.0-rc27, rootless](manual-tests/egress-conformance-hull-linux-v0.1.0-rc27-rootless.md) | a urunc guest on hull on Linux, on hvi, from the runtime bundle, probes under `brig sh` | the network conformance suite under both defaults, including a `deny` rule that overrides an `allow` rule | a rootful runtime bundle, an arm64 host |

`script/egress-conformance.sh -backend hull-linux` runs the same suite on
hull on Linux, with the hull the runtime bundle ships. Its record is
`egress-conformance-hull-linux-<bundle version>.md`.

**What a `host` rule covers depends on the default.** A `host` rule is
enforced through the resolver that Brig puts in front of the sandbox.

| Policy default | `host` rule |
| --- | --- |
| `default: deny` | The resolver answers only names that an `allow` glob covers, and the guest reaches nothing that it did not resolve there. As a result, traffic sent straight to an address, DNS over HTTPS and DNS over TLS do not get out |
| `default: allow` | A `host` deny is best effort, because traffic sent straight to an address never asks for a name |

A `cidr` rule is matched on the address under either default.

**A `host` rule decides an address.** It does not decide a name. Neither
enforcer reads TLS SNI or an HTTP `Host` header. Two names served from one
address, as on a CDN, get the same verdict. An `allow` for one name lets the
guest reach the other name, and a `deny` for one name refuses the other.
