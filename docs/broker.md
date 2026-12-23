# The credential broker

The broker serves the routes of [policies.md](policies.md#routes). A tool in
the guest sends its requests to the route with a session token. The broker
checks the token and the route's `request.allow`, adds the credential on the
host, and forwards the request to the route's upstream. The guest never holds
the credential. A route on the `aws` preset is the exception: it answers the
guest with temporary AWS keys. See [Routes that vend](#routes-that-vend).

`internal/broker` is the request handler, and `brig-broker` the process
that hosts it. hull on `hvi`, hull on Linux and nerdctl with
urunc reach a route at `brig.internal`, and a route that vends at
`169.254.170.2`. A pod on a Kubernetes node reaches a broker that the node's
shim started with `--listen` at `brig.internal`, over the network. See
[Running the broker on a node](#running-the-broker-on-a-node). A run bound to
a policy with routes on any other runtime is refused before boot. See
[Transports](#transports).

<p align="center">
  <img alt="A request from Claude Code through the claude-code route of the credential broker. The agent in the sandbox holds ANTHROPIC_BASE_URL, the route URL, and CLAUDE_CODE_OAUTH_TOKEN, a session token for the route. It sends its request to brig.internal on a microVM. brig-broker on the host checks the token and the route's request.allow, adds the credential from Brig's secret store, and sends the request to api.anthropic.com on a TLS connection of its own. The response comes back with the credential redacted. The credential stays on the host and never reaches the sandbox, and egress: default: deny refuses a direct connection from the sandbox." src="../assets/credential-broker.svg" width="820">
</p>

## Use it

This example keeps the Claude Code login on the host. The guest gets a
session token for one route, and never the login.

Import the login once. Brig stores it as `claude-credentials`
(see [Authentication](authentication.md)):

```bash
brig secret import claude-code
```

Write a policy with one route on the `claude-code` preset, in
`~/.config/brig/policies/claude-routed.yaml`:

```yaml
apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: claude-routed
spec:
  egress:
    default: deny
  routes:
    - name: anthropic
      preset: claude-code
      credential:
        secretRef: { name: claude-credentials }
```

The sandbox can still reach the internet, so `default: deny` is what keeps
the guest to the broker. Add `allow` rules for anything else the agent
needs. See [Policy fields](policies.md#policy-fields).

Attach the policy and check it:

```bash
brig policy attach claude-routed claude-code
brig policy check claude-code
```

Routes work on Linux, and on macOS with the `hvi` backend, which
`claude-code` uses. `check` prints a row per run path, and exits non-zero
when this host cannot serve the route. Then run the agent as usual:

```bash
brig run claude-code ~/code/demo
```

`brig info claude-code` names the broker in its `BROKER` row:

```
BROKER  transport brig.internal, routes anthropic; brig-broker pid 4242 on 127.0.0.1:52546; kept on the host: claude-credentials; modes endpoint, host
```

If the secret store does not hold `claude-credentials`, or does not open,
Brig refuses the run before boot with exit `6`, and names the command that
stores the secret.

The guest holds the route URL and a session token, never the login:

```
ANTHROPIC_BASE_URL=https://brig.internal/brig-claude-code/r/anthropic
CLAUDE_CODE_OAUTH_TOKEN=<session token>
```

[What the guest gets](#what-the-guest-gets) lists everything else a route
delivers, such as the CA the guest trusts for `brig.internal`.

`brig stop claude-code` and `brig rm claude-code` revoke the sandbox's
tokens. A token that leaked out of the guest is refused from then on. The
broker exits when the last sandbox is removed.

To go back to a login in the guest, detach the policy. The next run
restarts the sandbox without the route:

```bash
brig policy detach claude-routed claude-code
```

## Request path

A request names its sandbox and its route:

```
https://brig.internal/<sandbox-id>/r/<route>/<rest>
```

`<sandbox-id>` is the runtime's instance name, the one `brig info` prints.
`<rest>` is the path the upstream receives, with the query kept. A route
that vends is reached at `http://169.254.170.2/<sandbox-id>/r/<route>`
instead. See [Transports](#transports).

One request names neither: a Cloud Storage download or upload that gcloud
sends to bare `brig.internal`, on `/download/storage/v1/…`,
`/upload/storage/v1/…` or `/resumable/upload/storage/v1/…`. The broker
takes the sandbox from where the request arrived, its divert socket or
the IP a sandbox registered on [the address
listener](#the-address-listener), and the route from that sandbox's route
with `services`, and reads the path as
`<rest>` = `/storage/<path>`. See [The gcp
preset](policies.md#the-gcp-preset).

The broker runs these steps in order. A request that fails one step gets the
error of that step, and the upstream is never dialed.

1. Refuse a protocol upgrade: an `Upgrade` header, `upgrade` in
   `Connection`, or the `CONNECT` method. This is a 400. An upgraded
   connection or a tunnel would be a raw pipe with the credential on it,
   and no later request on it would be checked.
2. Split the path, and check where the request arrived: on a divert
   socket, only the sandbox of that socket is served. An unknown sandbox or
   route, or another sandbox's path, is a 404. A request on the link-local
   address is served only for a route that vends. Any other route is a 404
   there, before its token is read. A [passthrough
   route](#passthrough-routes) is served only for a request that arrived on
   its sandbox's divert socket, or on the address listener from the IP the
   sandbox registered. On the loopback port it is a 404. A gcloud download
   or upload without the route prefix is served where a passthrough route
   is, for the sandbox of that socket or of that IP, on its route with
   `services`. On the loopback port it is a 404 with `check=arrival`.
3. Read the session token from `Authorization: Bearer`, or from another
   carrier of the route that [Placeholder detection](#placeholder-detection)
   lists, such as the basic-auth password that git's credential helper
   sends. A passthrough route has no session token, and skips this step and
   the next.
4. Verify the token: the signature with the sandbox key, the sandbox claim
   against the path, or the arrival when the path names no sandbox, the
   route claim against the route, and the expiry.
   Any failure is a 401. Then refuse a route that has ended with a 403, on
   a passthrough route as well. See [The end of a route](#the-end-of-a-route).
5. Read the body, up to 8 MiB, and check the expiry and the end of the
   route again: the body can take longer to arrive than the token or the
   route had left. An expired token is a 401, and an ended route a 403.
   Then refuse a session token anywhere but its carrier. This is a
   403. See [Placeholder detection](#placeholder-detection). A passthrough
   route has no carrier, so a session token of any route of the sandbox is
   refused wherever it is.
6. Refuse a `<rest>` that the upstream could read as another path. This is
   a 400. See [Canonical paths](#canonical-paths). A route that vends serves
   `/` alone, and any other `<rest>` is a 404.
7. Check `request.allow`. A miss is a 403 that names the rule. No
   credential has been read yet. On a route with `services`, the first
   segment of `<rest>` names the service. A service segment with any
   escape in it is a 400 with `check=path`, since the broker reads the
   service decoded and forwards the path as written. The broker refuses a
   method override and an unlisted service, then a batch request, then
   checks the service's `request.allow` against the path after the
   service, and sends the request to the service's host. See [The gcp
   preset](policies.md#the-gcp-preset).
8. On a route with `request.body`, refuse any call but `POST /v1/messages`,
   `GET /v1/models` and `GET /v1/models/{id}` with 403, and check the body of
   a `POST /v1/messages`. The `toolResultDeny` patterns read the path and the
   query of each served call, and `models` reads the `{id}` of a
   `GET /v1/models/{id}`. A compressed body is a 415. A body that is not JSON
   is a 400. A miss is a 403 in the Anthropic error shape. No credential has
   been read yet.
9. Resolve the credential through the secret broker. A failure is a 502,
   and nothing is cached. A route with no `credential`, such as a
   [certificate-only](policies.md#client-certificates) route or a passthrough
   route, skips this step.
   On a `gcp` route whose secret is a gcloud pointer, the broker mints the
   token. See [Minted tokens](#minted-tokens).
10. Edit the headers and forward the request. The response streams back as
    the upstream sends it, with the credential redacted. A route that vends
    answers with keys instead. See [Routes that vend](#routes-that-vend).
11. Write the audit line.

### Canonical paths

`request.allow` matches `<rest>` as the broker sees it. An upstream that
reads the same path another way can serve a path the list does not cover.
The broker refuses a `<rest>` with:

- a `.` or `..` segment, also with a `;parameter` after it, such as `..;`,
  or with a parameter after a Unicode semicolon, such as `..；x`: the
  code points that NFKC folds to `;`, which are `；`, `﹔`, `︔` and
  the Greek question mark U+037E, which NFC folds to `;` too
- a segment of fullwidth or other Unicode dots, such as `．．` or `‥`: the
  code points that NFKC folds to dots, and the ideographic full stops
- a Unicode slash, backslash or percent sign, such as `／`: the code points
  that NFKC folds to `/`, `\` or `%`, and the look-alikes `∕`, `⁄`, `⧸`,
  `⧵`, `⧹` and `∖`. `．．／admin` is one segment to the broker, and
  `../admin` to an upstream that normalizes Unicode
- an empty segment, except a trailing one
- a backslash or a control character
- an escaped `/`, `\` or `.`, also escaped twice, such as `%252e`. On a
  `gcp` route, an escaped `/` is taken in a Cloud Storage object name of
  the JSON API, such as `o/dir%2Ffile`. See
  [The gcp preset](policies.md#the-gcp-preset)
- an escaped `%`, such as `%25%32%65`: it reads as `%2e` here, and as a dot
  to an upstream that decodes the path twice
- on a route with `request.allow.repos`, any character outside ASCII

### Credential field

`credential.field` selects a string in a document-shaped secret. The broker
looks for it in this order:

1. The dotted name as a path from the root, such as `claudeAiOauth`, then
   `accessToken`.
2. A key at the root that holds the whole name.
3. At any depth: a key that holds the whole name, or the path below a key
   that holds its first segment.

At any depth, two matches with different values are refused with a 502. A
credential document can carry the tokens of other services under the same
key name.

The value, the field or the whole secret, goes into a header. The broker
drops one trailing `\n` or `\r\n`. A value with any other control
character is refused with a 502.

### Headers

Before the request goes upstream, the broker removes:

- every header whose name holds an underscore. Some servers read `_` as `-`,
  so `x_api_key` would otherwise pass every rule as another header
- the hop-by-hop headers, and the headers that `Connection` names
- `Forwarded`, `Via`, `X-Real-Ip` and every `X-Forwarded-` header
- `X-Http-Method-Override`, `X-Http-Method`, `X-Method-Override`,
  `X-Original-Url`, `X-Rewrite-Url` and `X-Original-Method`. A framework that
  honors one serves another method or path than `request.allow` checked
- every header in `inject.headers.remove` and `inject.headers.set`, with
  `Authorization` always among them
- every `X-Brig-` header and every `Proxy-` header
- any header that holds the session token
- `Accept-Encoding`. The transport then asks for a compression it undoes
  itself, so the response body the broker redacts is plain. On a request
  with `Range`, or a `HEAD`, the transport asks for none, and the broker
  sends `Accept-Encoding: identity`
- every request trailer. The rules here edit the headers, and a trailer
  would carry past them what they remove

The names are compared in lower case.

A passthrough route has no `inject.headers.set` or `remove`, so the broker
keeps `Authorization` and every other header that carries the guest's own
credential. It removes the rest of the list above.

`inject.headers.allow` then keeps only the listed values of its header. A
header that holds a comma-separated list is filtered item by item, and the
values that remain are sent as one header. The audit line counts the values
dropped, without naming them.

Last, `inject.headers.set` sets each header with the credential in place of
`{value}`, or `inject.basicAuth` sets `Authorization: Basic`. `Host` is the
upstream's.

### Upstream

The broker dials the route's upstream over TLS, verified with the system
roots, except where a route's `inject.tls.ca` replaces them. It does not use a
proxy from the environment. A TLS failure is a 502, and there is no retry
without verification.

An HTTP/2 connection to an upstream that has sent nothing for 30 seconds gets
a PING, and the broker closes it when no answer comes within 15 seconds. When
an upstream goes away without closing its connection, such as a killed
container or a dropped NAT entry, the requests of the route fail for up to 45
seconds, and then the next request dials again. An HTTP/1.1 connection has no
such check: a request sent on one that went silent fails at the guest's own
timeout, and the connection closes with it.

The 30 seconds are fixed, and a PING answered counts as traffic, so while a
request waits on a silent upstream its connection carries a PING every 30
seconds. An upstream
that limits how often a client may ping closes such a connection: a gRPC
server by default allows one PING per 5 minutes while it sends nothing, and
answers the fourth with `GOAWAY` (`too_many_pings`), about 2 minutes into the
wait, failing the request. The broker serves REST APIs and no gRPC client, so
this matters only for a REST upstream that sets the same kind of limit.

A route with `inject.tls` has a transport of its own for each sandbox. The
broker builds it from the transport that the routes without `inject.tls` use,
so the dial and timeout settings are the same. It takes over no TLS session
cache, key log or setting that skips verification, so no TLS session is shared
across sandboxes or certificates. Two sandboxes never share a connection, even
when they name the same route and the same upstream. On a route with
`inject.tls.ca`, the `ca` certificates replace the system roots. The
upstream's certificate must chain to one of them, and a certificate that
chains only to a system root is refused with a 502. A route with
`inject.tls.clientCertificate` and no `ca` still verifies the upstream with
the system roots.

The `clientCertificate` secret and the `ca` secret are resolved on each
request, the way a header credential is, and neither reaches the guest. The
broker caches each one by its bytes, so a changed secret is read again on the
next request. The client key never leaves the broker. The broker presents the
certificate and signs the handshake with the key.

The transport of a route is bound to the CA bundle and the certificate chain
it was built with, and it presents that certificate and no other. Rotating the
secret needs no restart of the sandbox or the broker. When the
`clientCertificate` secret or the `ca` secret changes, the next request builds
a new transport, and every new connection carries the new certificate and
trusts the new CA. This holds for an HTTP/2 upstream too, although HTTP/2
keeps one connection open for many requests. A request that was already
in flight finishes on the connection it started on, with the old certificate,
and that connection closes after it. A sandbox that is removed or replaced
closes its connections the same way.

A request on a route with `inject.tls` that fails a check before the dial does
not reach the upstream. An expired certificate is `tls.expired`. A certificate
that cannot be read, that is not yet valid, or whose key does not match is
`tls.certificate`, and a CA that cannot be read is `tls.ca`. A handshake that
fails is `tls.handshake`. That one happens after the dial: the upstream may
have seen a connection. Under TLS 1.3 an upstream that refuses the client
certificate says so on the first read, so the request may already have been
written on that connection. An HTTP/2 upstream reports the refusal as a
failure to establish the client connection. The upstream then closes the
connection, so a write before the broker reads the refusal fails with a
broken pipe or a reset. On a new connection the broker counts both as
`tls.handshake`. On a connection that served
requests before, the handshake finished long ago, and a reset there is
`upstream`.

The broker does not follow a redirect. A 3xx goes back to the guest as the
upstream sent it.

An event stream reaches the guest event by event. The broker flushes after
every write from the upstream.

### Response

An upstream that reflects request headers would hand the guest the
credential. Before a response reaches the guest, the broker:

- drops every informational (1xx) response, such as `103 Early Hints`. Its
  headers would reach the guest before the checks below
- drops every `Set-Cookie`
- drops every header and trailer whose value holds an injected string
- replaces each injected string in the body with `[redacted]`, as the body
  streams

The injected strings are the credential and, on a `basicAuth` route, the
base64 that `Authorization: Basic` carries. The broker matches these exact
bytes. A credential the upstream sends back encoded another way, such as
URL-escaped, is not found. So a body the broker cannot read as plain bytes,
one with a `Content-Encoding` other than `identity` after the transport
undid its own gzip, is refused with a 502.

A string can span two writes of the upstream. The broker holds back the end
of a write only while it could be the start of an injected string. An
injected string holds no line break, so the end of an event is never held.
The response has no `Content-Length`.

On a route with `request.body.toolUse`, a denied `tool_use` block in a 200
Messages answer is replaced by a refusal text, or dropped under `drop`. The
broker does this to a JSON answer as a whole, and to a stream event by event.
A rewritten JSON answer carries `Content-Length`, and a stream does not.

### Retry after a 401

On a route whose credential has a lifecycle, such as `claude-code`, an
upstream 401 renews the credential once and sends the request once more. The
response to that retry goes back to the guest, whatever its status.

Each forced renewal rotates the refresh token, and one that fails at the
provider leaves the secret unusable for every sandbox that shares it. So the
broker forces at most one renewal per secret per minute. A 401 within that
minute is retried only when another request has renewed the secret since.
Otherwise it goes back to the guest. A credential close to its expiry is
renewed ahead of time when it is resolved, without a 401.

A 401 to a [minted token](#minted-tokens) goes back to the guest as it is,
with no new mint and no retry. A new mint would return the same token,
which `gcloud` caches until it is close to its expiry.

A retry sends the copy of the body that the broker read to scan for a
[session token](#placeholder-detection), up to 8 MiB. A body over 8 MiB is
not sent again, and the first 401 goes back to the guest. [Holding the
body](#holding-the-body) has the limits on what all requests hold at once.

## Placeholder detection

The session token is the guest's handle on its route. The tool in the guest
sends it in one place, the carrier: `Authorization: Bearer`, the basic-auth
password on a `basicAuth` route, `Authorization: token` on the
[`github-api` route](#the-github-api-preset), a header the route sets with `{value}`,
such as `x-api-key`, or the whole `Authorization` value on a route that
vends. Anywhere else, the agent is leaking its handle: in a prompt that
echoes the environment, a path, a query, a header of its own. So after the
token verifies, and before `request.allow` and the credential, the broker
scans the request for every live token of the sandbox. A hit is a 403, and
the upstream is never dialed:

```
brig: refused: the session token was sent outside its carrier (route github, in body)
```

The route is the route of the token found. A token of route `github` in a
request to route `anthropic` is a hit too. Sent as the carrier of the other
route, it fails the route check with 401 before the scan. The audit line has
`check=placeholder`, `where=` and `encoding=`, and never the token or the
body. `GET /status` on the control socket counts the refusals per sandbox.

The scan covers:

- the method, the path as sent and as decoded, and the query as sent and as
  decoded. The query is decoded escape by escape, and an escape that is not
  two hex digits stays as it is
- `Host`, and every header name and value. In a carrier it scans what the
  value holds besides the token: the scheme, the basic-auth username, the
  text around `{value}`. A carrier that holds another token is refused. The
  same token in two carriers of its route, such as `Authorization` and
  `x-api-key`, passes
- the body, up to 8 MiB, and the trailers of a body read to its end. The
  trailers are not forwarded

It looks for each token in these spellings:

| Encoding | Spelling |
| --- | --- |
| `raw` | The token. A JSON string holds it as is |
| `percent` | Every byte percent-escaped, in upper or lower case hex |
| `json` | Every byte as `\u00XX`, in upper or lower case hex |
| `hex` | Upper or lower case |
| `base64` | With or without padding, alone or inside the encoding of a longer string, such as `Bearer <token>`, at any of the three alignments. A token's base64 holds no `+` or `/`, so it is the same in the standard and the URL alphabet |

Each spelling uses one case throughout.

The scan drops spaces, tabs and line breaks first, and the escapes `\n`,
`\r` and `\t` that a JSON string writes them as, and reads `\/` as `/`, each
also escaped again, as `\\n` is in a JSON string inside a JSON string. So a
token split across lines is found, such as base64 wrapped at 76 columns,
also inside a JSON string. A gzip or deflate body is scanned as it
decompresses, and the encoding is named `gzip+raw` and so on. It is also
scanned as sent, since an upstream that ignores the coding reads it so.

The live tokens of a sandbox are every token minted for it, and any token
presented as its carrier, until each expires: 12 hours for a token Brig
mints. A sandbox keeps at most 1024. Brig mints one per route on every exec,
so a sandbox with two routes and more than 512 execs in 12 hours drops its
oldest early. More routes reach the cap sooner. They are kept in memory only. A token of a broker that
restarted fails the signature check before the scan. A sandbox that is
removed takes its tokens and its count with it.

The tokens of other sandboxes are not looked for. The broker cannot tell
another sandbox's token in a prompt from data the agent was handed.
Refusing it would let one sandbox stop another's conversation by planting
its own token in a file the other reads.

Per live token, the broker keeps the hash of the last 32 bytes of each of
its ten spellings, and not the spellings. The scan hashes every 32-byte
window of the request once, and compares a spelling byte by byte only
where a hash matches. Those 32 bytes encode the token's MAC, so a match is
nearly always a real one, and the time is linear in the request, whatever
the number of tokens. 1024 tokens take about 540 KB.
Measured on a Mac with an M-series chip, for an 8 MiB body: 21 ms with 10
live tokens, and 35 ms for a body built of the ends of the spellings of 64
(`BenchmarkPlaceholderScanAdversarial`). A test holds the scan under 500 ms.

Limits:

- Above 8 MiB, the start of the body is scanned and the rest goes upstream
  unscanned. The audit line says `placeholder=partial`. No smaller body is
  scanned in part: one the budget cannot hold is refused.
- A request body with a `Content-Encoding` other than `gzip`, `x-gzip` or
  `deflate`, with more than one, that does not decompress, or with bytes
  after the end of its compressed stream, is refused with 415. So is a
  body above 8 MiB whose stream fails or ends before the cut at 8 MiB.
  `deflate` is read as zlib, or as raw deflate when it has no zlib header.
  A compressed body is scanned up to 8 MiB of its decompressed bytes, and
  goes upstream as the guest compressed it. One read whole that
  decompresses to more is refused with 413. git compresses the body of a
  large fetch negotiation with gzip.
- A spelling not in the table is not found: a token escaped in part or in
  mixed case, such as `%6a%4B`, outside the path and query, JSON escapes
  other than the four above, quoted-printable, hex with separators, HTML entities, encoded twice, encrypted, or inside
  an archive in the body. Go puts a header name in canonical case, so a
  token in a name is found only in a spelling that keeps its case, such as
  lower case hex. The scan stops a leak by accident or by an injected
  prompt. An agent that means to hide its token can.
- A conversation whose history holds the token is refused on every later
  turn, since the history is sent again each time, until the token expires
  or the sandbox is removed. A new conversation works.

### Holding the body

What the broker holds of a body is taken from the replay budget, 64 MiB for
all requests at once, which `ReplayBudget` in the broker's configuration
changes:

- The buffer grows as the bytes arrive, from 32 KiB at a time, and not from
  the length the request declares. A body that declares 8 MiB and stalls
  holds 32 KiB.
- A sandbox holds at most its share: the budget over the registered
  sandboxes, and never less than 8 MiB and one byte. So one sandbox that
  stalls its bodies leaves the rest of the budget to the others.
- A body the budget cannot hold is never forwarded unscanned. It waits for
  bytes to come back, up to a tenth of `BodyTimeout`, and is then refused
  with 503 and `Retry-After: 1`. The audit line says `check=budget`.
- The part the broker holds has to arrive within `BodyTimeout`, 60 seconds
  by default. A body that does not is refused with 408. The rest of a body
  over 8 MiB streams with no deadline.

## Errors

| Status | When | `check=` on the audit line |
| --- | --- | --- |
| 400 | The request asks for a protocol upgrade, or is a `CONNECT` | `upgrade` |
| 404 | The path is not `/<sandbox-id>/r/<route>/…` or a gcloud download or upload path without the prefix, names a sandbox or route the broker does not serve, or names a sandbox other than the one whose divert socket the request arrived on, or arrived on the address listener from an IP that sandbox did not register, or from an IP no sandbox registered. A gcloud path without the prefix on the loopback port, or whose sandbox has no route with `services`. On a passthrough route, a request on the loopback port. On a route that vends, any `<rest>` but `/`. On the link-local address, a route that does not vend | `path`, `arrival`, `sandbox`, `route`, `route.cleartext` |
| 401 | No token, a malformed token, a bad signature, a token of another sandbox or route, or an expired token | `token`, `signature`, `token.sandbox`, `token.route`, `expired` |
| 403 | The route has ended: its `notAfter` has passed, or it was ended early. The body says that the route's relaxation ended, and when. See [The end of a route](#the-end-of-a-route) | `route.ended` |
| 400 | The request body could not be read | `body` |
| 400 | On a route with `request.body`, a `POST /v1/messages` body that is not JSON, or is over 8 MiB. `check=body` is shared with the read failures above, and the `reason` attr, `json` or `size`, tells them apart | `body` |
| 408 | The part of the body the broker holds did not arrive within `BodyTimeout` | `body` |
| 503 | The replay budget, or the sandbox's share of it, could not hold the body in time | `budget` |
| 413 | A compressed body read whole decompresses to more than 8 MiB | `body` |
| 403 | A session token of the sandbox is in the request outside its carrier | `placeholder` |
| 415 | The request body has a `Content-Encoding` other than gzip, x-gzip or deflate, more than one, does not decompress, or has bytes after its compressed stream. A `POST /v1/messages` body on a route with `request.body` is refused with 415 for any `Content-Encoding` other than identity | `content-encoding` |
| 400 | `<rest>` is not in canonical form, or on a route with `services` its service segment holds an escape | `path` |
| 403 | `request.allow` does not cover the request. On a `gcp` route the rule is `spec.routes[<route>].services[<service>].request.allow.<field>` | `request.allow.methods`, `request.allow.paths`, `request.allow.rules`, `request.allow.repos` |
| 403 | A `request.body` rule misses on a `POST /v1/messages`: the model, a tool, `max_tokens`, or a `toolResultDeny` match. A `toolResultDeny` match in the path or the query of a served call, which the audit line withholds. A `GET /v1/models/{id}` for a model `models` does not take. On a route with `request.body`, any call but `POST /v1/messages`, `GET /v1/models` and `GET /v1/models/{id}`, with `reason=path` | `body` |
| 403 | On a route with `services`, the path names no listed service | `request.services` |
| 403 | On a route with `services`, the request has a header `X-HTTP-Method-Override`, `X-HTTP-Method` or `X-Method-Override`, or a query parameter `$httpMethod` or `httpMethod` in any case. The rule is `spec.routes[<route>]` | `request.method-override` |
| 403 | On a route with `services`, the first path segment after the service is `batch`, in any case and with or without `;parameters`. A segment such as `batchGet` is not refused. The rule is `spec.routes[<route>].services[<service>]` | `request.batch` |
| 403 | The route's policy sets `credential.grant: required`, and no grant is live for it: none was placed, or the last one was revoked, expired or dropped with its sandbox. Nothing is sent upstream, and the secret store is not read. See [Grants](#grants) | `grant.missing` |
| 403 | The route's policy sets `credential.grant: required`, and the grant that is live was placed for another registration of the sandbox than the one the request was authorized under: the sandbox was registered again with other routes while the broker waited for the body of the request. Nothing is sent upstream, and the grant stays live for the registration it was placed for. See [Grants](#grants) | `grant.registration` |
| 502 | The grant of the route ended while the request was in flight, before the answer started. When the answer had started, the connection is closed and the line keeps the status of the upstream | `grant.ended` |
| 502 | The granted value cannot be sent as one header value | `grant.value` |
| 502 | The credential cannot be resolved, or the field it names is missing, ambiguous or not a header value. The body ends in "brig's secret store is not available on this host" when the store did not open. On a `gcp` route, the token could not be minted. See [Minted tokens](#minted-tokens) | `credential` |
| 502 | The secret is a gcloud pointer, on a route without `services`. Nothing is sent upstream | `credential.gcponly` |
| 502 | The secret is an aws pointer, on a route that does not vend. Nothing is sent upstream | `credential.vendonly` |
| 502 | The secret starts a JSON object and does not decode, such as a pointer cut short before its kind field. Nothing is sent upstream | `credential.malformed` |
| 502 | The secret is a whole JSON object, on a route without `credential.field`. Nothing is sent upstream | `credential.document` |
| 502 | The upstream cannot be reached, or on a route without `inject.tls` its certificate does not verify | `upstream` |
| 502 | A route that vends could not fetch keys. See [Routes that vend](#routes-that-vend) | `vend` |
| 502 | The upstream's certificate does not verify on a route with `inject.tls`, or the TLS handshake with it fails. The upstream refused the client certificate, over HTTP/1.1 or HTTP/2, on a route that presents one | `tls.handshake` |
| 502 | The `ca` secret cannot be resolved, or holds no CA certificate | `tls.ca` |
| 502 | The `clientCertificate` secret cannot be resolved, does not parse, is not yet valid, or its key does not match | `tls.certificate` |
| 502 | The `clientCertificate` has expired | `tls.expired` |
| 502 | The response body has a `Content-Encoding` the broker cannot read | `response.encoding` |
| 502 | On a route whose `request.body.toolUse` denies a tool, a JSON answer is over 8 MiB, the most the broker reads to rewrite its tool calls. An event stream is rewritten event by event, with no limit on the whole answer. A single event over 1 MiB ends the stream mid-body, with no status for the audit line to carry | `response.size` |
| 500 | The broker failed on a bug. `broker.log` has the error. When the response had already started, the connection is closed and the line keeps its status | `panic` |

A 401 body does not say which check failed. The audit line does.

On a `basicAuth` route, such as `github-token`, a 401 for the session token
also carries `WWW-Authenticate: Basic realm="brig"`. git offers credentials
only after a challenge, so without it a clone through the route fails. A route
that carries the token in a header gets no challenge.

A 502 body does not carry the error of the secret backend.

## `request.allow`

The broker enforces the four lists of `request.allow`. Every list that is
set must match.

| List | Matched against |
| --- | --- |
| `methods` | The request method |
| `paths` | `<rest>`, without the query. `*` does not match a `/` |
| `repos` | The `owner/name` that the first two segments of `<rest>` name, with a `.git` suffix removed, without ASCII case, as `graphql.repos` is matched. A path with fewer than two segments is refused |
| `graphql` | The GraphQL operation in the body of a request to `/api/graphql`, on the `github-api` preset alone. See [GraphQL requests](#graphql-requests) |

On a route with `services` each service has its own lists, and the route has
none. Apart from `graphql`, the broker does not read request bodies for
this, so a method override in a form-encoded body is not refused.

A miss returns 403 with this body, as do the refusals of an unlisted
service, a method override and a batch request on a route with `services`.
The same rule and reason go to the audit line:

```
brig broker refused this request
policy:  github-brig-sh
route:   github
rule:    spec.routes[github].request.allow.repos
reason:  repo "other-org/repo" is not in the allow list [brig-sh/*]
sandbox: brig-7f3a
```

## `request.body`

`request.body` limits a `POST /v1/messages` on the Anthropic presets. The
route serves that call, `GET /v1/models` and `GET /v1/models/{id}`, and
refuses every other call with 403 and `reason=path`. The method of
`POST /v1/messages` is read in any case, so `post` is checked too. The
broker reads the request body for the model, the tools and `max_tokens`. It
matches the `toolResultDeny` patterns against every string in the body. A
miss is a 403 in the Anthropic error shape, and the upstream is never
dialed. No credential has been read.

```
{"type":"error","error":{"type":"permission_error","message":"brig broker refused this request: model \"gpt-4o\" is not in request.body.models [claude-sonnet-4-5]"}}
```

The audit line carries the policy, the rule and the reason, with `check=body`:

```
msg=broker sandbox=brig-7f3a route=anthropic method=POST path=/v1/messages status=403 check=body policy=claude-body rule=spec.routes[anthropic].request.body.models reason=model=gpt-4o
```

The `reason` is `model=<name>`, `max_tokens=<n>`, `tool=<name>`, `text`, or
`path` for a call the route does not serve. A `text` reason never names the
text that matched. A body that is not JSON, or is over 8 MiB, is a 400 with
`check=body`, and the `reason` is `json` or `size`.

On a route with `request.body.tools`, the broker drops the `Anthropic-Beta`
values `inline-tools-2026-09-15` and `mid-conversation-tool-changes-2026-07-01`
before it forwards a request. They may carry tools inside `messages`, where
the `tools` rule does not read. The audit line counts them in
`dropped.anthropic-beta`.

## Passthrough routes

A route with `passthrough: true` holds no credential. The guest sends its
own, and the broker forwards it after the request rules. Use it when the
guest already holds the key, and the broker is there to apply `request.allow`
and `request.body`, not to keep the key from the guest.

A passthrough route takes no `credential`, and no `inject` but
`inject.headers.allow`. Its `guest.env` never holds `{session.token}`. On
the `anthropic-api-key` and `claude-code` presets, the guest gets the route
URL in `ANTHROPIC_BASE_URL` and keeps its own `ANTHROPIC_API_KEY` or
`CLAUDE_CODE_OAUTH_TOKEN`. The other presets need a credential of the
broker's, and refuse `passthrough`.

A passthrough route has no session token, so only where its request arrived
binds it to the sandbox. The broker serves it for a request on the
sandbox's divert socket, or on the address listener from the IP the sandbox
registered. A sandbox with neither is refused at registration, with a 400
that names the route. The loopback port names no sandbox, and any process on
the host can send a request there.

The rest of the request path applies as on any route: the arrival, the
canonical path, `request.allow`, `request.body`, the rewrite of denied tool
calls in the answer, and the audit line. The response is not redacted, since
the broker put no credential on the request. The preset's `Anthropic-Beta`
list still applies, since it is a request rule and not a credential. A beta
off the list, such as `mcp-client-2025-04-04`, is dropped before the request
goes upstream.

The request rules of a passthrough route hold only while egress refuses the
upstream to the guest. Otherwise the guest can send the same key to the
upstream directly. So Brig refuses a run, and `brig policy check` refuses the
policies bound to it, when the run's merged egress would let the guest reach
the upstream's host:

- No bound policy has `spec.egress`.
- The merged default is `allow`. A host `deny` under it is best effort,
  because a connection sent straight to an address asks for no name.
- An `allow` glob covers the host, and no literal `deny` names it. A `deny`
  glob is not enough: it applies only to the names the guest asks for, and
  another name the `allow` covers can resolve to an address of the host.
- Any `allow` cidr is bound. Brig cannot resolve the host before the run, so
  it cannot tell whether the cidr holds one of its addresses.

A policy whose own `egress.allow` covers the upstream of its passthrough
route is refused when it is read, with a message that names the host to
remove. A pod on a node broker is not a Brig run, and Brig does not check its
egress. Its network policy has to refuse the upstream, or the pod can send
the same key past the broker.

## Session tokens

A session token is two base64url strings, without padding, joined by a dot:

```
base64url(claims) "." base64url(HMAC-SHA256(key_sandbox, claims))
```

The broker decodes both parts strictly, so a token has one spelling. Nothing
may follow the claims object.

The claims are a JSON object:

| Claim | What it is |
| --- | --- |
| `sandbox` | The sandbox id |
| `session` | The named session, or empty for the default one |
| `route` | The route name |
| `exp` | The expiry, in Unix seconds |
| `typ` | `brig-route` |

`key_sandbox` is HKDF-SHA256 of the host key, with no salt and the info
`brig-sandbox:<sandbox-id>:<nonce>`. The nonce is 16 random bytes, drawn each
time a sandbox is added to the broker. Each sandbox has its own key, so a
token of one sandbox fails the signature check on the path of another.

The host key is at least 32 bytes and stays in the memory of the broker. The
guest holds no key and cannot mint a token. A token lasts 12 hours by default.

Removing a sandbox from the broker refuses its tokens from the next request
on, with 404. A sandbox added again under the same id has a new nonce and a
new key, so the tokens minted before the removal fail the signature check
with 401. Replacing a sandbox that is still registered does the same.

## Hosting

`brig-broker` hosts the broker, one per host. It is a binary of its own,
installed beside `brig`, because it refreshes credentials and no package on
the run path links the refresher (`internal/hostsrc/arch_test.go`). Neither
does the run path link `internal/broker`, so `brig` cannot mint a token
itself and asks `brig-broker`.

### Lifecycle

Brig starts `brig-broker` on the first run that has a route. It runs in a
session of its own, so it outlives the `brig` that started it and does not
take the terminal's signals. Every later run reuses it while its pid file
names a live process with the start time it recorded, since a pid alone can
be reused by an unrelated process. Brig holds `start.lock` while it checks
for a broker and starts one, so runs started at once start one broker.

`brig stop`, `brig rm` and `brig rm --all` remove each sandbox they stop
from the broker. Its tokens are refused from the next request on. They ask
the control socket whatever the pid file says, and warn
when the broker is there and does not answer. When no sandbox is left, Brig
asks the broker to stop, and it stops only if no run registered a sandbox
since. A run registers its sandbox after the checks before boot, image
verification included. A run that fails before its sandbox boots removes it
from the broker again, which stops the broker when no sandbox is left. A run
whose registration the broker refuses stops the broker it started for it.
A run that boots a guest, a restart included, removes the sandbox from the
broker first, so the tokens of the guest before it are refused even when
the routes are the same. An exec into a running sandbox whose policies no
longer declare a route removes it too.

`brig rm --all` then removes every sandbox the broker still has registered
and stops it. That includes a sandbox of a runtime other than the detected
one, and a run that was killed between its registration and its boot. A
sandbox that is still running gets 404 on its routes until its next exec
registers it again.

### Revocation

Removing a sandbox lasts until its next exec registers it again. To keep a
sandbox from its routes for good, revoke it:

```
brig broker revoke brig-claude-code --reason "unexpected egress"
brig broker revoked
brig broker reinstate brig-claude-code
```

`brig broker revoke` takes the name from the SANDBOX column of `brig ls`.
It refuses a name that is not a sandbox Brig has a record of, with exit `1`,
and records nothing, so a mistyped name does not read as a done revocation.
`--force` records a name anyway, for a sandbox that is already removed. The
command says whether the sandbox had a route registered, and that the
sandbox keeps running until you stop it.

A revocation removes the sandbox as `brig stop` does, and drops it from
every guest service, so its route and service tokens are refused from the
next request on, and records it in `revoked.json`. The broker flushes the
file and its directory to disk before it answers, so a host crash after
the answer does not lose the revocation. If it cannot write the file, it
answers 500: a new revocation is not held, and a sandbox that was already
revoked stays revoked under its earlier record. From then on the broker
refuses every registration of the sandbox with 403, of its routes or of a
guest service, so `brig run`, `brig sh` and an exec of it fail before the
guest gets a token, with the broker's words, and exit `1`:

```
brig: the credential broker refuses the routes of brig-claude-code: sandbox brig-claude-code: its broker access was revoked at 2026-01-02T03:04:05Z (unexpected egress), and stays revoked until `brig broker reinstate brig-claude-code`
```

The record outlives the broker: `brig stop`, `brig rm` and a broker that
stops when it is idle keep it, and the next broker reads it at start.
`brig broker reinstate`, or the control call below, lifts it. Nothing else
does, except for a revocation scoped to one boot. See
[A revocation for one boot](#a-revocation-for-one-boot). A broker that
cannot read `revoked.json` does not start, since reading it as empty would
serve every sandbox it names. A sandbox with no route never registers, so a
revocation does not stop it from running. Stop it as well to end the agent.

Each revoke, reinstatement and refused registration writes an
[audit line](#audit-line): `msg=revoke`, `msg=reinstate` and `msg=register`
with `status=403 check=revoked`, each with the `sandbox`, and the `by` and
`reason` of the revocation.

A second `brig broker revoke` of a sandbox that is already revoked changes
nothing. It says so, with the time and reason of the first record, and the
reason it was given is not recorded. `brig broker reinstate` and
`brig broker revoked` ask the running broker, which holds what it loaded at
start. They read `revoked.json` only when no broker runs. Removing the file
by hand does not lift a revocation of a running broker: stop the broker
first.

A tool that manages the host sends the revoke on the control socket, with
who revoked it and why, and reads the revocations back from `GET /status`.

#### A revocation for one boot

The broker knows a sandbox by its name, and names repeat: a sandbox with no
name of its own is named after its profile. A tool that contains one boot of
a sandbox, such as a host agent that acts for one deployment, sends the
revoke with `"scope": "boot"`. The broker then refuses the sandbox as it
refuses any revoked one, through `brig stop`, `brig rm` and a broker
restart, until the next fresh boot of the name. The refusal says so:

```
brig: the credential broker refuses the routes of brig-claude-code: sandbox brig-claude-code: its broker access was revoked at 2026-01-02T03:04:05Z by deployment (contained) for this boot of it, and stays revoked until `brig stop` ends that boot and it runs again, or `brig broker reinstate brig-claude-code`
```

A fresh boot is the first run after Brig stopped or removed the sandbox
because you asked: `brig stop`, `brig rm`, `brig rm --all`, or `brig run
--target <name> --recreate`. Brig records the end of the boot when it runs
one of these, in `ended.json` in its state directory. Once the image checks
pass, and before the run registers anything, the run lifts the revocation
with `DELETE /revocations/<id>/boot`. It does so after the runtime removed
the old guest or said that the old guest is gone, and also when the run has
no route. It says so on stderr. The new guest registers with a new key, so
the tokens of the revoked boot stay refused. A run that the image checks
refuse lifts nothing. An exec into the running guest lifts nothing. A run
on a runtime that cannot say whether the old guest is gone lifts nothing
either.

A guest that stopped in another way did not have its boot ended by you. A
guest can power itself off, and its home, which it could write into, is
mounted again by the next boot. A host agent that stops a contained
sandbox stops it through the runtime, as does a stop you make with the
runtime's own tools. A run that finds the sandbox stopped or gone without
a recorded end of that boot keeps the revocation, and says on stderr how to
end it:

```
brig: sandbox brig-claude-code stays revoked for its earlier boot
brig:   ↳ brig found it stopped or gone, and did not stop it, so that boot may not have ended
brig:   → to end that boot, stop it and run it again:  brig stop claude-code
brig:   → or lift the revocation:                      brig broker reinstate brig-claude-code
```

`brig stop` of a sandbox that is already stopped, or already gone, records
the end of its boot, and the next run lifts the revocation.

A restart that Brig makes on its own is not a fresh boot either. Brig restarts a
running guest that does not answer, that no longer mounts its workspace, or
whose shares, network or posture changed. The guest can cause the first
two itself, so a restart of a sandbox revoked for its boot lifts nothing.
A run that has a route or an MCP server to register does not restart the
guest at all, since the broker would refuse the registration. The run
fails, and leaves the guest and its boot record as they are:

```
brig: sandbox brig-claude-code: its broker access was revoked at 2026-01-02T03:04:05Z by deployment (contained) for this boot of it, and a restart brig makes on its own does not end that boot, so brig does not restart it. Run `brig stop` on it and run it again, or `brig broker reinstate brig-claude-code`
```

A run with nothing to register restarts the guest, says on stderr that the
sandbox stays revoked for its earlier boot, and lifts nothing.

The lift carries the time Brig ended the boot, or the time the run saw the
old guest gone if that is earlier, as `?before=<RFC 3339 time>`. The broker
lifts only a revocation recorded at or before that time. The broker knows a
sandbox only by its name. Without the time, a run could lift the revocation
of a newer boot that another run made of the name in the meantime. The
recorded end also names the boot it ended, by the boot time in Brig's boot
record, and a run lifts nothing when the boot it finds is another one.

These limits apply:

- The guest home outlives the boot. What the contained guest wrote there,
  such as a startup file of a shell or of the agent, runs again in the next
  boot, which gets its credentials after the lift. Look through the home
  before you run the sandbox again, or `brig rm` it, which deletes a guest
  home that Brig created.
- A record of the end of a boot that Brig could not write leaves the
  revocation in place until you stop the sandbox again.

The lift leaves a lasting revocation in place. A revoke with no scope, of a
sandbox revoked for one boot, makes the record lasting, with its own `by`
and `reason`, and is not answered as `already`. A revoke scoped to a boot,
of a sandbox revoked for good, changes nothing: it is answered as `already`,
with the lasting record, which has no `scope`. A revoke scoped to a boot, of
a sandbox already revoked for one boot, is answered as `already`, and the
record takes its time, `by` and `reason`, so the lift compares the end of a
boot with the latest revoke. `brig broker revoke` always
records a lasting revocation, and `brig broker reinstate` lifts either kind.
`brig broker revoked` shows which kind each one is: `until a fresh boot`
for one scoped to a boot, and `until reinstated` for a lasting one.
The audit lines of a revoke and a reinstatement carry the `scope`, a
revoke that made a record lasting carries `widened=true`, and a boot revoke
that took the place of another carries `renewed=true`.

A broker older than the scope refuses a revoke that carries one with 400,
and removes and records nothing. It answers the lift with 404, which Brig
takes as nothing to lift, since that broker holds no revocation for one
boot.

When brig's secret store does not open, Brig refuses a run with a route
before boot, with exit `6`. A store that stops opening after the boot
reaches the broker instead. Each route then answers 502, ending in "brig's
secret store is not available on this host", with `check=credential`, and
reaches no upstream. The broker tries the store again on each request, and
`broker.log` says why it did not open.

Brig does not restart a broker that exited. The `BROKER` row says it is not
running, and the next run starts a new one. That run registers the sandbox
again with a new key, so an agent still running with a token from the old
broker gets 401 until its next exec. A broker that is alive and does not
answer on its control socket is named in the row by its pid, with
`broker.log` to read. `brig info --json` gives it `running: false` with its
`pid`, and a broker that is not running no `pid`.

### Grants

A route or an MCP server whose policy sets `credential.grant: required` has
no secret in the store. Its credential is a grant: a value that a process on
the host places with the broker on the control socket, for that one target
of one registered sandbox. The broker keeps the value in memory only and
sends it where it would send a secret.
[Granted credentials](policies.md#granted-credentials) is the policy side.
[Granted credentials](security.md#granted-credentials) says who can place a
grant and what it is bound to.

```bash
printf %s "$TOKEN" | brig broker grant brig-claude-code --route inventory --id inv-1 --expires-in 1h
printf %s "$TOKEN" | brig broker grant brig-claude-code --mcp nofire --id nofire-1 --expires-in 30m
brig broker ungrant brig-claude-code inv-1
```

`brig broker grant` reads the credential from standard input and from
nowhere else: no flag and no environment variable carries it. It strips one
trailing line ending, as `brig secret create` does. It refuses a terminal on
standard input, any flag it does not know and any second operand, and no
refusal repeats what the command line held, since any of it may be the
credential. `--route` or `--mcp` names the target, `--id` names the grant,
and `--expires-in` is how long it lasts, at most 24 hours. The sandbox is
named as the SANDBOX column of `brig ls` names it. The command prints the
grant and never the value:

```
brig-claude-code: grant inv-1 is active for route inventory until 2026-01-02T04:04:05Z. The broker holds it in memory alone; revoke it with `brig broker ungrant brig-claude-code inv-1`
```

`brig broker ungrant` revokes one grant by its id, of a route or of an MCP
server, and prints the answer only when the broker has ended what used it:

```
brig-claude-code: grant inv-1 is revoked. The requests that used it have ended, and the upstream connections opened for it are closed
```

Neither command starts or stops a broker. With no broker running, `grant`
fails with exit `1`, since no sandbox is registered, and `ungrant` says that
the broker holds no grant and exits `0`. A refusal of the broker is printed
in its words, with exit `1`:

```
brig: the credential broker refused: sandbox brig-claude-code has no grant inv-1
```

A tool that manages the host sends the [control calls](#control-protocol)
itself. The broker refuses a grant with one line that never holds the value:

| Status | When |
| --- | --- |
| 400 | The sandbox id or the name of the target is not one the broker takes. The body is not one JSON object with `grantId`, `value` and `expiresAt` and nothing else. `grantId` is not 1 to 64 letters, digits, dots, dashes and underscores. `value` is empty, is more than 16 KiB, holds a control character, starts or ends with white space, is not valid UTF-8 or holds U+FFFD, or is a JSON document. `expiresAt` is not an RFC 3339 time, is not after now, or is more than 24 hours ahead |
| 404 | The sandbox is not registered, for its routes or for MCP as the call asks, or it has no route or MCP server of that name |
| 409 | The policy of the target does not set `credential.grant: required`. The `grantId` is live for another target of the sandbox |
| 503 | The broker is stopping |

One grant is live for a target at a time. A second `PUT` for the same target
replaces the first in one step, under any `grantId`: a request finds the old
grant or the new one, never neither. The old grant then ends as a revoked
one does, so a request in flight on it is cut. A `grantId` names one grant
of a sandbox, because the revoke call names a grant by its sandbox and id
alone.

A grant ends in one of these ways, and each end does the same work: the
target answers `check=grant.missing` from the next request on, the requests
in flight on the grant end, and every upstream connection opened with it is
closed, idle or in use. The broker gives each grant a connection pool of its
own for that, so no connection that carried one grant's credential carries a
request of another. The broker clears its copy of the value once the last
request that held it is done.

| What ends it | Audit line |
| --- | --- |
| `DELETE /sandboxes/<id>/grants/<grantId>`, which `brig broker ungrant` sends | `msg=grant.revoke cause=call` |
| Its `expiresAt` passes. No call is needed. A request that arrives at or after the expiry is refused by the clock, whether or not the broker's timer has run yet | `msg=grant.expire` |
| Another grant is placed for its target | `msg=grant.revoke cause=replaced` |
| The registration it was placed for goes: `brig stop`, `brig rm`, a revocation of the sandbox, a fresh boot, or a registration of other routes or servers under the same name | `msg=grant.revoke cause=sandbox` |
| The broker stops. A grant is in no file, so the next broker starts with none | `msg=grant.revoke cause=stop` |

A request that is in flight when its grant ends gets a 502 with
`check=grant.ended` when the answer had not started. An answer that had
started, such as an event stream, is closed, and its line keeps the status
of the upstream with `check=grant.ended`. An MCP call in flight ends with
`verdict=error`. The revoke call answers `{"state": "revoked"}` after all of
that is done. A request can stay blocked in a write to a guest that stopped
reading, so the broker bounds that write at 500 ms once the grant ended. If
a request has still not ended after 5 seconds, the call answers 504 and says
so. The grant is revoked and its connections are closed all the same.

A grant goes with the registration it was placed for. A grant for a route
goes with the routes of the sandbox, and a grant for an MCP server with its
MCP registration, so removing the routes alone keeps the grant of an MCP
server until its own registration goes. `brig stop`, `brig rm` and a
revocation remove both. The same registration again changes nothing, as
[the control protocol](#control-protocol) says, so it keeps the grants too:
every `brig sh` and exec into a running sandbox registers it again with the
same routes, and would otherwise drop the grant each time. A registration
of other routes that the broker refuses, such as one that names a route
twice, changes nothing either: the registration before it keeps serving,
and its grants stay. A registration that the broker takes and then cannot
open a socket for is answered 500: the broker removes the routes of the
sandbox, and the grants of those routes go with them. The broker knows a sandbox by its name and knows no
boot of it. See [Granted credentials](security.md#granted-credentials) for
what follows from that.

A grant is used only by the registration it was placed for. The broker
numbers each registration it takes, records the number on the grant, and
checks it for each request against the registration the request was
authorized under. The two differ in one case. A guest can hold a request on
its body for up to 60 seconds, and an MCP call for up to 10 seconds, after
the broker has checked its token. If the sandbox is registered again
meanwhile, with the route or the server of the same name at another address,
and a grant is placed for that registration, the held request still has the
old address in hand. The broker refuses it with 403 and
`check=grant.registration`, sends nothing upstream, and leaves the grant
live for the registration it was placed for.

A grant is placed only for a sandbox that is registered, so the order is:
run the sandbox, then place the grant. Until then the target answers 403
with `check=grant.missing`.

### The end of a route

A deployment can relax a lease for a limited time, so that routes apply
that would not otherwise. The registration gives each such route a
`notAfter`, an RFC 3339 time. The broker ends the route then by itself,
with no `brig` running. From that instant on it refuses the route's
requests, and refuses to mint a session token for it. A route with no
`notAfter` has no end. A `notAfter` more than 8 hours ahead is refused with
400.

`POST /sandboxes/<id>/routes/end` ends named routes of a registered sandbox
now, ahead of their `notAfter`. A route ended this way stays ended when the
clock of the host is set back. The call refuses a route with no `notAfter`
with 400, because nothing would say when its record can go. To end such a
route, [revoke the sandbox](#revocation).

Either way, only that route ends. The sandbox stays registered with its key,
so its other routes and their tokens keep working. A request to the ended
route gets a 403 with `check=route.ended` that says why:

```
brig broker: route npm: the route's relaxation ended at 2026-01-02T03:04:05Z
```

Only a request with a token the broker minted for the route gets that
answer, and an expired one counts. Any other token gets the 401 it always
got. A passthrough route has no token, and answers every request that
arrives where the sandbox does.

The broker records each end in `routeends.json` before it answers, flushed
to disk as `revoked.json` is, and the next broker reads it at start. A
registration that it cannot record is a 500, and registers nothing new. An
end that it cannot record is a 500, and the route is refused only until the
sandbox registers again. A broker that cannot read the file does not start.

The record is of the sandbox, the policy and the route name. A registration
is held to it as follows:

- With the same `notAfter`, or with none, the route keeps its record. A
  route that ended stays ended, before its `notAfter` as well.
- With another `notAfter`, the route has a new relaxation, and the new time
  replaces the record.
- A route of the same name from another policy is another route, and the
  record does not hold it.

A changed `notAfter` alone is not a new registration, so the tokens of a
running agent stay valid. A route that has ended is not checked at
registration, so its lapsed login does not refuse the routes beside it. The
answer then names no region or identity for a route that vends.

`DELETE /sandboxes/<id>` keeps the records, and so does a revocation. Brig
sends that `DELETE` before every boot, so a record dropped there would bring
back a route that was ended early. `brig stop` and a fresh boot do not clear
them either, whether or not a broker is running.

The broker keeps each record until 8 hours after its `notAfter`. It drops the
expired ones when it starts and each time it writes the file, and holds no
registration to one. The 8 hours keep a route ended when a late registration
carries no `notAfter`, or when the clock is set back by less than that. A
record left behind can therefore refuse a registration of its route with no
`notAfter` until then, at most 16 hours after the `notAfter` was registered.
After that, such a registration serves the route with no end. A registration
with another `notAfter` does not wait for it.

The exception is a route with a record that moves to a mode a divert handler
serves, any mode but `endpoint` and `host`. That handler would serve the
route past its end, so the broker refuses every registration of the sandbox
that has the route in that mode with 400, with or without a `notAfter`,
until the record expires. When the registration carries no `notAfter`, the
refusal says when that is, in UTC. A registration with the route in mode
`endpoint` or `host` does not wait.

These limits apply:

- A request that passed the checks before the end runs to its end, a
  streaming answer included.
- Keys that a route that vends handed out before the end work until they
  expire. See [Routes that vend](#routes-that-vend).
- The broker ends only a route that it serves at `brig.internal`, in mode
  `endpoint` or `host`. It refuses a `notAfter` on any other route, and a
  call to end one, with 400.

Each route that the call ends writes an audit line, `msg=end-route`, with
the `sandbox`, the `route`, and the `by` and `reason` of the record. It
carries `already=true` for a route that had ended before.

### The port

The broker picks a free loopback port at first start and writes it to
`port`. Every later start binds that port and no other. If another process
holds it, the broker does not start, and Brig refuses the run and every exec
of a routed sandbox:

```
brig: could not register the routes of brig-claude-code with the credential broker: another process holds the credential broker's port, 127.0.0.1:52546, so brig refuses the run. ...
```

While the broker is down, any local process can bind its port, another
user's included on a host several people use. `brig doctor` then fails its
`broker` row and names the process that holds the port.

A broker started with `--listen` has no loopback port. It serves the routes
on the address it was given, and it neither reads nor writes `port`. A `port`
file left in the directory by an earlier start is left as it is.

`BRIG_BROKER_BIN` names a `brig-broker` to run instead of the one beside
`brig`, then on `PATH`.

### Files

Everything is in `~/.brig/host/broker`, or `host/broker` under
`BRIG_STATE_DIR`. Brig and the broker refuse the directory when it is a
link, belongs to another user, or is open to the group or to others. Every
file is created `0600`.

| File | What it holds |
| --- | --- |
| `hostkey` | 32 random bytes, drawn at first start. Each sandbox key is derived from it. Only the broker reads it. It is never on a command line or in a log |
| `mcpkey` | 32 random bytes, drawn at first start. Each sandbox's MCP key is derived from it. It is not `hostkey`, so an MCP token and a route token each fail where the other is checked. Only the broker reads it |
| `ca.pem`, `ca.key` | The brig CA of this host. See [Transports](#transports). A `ca.key` that is not the key of `ca.pem` is refused at start. Remove both, and the next start creates a new pair |
| `control.sock` | The control socket |
| `broker.pid` | The pid of the running broker and its start time |
| `broker.lock` | Held by the running broker. A second one exits |
| `revoked.json` | The revoked sandboxes, with when, by whom and why. See [Revocation](#revocation) |
| `routeends.json` | When the routes that end do so, or did. See [The end of a route](#the-end-of-a-route) |
| `port` | The loopback port, written by the broker at first start and bound at every start after. See [The port](#the-port). A broker started with `--listen` neither reads nor writes it |
| `start.lock` | Held by `brig` while it starts the broker |
| `audit.log`, `audit.log.1` | The [audit line](#audit-line) of every request and of every diverted connection. Rotated at 64 MiB, one previous file kept |
| `divert/<hash>.sock` | The divert socket of a sandbox that reaches `brig.internal`, 0600 in a 0700 directory. `<hash>` is the first 12 hex digits of the SHA-256 of the sandbox id. It is removed with the sandbox and when the broker stops |
| `broker.log`, `broker.log.1` | The broker's own output, rotated the same way. What the broker writes to stderr, a panic included, moves to the new file with each rotation |

### Control protocol

Brig talks to the broker over HTTP on `control.sock`, with JSON bodies. A
request with a field the protocol does not have is refused with 400, and so
is a sandbox id that is not 1 to 255 letters, digits, dots, dashes and
underscores. 255 bytes is the longest name of a directory.

| Request | Body | Answer |
| --- | --- | --- |
| `POST /sandboxes` | `{id, profile, routes: [{policy, route, notAfter}], brigInternal, address, uid}` | `{divertSocket, ca, regions, vends}`. `notAfter` is optional, and is when the broker ends the route. A zero time, one more than 8 hours ahead, or one on a route the broker cannot end, is a 400. So is a route with an end on record, with or without `notAfter`, that now has a mode a divert handler serves, since that handler would serve it past its end. A broker older than `notAfter` refuses a registration that carries it with a 400. See [The end of a route](#the-end-of-a-route). A revoked sandbox is refused with 403 and `X-Brig-Refusal: revoked`, before any route is checked. So is a request whose `X-Brig-Secret-Store` header, the caller's three secret store settings as a query string, selects another store than the broker's: with 409 and `X-Brig-Refusal: store`. A header that does not parse is a 400, and a request without it is not checked. The broker expands each route again, so a credential lifecycle comes only from a preset. `regions` and `vends` name, for each route that vends, the region of its AWS profile and the identity it hands out. A check of such a route that fails is a 424. See [Routes that vend](#routes-that-vend). So is a mint that fails for a `gcp` route whose secret is a gcloud pointer. See [Minted tokens](#minted-tokens). The same registration again changes nothing, so the tokens of a running agent stay valid. Other routes under the same id are a new registration with a new key. `brigInternal` is the address the guest resolves `brig.internal` to. The answer then names the divert socket and the CA certificate. See [Transports](#transports). `address` is the sandbox's own IP, for a broker started with `--listen`. The answer then carries the CA certificate and no divert socket. `uid` is the UID of the pod with that address. A second sandbox with the same address is refused with 409, unless both registrations carry a `uid` and the two differ. Then the second one replaces the first. See [Running the broker on a node](#running-the-broker-on-a-node) |
| `DELETE /sandboxes/<id>` | | `{removed, remaining}`. The divert socket of the sandbox is closed and removed, unless a guest service holds it. Either way, the route requests and route connections in flight on it end |
| `DELETE /services/sandboxes/<id>` | | `{removed, remaining}`. Drops the sandbox from every guest service. Its service tokens fail from the next request on. The divert socket is closed when its routes do not hold it. Either way, the service requests in flight on it end. `remaining` counts the sandboxes registered for routes or for a service |
| `DELETE /services/<kind>/sandboxes/<id>` | | `{removed, remaining}`. Drops the sandbox from the guest service of `kind` and keeps its other services. Its requests in flight end, though the routes keep the socket. A kind the broker does not serve, or a sandbox not registered for it, is a 404 that says which. Brig takes only those two as nothing to revoke |
| `POST /sandboxes/<id>/revoke` | `{by, reason, scope}`. `by` and `reason` are each at most 256 bytes on one line, and optional. `scope` is empty, for a revocation that lasts until a reinstatement, or `boot`. Any other `scope` is a 400 | `{removed, remaining, already, revocation: {id, at, by, reason, scope}}`. Removes the sandbox as `DELETE` does, drops it from every guest service, and records the revocation in `revoked.json` before it answers. A sandbox revoked before keeps its first record: `already` is then true, `revocation` is that first record, and the `by` and `reason` of this request are not recorded. `already` is absent otherwise. A request with no `scope`, of a sandbox revoked for one boot, replaces that record with a lasting one, and `already` is absent. A request with `scope` `boot`, of a sandbox revoked for one boot, replaces that record with one of its own time, `by` and `reason`, and `already` is true. A record that could not be written is a 500, with the sandbox removed all the same. See [Revocation](#revocation) |
| `POST /sandboxes/<id>/routes/end` | `{routes, by, reason}`. `routes` names at least one route. `by` and `reason` are as in a revoke | `{ended: [{id, policy, route, notAfter, endedAt, by, reason}], already}`. Ends the named routes now and keeps the others. `already` names those that had ended before: each keeps its record, and the `by` and `reason` of this request are not recorded for it. A sandbox that is not registered, or a route it does not have, is a 404 that says which, and then no route is ended. The 404 for a route that a registered sandbox does not have carries `X-Brig-Refusal: no-route`. A route with no `notAfter` is a 400, and then no route is ended either. A broker older than the call answers 404 as well. A record that could not be written is a 500. See [The end of a route](#the-end-of-a-route) |
| `DELETE /revocations/<id>` | | `{reinstated}`, false when the sandbox was not revoked |
| `DELETE /revocations/<id>/boot?before=<time>` | | `{reinstated}`. Lifts the revocation only when its `scope` is `boot` and it was recorded at or before `before`, an RFC 3339 time, and is false otherwise. A lasting revocation stays. A missing or malformed `before` is a 400 and lifts nothing. See [A revocation for one boot](#a-revocation-for-one-boot) |
| `POST /tokens` | `{sandbox, session, route, ttlSeconds}` | `{token}`. At most 12 hours. A route that has ended is a 403 with `X-Brig-Refusal: route-ended` |
| `POST /mcp/sandboxes` | `{id, profile, servers: [{policy, server, source, supplied}], brigInternal}` | `{divertSocket, ca}`. Registers the MCP servers of a sandbox, apart from its routes. The broker expands each server again, so a preset's `url` and `inject` come from the preset, and a server that names a different `url` or `inject` beside a preset is a 400. `source`, `{url, args}`, is a credential the build supplies: the broker runs `brig mcp-credential <args...> <url>`, the `brig` beside its own executable, and sends the token it prints to `url` alone. A `source` on a server with no preset, with a `url` a policy could not name, or with no `brig` the broker may run is a 400. A sandbox with no server, a name used twice, or no `brigInternal` is a 400. A first registration of a preset server with neither a credential nor a `source` is a 400. A broker started with `--listen` or `--secret-dir` refuses a `source` with a 400. The same registration again changes nothing, so the token of a running agent stays valid. A `source` is not part of what makes it the same: the same servers with another `source` replace the stored one, and with none keep it, as brigd registers them. `supplied`, `{deployment}`, marks a server as one of a policy the build supplies, such as a host lease, whose credential signs in at `deployment`. A `source` registered with it is stored as that policy's own. A server with `supplied` and no `source` keeps the stored source only when it was stored under the same `supplied`. Over a source stored with none, or under another deployment, it is a 409 with `X-Brig-Refusal: mcp-source`, and the registration held stays as it is: Brig then removes it, and the server is not served. A broker older than `supplied` refuses a registration that carries it with a 400. Other servers under the same id, or another address, are a 409: Brig then removes the registration, which revokes the old token, and registers again. The address must be the one the sandbox's routes use. A revoked sandbox is a 403 with `X-Brig-Refusal: revoked`. `X-Brig-Secret-Store` is checked as for `POST /sandboxes` |
| `PUT /sandboxes/<id>/grants/<route>` | `{grantId, value, expiresAt}`, each required, and no other field. `expiresAt` is an RFC 3339 time | `{grantId, state, expiresAt}`, with `state` `active`. Places the credential of a route whose policy sets `credential.grant: required`, in place of the grant that was live for it. The answer never holds the value. See [Grants](#grants) for the refusals |
| `PUT /mcp/sandboxes/<id>/grants/<server>` | The same | The same, for an MCP server of the sandbox |
| `DELETE /sandboxes/<id>/grants/<grantId>` | | `{state}`, `revoked`. Ends the grant of that id, of a route or of an MCP server, ends the requests in flight on it and closes the upstream connections opened with it, and answers only after that is done. A 404 when the sandbox has no live grant of that id, and a 504 when a request had not ended after 5 seconds |
| `POST /mcp/tokens` | `{sandbox, session, ttlSeconds}` | `{token}`. At most 12 hours. The token carries `session`, and the broker resolves the credential for it, as for a route. A 404 when the sandbox has no MCP server registered, and a 403 with `X-Brig-Refusal: revoked` when it is revoked |
| `GET /status` | | `{pid, port, sandboxes, pending, failing, recovering, placeholder, vending, revoked, vends, services, grants}`. `port` is 0 for a broker started with `--listen`. `revoked` lists each revocation as revoke answers it. Names, and in `placeholder` the number of [placeholder](#placeholder-detection) refusals per sandbox that has one. `pending` is a refreshed secret whose store writes have not all landed. A secret on a read-only store, see [Running the broker on a node](#running-the-broker-on-a-node), is never named, because no write is waiting. `failing` is one whose last refresh failed. `recovering` is one with a [renewal journal](secrets.md#the-renewal-journal) that a stopped broker left, that another broker holds, or that the broker could not read. `vending` is each `<sandbox>/<route>` of a route that vends whose last fetch or check failed, and of a `gcp` route whose last mint failed. `vends` names, per registered sandbox, the identity each route that vends gets: mode, profile, role and session policies, never a key. `services` maps each guest service to its sandboxes. `grants` maps each sandbox to its live grants, each `{grantId, route, expiresAt}` or `{grantId, mcp, expiresAt}`, and never a value |
| `POST /stop` | `{ifIdle}` | `{stopping}`. With `ifIdle`, only when no sandbox is registered for routes or for a guest service |

A broker on its way out answers 503 to a registration or a mint. Brig waits
for it to exit and starts another. It does the same when the broker it found
is gone by the time it registers. Brig waits 10 seconds for an answer. It
waits 30 seconds for a registration, and 130 seconds more for each route that vends:
the broker runs up to four `aws` calls of 30 seconds each for every one. A
token travels only on the control socket to Brig, and from Brig to the guest
in the environment of one exec.

### Server limits

The broker bounds what a guest can hold open. A request header has 10
seconds to arrive, an idle connection is closed after 90 seconds, and the
request line and headers together are at most 16 KiB. A larger request gets
431 before it reaches the handler, and writes no audit line. The broker
holds at most 256 connections at once. A loopback connection names no
sandbox until its request is read, so the bound is for the host and not per
sandbox. The upstream transport has no response-header timeout, because a
model can take minutes before the first byte of an event stream.

### Credentials

The broker reads the credential of a route from Brig's own store, the login
keychain on macOS, on every request. A secret with a lifecycle, such as
`claude-credentials` under the `claude-code` preset, has one cache in the
broker. The cache refreshes it and writes it back, as
[Renewal on the host](secrets.md#renewal-on-the-host) describes, so two
sandboxes that share it share one refresh.

A broker on a Kubernetes node reads the files of a mounted Secret instead.
See [Running the broker on a node](#running-the-broker-on-a-node).

A route with `credential.grant: required` reads no store. Its credential is
the grant that is live for it, held in the broker's memory. See
[Grants](#grants).

The broker reads the keychain with `security`, from its own session. Measured
on macOS 26: a process in a new session, whose parent had exited, read a
keychain item of the login session with no prompt. A broker started from an
SSH session can only read an unlocked keychain. A read that fails is a 502.

A route that vends holds no credential in the store. Its secret points at an
AWS profile, and the broker runs the host's `aws` CLI. A `gcp` route's
secret can point at a gcloud configuration in place of a token, and the
broker runs the host's `gcloud` CLI. See [Routes that vend](#routes-that-vend)
and [Minted tokens](#minted-tokens).

## Running the broker on a node

On a Kubernetes node the broker has no keychain, no Secret Service and no
host `aws` CLI. `brig-broker` takes flags for that case. They are for a node
daemon that a shim of the platform starts and registers sandboxes with. Brig
does not pass them, and nothing here changes how `brig` starts the broker on
a workstation.

| Flag | What it does |
| --- | --- |
| `--listen <host:port>` | Serves the routes on this TCP address, with TLS, instead of on a loopback port |
| `--secret-dir <path>` | Reads every credential from the files of this directory, one file per secret, instead of from Brig's secret store |

The flags combine. A node broker is usually started with both.

### The address listener

`--listen` replaces the loopback listener. The broker serves the routes on the
address, presenting the `brig.internal` certificate its CA signs, the one the
divert sockets present. It neither reads nor writes `port`, and
`GET /status` reports `port` 0. The divert sockets keep working beside it: a
registration with `brigInternal` or a route mode besides `endpoint` still gets
one.

The broker closes a connection from an IP that no sandbox registered as soon
as it accepts it, before the TLS handshake. Every pod of the cluster can
reach the listener, and such a connection would otherwise hold one of the 256
connections the broker holds open. The TLS handshake runs when the server
first reads a connection, under the 10 seconds a request header has to
arrive. A client that never finishes it is closed then.

A pod does not need a divert socket. It resolves `brig.internal` to the
listener, trusts the CA from the answer to its registration, and sends its
requests to `https://brig.internal/<sandbox-id>/r/<route>`.

The registration says which pod. `address` is the pod's own IP, and `uid` is
the pod's UID. A Kubernetes shim knows both from the pod:

```json
{"id": "pod-7f3a", "profile": "inventory", "address": "10.244.1.17", "uid": "6f1c2a9e-4b7d-4e0a-9c2b-3d5e8f1a7b40", "routes": []}
```

The broker normalizes the IP, so an IPv4-mapped IPv6 spelling reads as the
IPv4 address. It refuses, with 400, an address that is not one IP, that is
unspecified, multicast, loopback or link-local, or that has a zone. A pod
never has a loopback or a link-local address. A connection from one comes
from the node's host network namespace, which every `hostNetwork` pod, the
kubelet and the node's daemons share, so the address would not name one pod.
It also refuses `address` with `brigInternal` or `modes`, which belong to a
divert socket, and `address` on a broker started without `--listen`.

The arrival rule is the one a divert socket applies, with the peer IP of the
connection in place of the socket:

| Request | Answer |
| --- | --- |
| The peer IP is the `address` of the sandbox the path names | Served, and the token is checked next |
| The peer IP is the `address` of another sandbox | 404, `check=arrival`, `arrived=<that sandbox>` |
| The peer IP is no sandbox's `address` | Closed at accept. A connection whose sandbox was removed while it stayed open gets 404, `check=arrival`, before any token is read |

So a pod that holds the token of another sandbox cannot use it, and cannot
tell another sandbox from one that does not exist. The address goes back when
its sandbox registers another one or is removed. The audit line carries the
sandbox the address bound the request to in `arrived`.

Two sandboxes may not register the same `address`. The CNI gives the IP of a
pod that is gone to a new pod, and the shim can miss the removal of the
first, after a crash or a lost watch event. `uid` tells the two pods apart:

| Second registration of an `address` | What the broker does |
| --- | --- |
| Both carry a `uid`, and they differ | Removes the first sandbox and registers the second. The first sandbox's tokens stop working, and `broker.log` names both pods |
| Both carry the same `uid` | Refuses the second with 409 |
| Either has no `uid` | Refuses the second with 409. The first stays bound to the address until it is removed |

The peer IP is what the network delivers, so the rule holds where the pod
network does not rewrite or share source addresses. These are its limits:

- A pod network that puts several pods behind one address, such as SNAT, or
  a pod with `hostNetwork`, cannot be told apart by it.
- A registration has no lifetime, and a pod IP is reused. A shim that does
  not send `uid` leaves a stale registration bound to the IP until it removes
  the sandbox. A token of that sandbox works from the pod that has the IP
  now, for as long as the token lives. The replacement above needs a shim
  that sends `uid`.
- A request carries no client identity besides its token. The TLS is
  server-only, and the source IP is the only binding to the sandbox.

### The secret directory

`--secret-dir` selects a read-only store of files. Each secret is one regular
file named after the secret, and its bytes are the value, a trailing newline
included. The shape is a Kubernetes Secret mounted as a volume: one file per
key. A route's `credential.secretRef.name` names the file.

```yaml
volumes:
  - name: brig-secrets
    secret:
      secretName: brig-credentials
      defaultMode: 0440
```

The broker checks the files and not the directory. The kubelet mounts a
Secret as a root-owned `0755` directory whose entries are symlinks through
`..data`, so no rule about the directory's owner or mode could pass. Each
entry is followed through its links, and these rules apply to what it
reaches. On a request, the broker checks the file it opened, so a rule holds
for the bytes it reads.

When the Secret changes, the kubelet writes the new version, renames
`..data` to it and removes the old one. A read that the rotation catches
between those steps follows the links again, so the request gets the old
value or the new one instead of failing. A broker that starts during a
rotation that keeps every key still opens the directory. When a rotation
removes a key, the key's link dangles for a moment before the kubelet
removes it, and a broker that starts in that moment refuses to start, as for
any dangling link.

The rules:

| Entry | What the broker does |
| --- | --- |
| A regular file that is not world-readable (`mode & 0004 == 0`) | Serves it |
| A regular file that any user on the node can read | Refuses to start, and the error names the file. Set `defaultMode: 0440` on the volume |
| A name inside the secret-name grammar whose link dangles, leads out of the directory, or cannot be stat'd | Refuses to start, and the error names it |
| A regular file the broker's user cannot open | Starts. Each request of a route that needs it fails with 502, and its audit line says `check=credential` |
| A name outside the grammar, such as `ca.crt` (letters, digits, `-` and `_`, starting with a letter; a dot does not fit) | Skips it, and `broker.log` names it once at start |
| A directory, or another entry that is not a regular file | Skips it, and `broker.log` names it once at start |
| A name that starts with a dot, such as `..data` | Ignores it. It is the kubelet's own |

There is no ownership rule. The node broker runs as root, or the Secret's
`fsGroup` makes the files readable to it. A directory that does not open is
fatal, and the broker does not start. A secret that has no file is a 502 on
the route that reads it, with `check=credential`.

The store is read-only. `Create`, `Update` and `Delete` return an error, and
nothing writes to the directory. A secret with a lifecycle is still renewed,
as [Renewal on the host](secrets.md#renewal-on-the-host) describes, with one
difference. The renewed document stays in memory, because there is nowhere to
write it. The broker logs once per secret that it cannot write the credential
back, and serves the value it has. `GET /status` does not name the secret in
`pending`, because no write is waiting. A restart starts from the file again,
and a changed file replaces the held value at the next recheck, within five
minutes. See [The renewal journal](secrets.md#the-renewal-journal).

### What a node broker refuses

A node has no host `aws` CLI and no AWS profile. A broker started with
`--listen` or `--secret-dir` refuses a registration that names a route that
vends, which is a route on the `aws` preset, with 400 at `POST /sandboxes`:

```
sandbox pod-7f3a: route aws vends AWS keys through the host's aws CLI and profile, and a broker started with --listen has neither. Use the platform's own credential vending for this workload
```

The error names the route and the flag. The broker runs no `aws`, keeps no
state for the sandbox, and does not register its other routes. The platform
gives a workload on a node its AWS keys by its own means, such as a role
bound to the pod.

A `gcp` route whose secret is a gcloud pointer is refused the same way, with
400. It runs the host's `gcloud`, and a node has no user login for it. On
GKE, `gcloud` there falls back to the node's own service account, an
identity nobody named for the sandbox:

```
sandbox pod-7f3a: route gcp mints Google tokens through the host's gcloud CLI and login, and a broker started with --secret-dir has neither. On a node, gcloud would mint as the node's own service account. Store a token the platform mints for this workload instead of a gcloud pointer
```

A `gcp` route whose secret is a token is served. A mounted Secret can change
while the broker runs, so a node broker also refuses a pointer at the
request: the answer is 502, `broker.log` carries the error, and `gcloud` does
not run.

The rest of the registration checks are the ones everywhere else. A route
mode the build does not serve, `splice` for one, is refused with 400 and
`route mode splice is not part of this build of brig`. A sandbox with
`address` is refused when it also names `brigInternal` or `modes`, and when
the broker has no `--listen`. `uid` is refused without `address`, or when it
is not letters, digits and dashes, at most 64 of them. A shared `address` is
a 409, unless both registrations carry different `uid` values.

## Routes that vend

A route on the `aws` preset answers the guest itself, and has no upstream.
AWS signs each request with the secret key, so the broker cannot add a
credential to a request on its way out. The guest's AWS SDK asks the route
for keys, as the AWS container credential provider, and calls AWS with them.
[The aws route](security.md#the-aws-route) states what that hands the guest.

The request takes the steps of [Request path](#request-path), with these
differences:

- The session token can be the whole `Authorization` value, with no scheme.
  The AWS SDK sends `AWS_CONTAINER_AUTHORIZATION_TOKEN` that way. Every other
  route answers a token sent that way with 401.
- The route serves its URL alone, with or without a trailing `/`. Any other
  path is a 404 with `check=path`, before `request.allow`.
- `request.allow` of the preset allows `GET` alone.
- The broker resolves the route's secret, a pointer to an AWS profile, and
  answers with keys. Nothing is forwarded.

The answer is the document the AWS SDKs read, with `Cache-Control:
no-store`:

```json
{"AccessKeyId":"ASIA…","SecretAccessKey":"…","Token":"…","Expiration":"2026-10-26T13:04:05Z"}
```

### Fetching keys

The broker runs the host's `aws` CLI, found on its `PATH`:

| Mode | Command |
| --- | --- |
| role | `aws sts assume-role --profile <p> --role-arn <arn> --role-session-name <sandbox-id> [--source-identity <id>] --duration-seconds <s> [--policy-arns arn=<policy>...] --output json` |
| self | `aws configure export-credentials --profile <p> --format process` |
| scoped | `aws sts get-scoped-credentials --profile <p> --policy <json> --scoped-session-description <sandbox-id> --duration-seconds <s> --output json` |

The session name is the sandbox id, cut to 64 bytes, with each character
outside `A-Za-z0-9+=,.@_-` replaced by `-`. The keys come back on stdout. No
key is on a command line, and no error repeats stdout. `aws` gets the
broker's environment with every `AWS_` variable removed. Each call has 30
seconds. A credential with no `Expiration` is refused. `<s>` is the secret's
`--session-duration` in seconds, 1800 by default. `--policy-arns` is passed
only when the secret names session policies, one `arn=<policy>` for each.
`<json>` is the scope policy that the secret stores, and the session
description is the sandbox id, as the session name is. When STS answers
that your session has less than `<s>` seconds left
(`InsufficientSessionLifetime`), the broker runs the same scoped command once
more without `--duration-seconds`, so the keys end with your session. If
those keys would outlive `<s>` seconds, because your session was renewed
between the two calls, it runs the first command again and uses its answer.
No other command fetches the keys of a scoped secret.

The broker holds the keys in memory, per sandbox and route. A request gets
the keys held while they have at least 20 minutes left. Below that, the
broker fetches new ones. Requests that arrive during a fetch wait for it, so
a burst of requests is one call, and each gets the keys as `aws` returned
them. Self and scoped mode can return keys with less than 20 minutes left.
The broker serves those for one minute after the fetch while they are valid,
so it starts a fetch at most once a minute per route. A failed fetch is an error
even when older keys are held, since those are about to expire. After the
secret is imported again with another profile, mode, role, session length,
list of session policies or scope policy, the next request fetches new keys.
A sandbox removed from the broker takes its keys with it.

A fetch that fails is a 502 with `check=vend`:

| Failure | Body |
| --- | --- |
| `aws` reports that the profile's SSO login has expired | names the fix, `aws sso login --profile <p>` |
| No `aws` on the broker's `PATH` | names the AWS CLI v2 install page |
| A scoped secret and an `aws` older than 2.41.2 | names the upgrade to 2.41.2 or later |
| A scoped secret and a profile with no region, so the call reaches the STS global endpoint | names `aws configure set region <r> --profile <p>` |
| Anything else | `brig broker: the credentials of route <route> could not be fetched; see the broker log` |

The error of the last row goes to `broker.log`, with the sandbox and the
route, and never to the guest or to the audit log. It can name paths of the
host.

### Registration

A broker started with `--listen` or `--secret-dir` refuses a route that vends
at registration, before any of this. See
[What a node broker refuses](#what-a-node-broker-refuses).

A registration checks every route that vends before the broker answers,
also when it is the same registration again. The broker resolves the secret,
fetches keys when those it holds have less than 15 minutes left, and reads
the profile's region. So a new run that cannot get AWS credentials is
refused at its start, and not at the agent's first AWS call. An exec into a
registered sandbox whose held keys have 15 minutes or more left fetches no
keys, so a lapsed SSO login does not refuse it.

A check that fails is a 424 with `X-Brig-Refusal: credential`, and the body
`route <name>: <message>`. Brig refuses the run or the exec with exit `6`
and the broker's words. A 424 without the header is not read as a
credential to fix. A sandbox that
was not registered before leaves nothing behind. One that was keeps its
registration, and `GET /status` names the route in `vending` until a fetch
works.

The answer names, for each route that vends, the region and the identity.
Brig hands the region to the guest as `AWS_REGION` and
`AWS_DEFAULT_REGION`, and refuses the run when the answer names none. It
prints one line per route, which `-q` hides:

```
brig: route aws: AWS role arn:aws:iam::111122223333:role/brig-coding-agent, assumed from your profile dev
brig: route aws: AWS role arn:aws:iam::111122223333:role/brig-coding-agent with session policies arn:aws:iam::111122223333:policy/brig-read-ec2, assumed from your profile dev
brig: route aws: AWS as your own identity, narrowed by the scope policy in the secret (profile dev)
brig: route aws: AWS as your own identity (profile dev); the sandbox can do what you can
```

While the sandbox is registered, `brig info` names the same identity in its
BROKER row, and `brig info --json` in `broker.vends`. It reads them from
`GET /status`, not from the secret, so it never decrypts the pointer. A
sandbox that is not running has no entry, and `info` names no role.

## Minted tokens

A `gcp` route forwards each request and injects a Google access token, as
[The gcp preset](policies.md#the-gcp-preset) describes. Its secret is either
that token, stored as it is, or a pointer at a gcloud configuration on the
host, which `brig secret import` writes. See
[A gcloud login behind a route](secrets.md#a-gcloud-login-behind-a-route).
For a pointer, the broker mints the token itself. The guest never sees the
token or the pointer.

A pointer is minted on a route with `services` alone. On any other route the
broker answers 502 with `check=credential.gcponly` and sends nothing
upstream, since the pointer names your gcloud configuration and service
account. A broker started with `--listen` or `--secret-dir` mints no pointer.
See [What a node broker refuses](#what-a-node-broker-refuses).

### Minting a token

The broker runs the host's `gcloud` CLI, found on its `PATH`:

| Mode | Command |
| --- | --- |
| impersonate | `gcloud auth print-access-token --configuration <c> --impersonate-service-account <email> --format=json --no-log-http --verbosity=error` |
| self | `gcloud auth print-access-token <account> --configuration <c> --format=json --no-log-http --verbosity=error` |

The token comes back on stdout. No token is on a command line, and no error
repeats stdout. `gcloud` gets the broker's environment without the variables
that pick an identity or set HTTP logging or the log level, and with prompts
turned off. Each call has 30 seconds.

`gcloud` does not print when the token expires. The broker POSTs the token
in a form body to `https://oauth2.googleapis.com/tokeninfo`, from the host,
and reads `expires_in` and `email`. It does not follow a redirect, and the
call has 10 seconds. A token with no `expires_in` is refused. In
impersonate mode, a token whose `email` is missing or is another identity is
refused. gcloud mints an impersonated token with the `userinfo.email` scope,
so tokeninfo names the service account (checked with gcloud 591). In self
mode, `<account>` is the account the import recorded, and a token whose
`email` is missing or is another account is refused. A user login's token
carries the `userinfo.email` scope, so tokeninfo names its account.

The broker holds the tokens in memory, per sandbox and route, and writes none
to the store, to a file or to a log. A request gets the token held while it
has at least 2 minutes left. Below that, the broker mints a new one.
Requests that arrive during a mint wait for it, so a burst of requests is
one call. A request that gives up does not stop the mint, which fills the
cache for the next one. `gcloud` hands back its own cached token until that
token is close to its expiry, so a mint can return one with less than 2
minutes left. The broker serves it for one minute after the mint while it is
valid. A failed mint is an error even when an older token is held. After the
secret is imported again with another configuration, mode or service
account, the next request mints a new token. A sandbox removed from the
broker takes its tokens with it.

The token lives as long as `gcloud` makes it, about an hour. Brig does not
set its lifetime.

A mint that fails is a 502 with `check=credential`:

| Failure | Body |
| --- | --- |
| `gcloud` reports that the configuration's login must be done again | names the fix, `gcloud auth login --configuration <c>`, or in self mode `gcloud auth login <account> --configuration <c>` |
| `gcloud` reports that your account may not impersonate the service account | names the role it needs, `roles/iam.serviceAccountTokenCreator` |
| No `gcloud` on the broker's `PATH` | names the Google Cloud CLI install page |
| Anything else | `brig broker: the credential of route <route> could not be minted; see the broker log` |

The error of the last row goes to `broker.log`, with the sandbox and the
route, and never to the guest or to the audit log. `GET /status` names the
route in `vending` until a mint works.

An upstream 401 goes back to the guest. See
[Retry after a 401](#retry-after-a-401).

### Registration of a gcp route

A registration checks every `gcp` route whose secret is a pointer, after the
routes that vend, also when it is the same registration again. The broker
resolves the secret and mints a token when the one it holds has less than 2
minutes left. So a new run on a lapsed gcloud login is refused at its start,
and not at the agent's first Google call. A `gcp` route whose secret is a
static token runs no `gcloud`, and a secret that does not resolve is left to
the request, as on any route.

A check that fails is a 424 with `X-Brig-Refusal: credential` and the body
`route <name>: <message>`, as for a route that vends. Brig refuses the run
or the exec with exit `6`. A sandbox that was not registered before leaves
no tokens behind. One that was keeps its registration, and `GET /status`
names the route in `vending` until a mint works.

The message goes to `brig` on the host, not to the guest, so it can quote
`gcloud`'s stderr, clipped, where a request in the guest gets only the
fixed text of the table above.

## Route modes

A route's `mode` says how the tool in the guest reaches it. `endpoint`, the
default, points the tool at the route URL. The broker adds the credential
and sends the request upstream on a TLS connection of its own.

An `endpoint` route can never:

- leave the tool as it is. The tool is pointed at the route URL, and on
  hull and nerdctl it trusts the brig CA for `brig.internal`.
- serve a tool that pins the upstream's certificate, or that has no setting
  for its endpoint. A `host` route serves a tool of this kind that takes a
  host name, such as `gh`: see [The github-api preset](#the-github-api-preset).
- keep one session from the tool to the upstream. There are two: the
  tool's to the broker, and the broker's to the upstream.
- leave a request untouched. The broker reads and forwards every request.

`host` is an `endpoint` route that the guest reaches at its own name,
`https://<route>.brig.internal`, for a tool that takes a host name and no
path. The name of a `host` route is a DNS label: at most 63
characters, and it does not end with a dash. The broker takes the route from
the host label and the sandbox from the divert socket, and forwards the whole
request path. A `host` route is reached at its name only: the path form
`https://brig.internal/<sandbox-id>/r/<route>` is a `404` with
`check=route.mode`, and so is a host name that names an `endpoint` route. The
runtime answers the name with the `brig.internal` address, and the upstream
of a `host` route is not diverted. `host` runs where `endpoint` runs.

This build of Brig serves the `endpoint` and `host` modes alone. A policy
that names another mode still parses. `brig policy check` refuses the route, and a run
refuses it before boot with exit `7`:

```
brig: policy claude-relay (route anthropic) declares a route in mode relay: a policy applies to this sandbox, and hull on hvi cannot enforce the route mode relay: route mode relay is not part of this build of brig. Use mode: endpoint, or detach the policy. brig will not boot a sandbox under a policy nothing enforces
```

A route in mode `endpoint` or `host` is refused where its run path cannot reach the
broker:

| Where | What is refused |
| --- | --- |
| `brig policy check` | a route that the run would refuse, on the runtime and hypervisor the run would use. It prints a row per run path and exits non-zero |
| `brig run`, `brig sh` and `brig plan` | a route on hull on `vz` or `qemu`, on docker, on hull or nerdctl with no network, or on a hull whose gateway takes no `--divert`. A route that vends on a hull whose gateway cannot divert `169.254.170.2`. Nothing is started, and Brig exits `7`. See [Route mode answers](runtimes.md#route-mode-answers) |

`brig info` names the modes the run path serves in its `BROKER` row.

## Transports

`brig info` names the transport in its `BROKER` row.

| Transport | Runtime | Route URL |
| --- | --- | --- |
| `brig.internal` | hull on `hvi`, hull on Linux, nerdctl with urunc | `https://brig.internal/<sandbox-id>/r/<route>`, or `https://<route>.brig.internal` for a `host` route |
| link-local | hull on `hvi`, hull on Linux, nerdctl with urunc, for a route that vends | `http://169.254.170.2/<sandbox-id>/r/<route>` |

**brig.internal.** TLS to a name only Brig serves, with the brig CA trusted
in the guest. At first start the broker creates the CA, an ECDSA P-256 key in
`ca.key`. Its name constraints permit `brig.internal` and exclude every IP
address, so a guest that trusts it trusts no other site. The broker signs a
certificate for `brig.internal` and `*.brig.internal` at every start, and
that key stays in memory. A broker that runs for 23 days signs a new one.

The name resolves to the sandbox's own gateway, and its port 443 reaches the
broker through the sandbox's divert socket:

| Runtime | Name | Port 443 | Other ports of the address |
| --- | --- | --- | --- |
| hull on `hvi` and hull on Linux | a `--host` record of the gateway's address on `hull network-gateway` | a `--divert` of the address to the divert socket | reset. The gateway never dials its own address |
| nerdctl | a record the egress resolver answers with the bridge's address, whatever the policy | the sandbox's nftables table redirects it to the relay of the resolver. See [Routing brig.internal](policies.md#routing-briginternal) | refused by the table |

The broker learns the address when Brig registers the sandbox. A diverted
connection to it is served as `brig.internal` and never dialed. The broker
completes the TLS handshake with the `brig.internal` certificate, offers
HTTP/1.1, and hands the connection to the route handler of the loopback
port. Each request carries the sandbox whose socket it arrived on. The
arrival check refuses a request for another sandbox with `404` and
`check=arrival`, before the sandbox is looked up or a token is read, so a
guest cannot tell another sandbox from one that does not exist. A sandbox
registered for `brig.internal` is refused on the loopback port the same way.

Brig writes the CA certificate into the guest after the boot, and again on
every exec, through stdin. The broker hands it over at registration, and Brig
refuses anything but one certificate of a CA constrained to `brig.internal`.
The key never leaves the broker. The guest gets two files, root's and 0644,
and its own trust store is left as it is:

| File | What it holds | Variables |
| --- | --- | --- |
| `/brig/ca/brig.pem` | the CA certificate | `NODE_EXTRA_CA_CERTS`, which Node adds to its roots |
| `/brig/ca/bundle.pem` | the image's own roots, then the CA | `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`, which replace a client's roots |

The bundle keeps every other site trusted for a client that reads one file.
Brig takes the first of `/etc/ssl/certs/ca-certificates.crt`,
`/etc/pki/tls/certs/ca-bundle.crt` and `/etc/ssl/cert.pem` that the image
has. An image with none gets the CA alone.

`brig.internal` needs a network of the sandbox's own. hull starts a gateway
for the sandbox whatever the posture. On nerdctl, a run with a route always
takes the `isolated` posture, which gives the sandbox a network of its own.
hull on `vz` and `qemu` takes its network from vmnet, and docker manages its
own bridges, so neither has a gateway to answer the name on. A
run with a route there is refused before boot, with exit `7`.

**The address listener.** A pod has no divert socket. A broker started with
`--listen` serves the same routes on a TCP address, with TLS and the same
`brig.internal` certificate. The registration of a sandbox carries `address`,
the pod's own IP, and the answer carries the CA the pod trusts. The platform
resolves `brig.internal` to the listener. Each request carries the IP its
connection came from, and the arrival check binds it to the sandbox registered
with that IP, as a divert socket binds it to its own sandbox. See
[Running the broker on a node](#running-the-broker-on-a-node).

**link-local.** Plain HTTP to `169.254.170.2` on port 80, the address of
the AWS container credential provider. The AWS SDKs need it:

- botocore, which boto3 and the AWS CLI v2 use, verifies HTTPS to a
  container credential URL with its own CA list. It ignores
  `AWS_CA_BUNDLE`, so it cannot trust the brig CA for `brig.internal`.
- The SDKs take plain HTTP for that URL only to loopback, `localhost`,
  `169.254.170.2`, `169.254.170.23` and `fd00:ec2::23`. They check the host
  as it is written in the URL.

A run with a route that vends diverts that address and port to the
sandbox's divert socket, beside `brig.internal`. A run without one diverts
no link-local address. The broker serves a diverted connection to it in
plain HTTP, with the route handler of `brig.internal`, and never dials it.
Each request carries the sandbox whose socket it arrived on, and the
arrival check applies as on `brig.internal`. The broker closes a connection
to any other port of the address.

On this path the session token crosses the virtual link from the guest to
the host in clear text. The broker serves only a route that vends there,
and answers any other route with `404` and `check=route.cleartext`, before it
reads the token or the credential. So a token of a route that forwards
opens nothing on that path. [The aws route](security.md#the-aws-route)
states the bounds of the token that does cross.

| Runtime | Port 80 | Other ports, and the rest of `169.254.0.0/16` |
| --- | --- | --- |
| hull on `hvi` and hull on Linux | a `--divert` of the address to the divert socket | reset by the gateway |
| nerdctl | the sandbox's nftables table redirects it to the relay of the resolver. See [Routing brig.internal](policies.md#routing-briginternal) | refused by the table under a policy with a default |

No `allow` rule is needed for the address, and Brig adds none under
`default: deny`. On hull, the gateway must take a divert of a link-local
address, which needs hull
[v0.1.0](https://github.com/brig-sh/hull/releases/tag/v0.1.0) or later.
`install.sh` installs the newest hull release unless `HULL_VERSION` pins
another. An older gateway refuses the divert only when it starts, so Brig
asks hull whether its gateway takes the divert before it boots a run with a
route that vends. It refuses an older hull with exit `7` and the remedy
"Upgrade hull, or detach the policy", and a probe with any other answer as
`unknown`. See [Every command Brig
runs](runtimes.md#every-command-brig-runs).

**The divert socket.** The runtime hands a guest connection to the
`brig.internal` address, or to the link-local address, to the divert socket
of the sandbox, instead of dialing it. The diverter connects once per guest
connection, and writes one line first:

```
BRIG-DIVERT/1 <dst-ip> <dst-port> <src-ip> <src-port>\n
```

The addresses are in the form Go's `netip.Addr` prints, IPv6 without
brackets and without a zone. The ports are decimal, with no leading zero.
The line is at most 160 bytes with its newline. After it come the guest's
bytes, both ways, unchanged. The broker writes nothing back before it
serves. It refuses by closing the socket, and the diverter then resets the
guest's connection. Each side passes a half-close on.

The broker holds at most 64 diverted connections of one sandbox open at
once, and 512 of every sandbox together. A connection over either is closed.

## What the guest gets

Brig mints a token per route on every exec and hands the guest the route's
`guest.env`, with `{route.url}`, `{session.token}`, `{route.region}` and
`{route.host}` filled in. A token is never on a command line. A guest that reaches
`brig.internal` also gets the CA variables of [Transports](#transports). Per
preset:

| Preset | Guest environment |
| --- | --- |
| `claude-code` | `ANTHROPIC_BASE_URL=<route URL>`, `CLAUDE_CODE_OAUTH_TOKEN=<token>` |
| `anthropic-api-key` | `ANTHROPIC_BASE_URL=<route URL>`, `ANTHROPIC_API_KEY=<token>` |
| `github-token` | `BRIG_ROUTE_GITHUB_TOKEN=<token>`, and git configuration in `GIT_CONFIG_COUNT` |
| `github-api` | `GH_HOST=github-api.brig.internal`, `GH_ENTERPRISE_TOKEN=<token>` |
| `aws` | `AWS_CONTAINER_CREDENTIALS_FULL_URI=<route URL>`, `AWS_CONTAINER_AUTHORIZATION_TOKEN=<token>`, `AWS_REGION` and `AWS_DEFAULT_REGION=<the region of the AWS profile>`. The route URL is `http://169.254.170.2/<sandbox>/r/<route>` |
| `gcp` | `BRIG_GCP_URL=<route URL>`, `BRIG_GCP_TOKEN=<token>`, `CLOUDSDK_API_ENDPOINT_OVERRIDES_<SERVICE>=<route URL>/<service>/<path>` for each service, `CLOUDSDK_AUTH_ACCESS_TOKEN_FILE=/brig/gcp/token`, a file that holds the token, and, on the `brig.internal` transport, `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE` |

### The github-api preset

`github-api` is a `host` route for `gh`. `gh` takes no API URL for
github.com, so `GH_HOST` names the route and `gh` treats it as a GitHub
Enterprise host, with the token in `GH_ENTERPRISE_TOKEN`. The broker sends
the request to `https://api.github.com` with `Authorization: Bearer` and the
credential. `gh` sends its token as `Authorization: token <token>`. On this
preset only, the broker reads that scheme, case-insensitively, as the session
token. On any other route the scheme is not read and the request is a `401`.
The preset is for `api.github.com`: its path mapping assumes that host, so an
`upstream` that points at a GitHub Enterprise server does not work through it.

The broker forwards only the paths `gh` sends to an Enterprise host:

| `gh` sends | Forwarded as |
| --- | --- |
| `/api/v3` | `/` |
| `/api/v3/<path>` | `/<path>` |
| `/api/graphql` | `/graphql` |

Any other path is a `404` with `check=github-api.path`, before the broker reads
the credential. `request.allow.paths` matches the path `gh` sent, such as
`/api/v3/repos/*` or `/api/graphql`. `request.allow.repos` is refused on this
preset. A path rule cannot tell one GraphQL request from another; to limit
them, use `request.allow.graphql` (see [GraphQL requests](#graphql-requests)).

Select a repository with `gh ... -R <route>.brig.internal/<owner>/<repo>`, such
as `github-api.brig.internal/<owner>/<repo>` for a route named `github-api`,
because the host `gh` knows is the name of the route. git clone and push keep
using the `github-token` route. `gh repo clone` and `gh pr checkout` are not
served by `github-api`, and neither is `uploads.github.com`.

#### GraphQL requests

Most `gh pr` and `gh issue` commands send GraphQL: one `POST /api/graphql`
that can read or change anything the token reaches. `request.allow.graphql`
limits the operation that request carries:

```yaml
request:
  allow:
    graphql:
      queries: [repository]
      mutations: [addComment]
      repos: [brig-sh/brig]
```

| List | Matched against |
| --- | --- |
| `queries` | Each top-level field of a query, through fragments, by field name and not alias. `*` allows any |
| `mutations` | Each mutation of a mutation, the same way. `*` allows any |
| `repos` | The `owner` and `name` of each `repository` field at the root of a query, without ASCII case, and the repository of each node ID a mutation names |

A list that is left out allows nothing, so a route without `mutations` is
read-only. `__typename` is always allowed, and so are `__type` and
`__schema` in a query: they read the schema, not a repository. The broker
refuses subscriptions. With `repos`, `queries` may list only `repository`
and `rateLimit`, because every other root field reaches repositories by a
node ID, a search, a URL or an owner, which `repos` cannot check.

**On a route with `request.allow.graphql`:**

- Only `graphql` governs `/api/graphql`. `methods` and `paths` do not apply
  to it.
- Every other path is the REST API. The broker allows only `GET` and `HEAD`
  there, narrowed by `methods` and `paths`. This stops `gh api -X PUT
  .../merge` from merging a pull request that GraphQL refuses to merge.
- The broker refuses a path that differs from `/api/graphql` only in case, a
  slash, or a segment after it, such as `/api/v3/GraphQL`.

**What the broker reads.** The broker checks the request before it reads
the credential, and refuses a request that it cannot read whole:

- a `POST` of `application/json`, not compressed, with no query string, and
  at most 8 MiB
- one JSON object with only `query`, `operationName` and `variables`, no key
  twice at any depth, nested at most 64 deep, in UTF-8
- a query in the GraphQL specification of October 2021, at most 64 deep and
  50,000 tokens, with no name of an operation, fragment, variable, argument
  or input field twice, no undefined fragment, and no fragment cycle

The broker picks the operation as GitHub does: the one `operationName`
names, or the only one. A repository name must be ASCII, from a string or a
variable, and not a block string.

**Renamed and moved repositories.** GitHub resolves the old name of a
renamed or transferred repository to its new one, so a name that matches
`repos` can reach a repository it never listed. With `repos`, the broker
asks GitHub, with the route's credential, whether each repository exists
under exactly that name (`followRenames: false`) before it forwards the
request. It keeps each confirmation for five minutes for each route.

**Mutations.** A mutation names its target by node ID, such as
`subjectId: "PR_kw..."`, and not by repository. With `repos`, the broker
reads every node ID in each mutation's arguments: each argument or input
field named `id`, `ids`, `inReplyTo`, `allowedActors` or `reviewers`, or
ending in `Id` or `Ids`, except `clientMutationId`, through input objects,
lists, variables and their defaults. It asks GitHub for the repository of each ID with one
`nodes(ids:)` query, with the route's credential, and forwards the mutation
only when every ID belongs to a listed repository. An exact `owner/name`
matches by repository ID, so a renamed repository matches only its current
name. A glob matches the current `owner/name`.

A pull request has two repositories: the base, and the head that
`updatePullRequestBranch` writes to. Both must be listed, so a mutation on
a pull request from a fork is refused unless `repos` also lists the fork.

The broker refuses:

- an ID that does not resolve, or that belongs to no repository, such as a
  user
- an ID field whose value is not a string or a list of strings
- a field that names its target by name or by URL, such as
  `repositoryNameWithOwner` or `subIssueUrl`, since only an ID can be looked
  up. This includes fields such as `homepageUrl` that name no target
- a `headRefName` written as `owner:branch`, which names a branch in a fork;
  use `headRepositoryId`
- a mutation that names no node ID, because nothing ties it to a repository
- more than 100 node IDs in one request

The broker keeps the repository of each ID for five minutes for each route,
so an issue transferred to another repository is seen within that time. The
audit line records each ID and its repository as
`resolved="I_kw...=owner/name"`, and the head of a pull request from another
repository as `PR_kw....head=owner/name`. The refusal sent to the guest does
not name the repository, so a guest cannot use it to learn where a node ID
is.

A lookup that fails, because GitHub cannot be reached or answers with an
error, is a `502` with `check=upstream`, as for a request that cannot reach
its upstream. The cause is on the audit line, not in the response.

A refusal is a `403` that names the rule:

```
brig broker refused this request
policy:  gh-pr-comment
route:   github-api
rule:    spec.routes[github-api].request.allow.graphql
reason:  mutation field "mergePullRequest" is not in the allow list [addComment]
sandbox: brig-7f3a
```

**Which `gh` commands work.** With the example policy and `gh` 2.103:

| Command | Result |
| --- | --- |
| `gh pr list`, `gh pr view`, `gh issue list`, `gh issue view` | Allowed |
| `gh pr comment`, `gh issue comment` | Allowed: `addComment` |
| `gh pr checks` | Refused: its query for the checks selects `node` |
| `gh pr status` | Refused: it asks for the current user with `viewer`, then selects `search` |
| `gh pr merge`, `gh pr create`, `gh issue close` and other changes | Refused, until their mutations are listed |
| `gh api` on a REST path | `GET` alone |

`gh pr checks` works without `repos`, with `node` in `queries`, and `gh pr
status` with `viewer` and `search`.

Because `GH_HOST` names the route, `gh` treats it as a GitHub Enterprise
host. It reads `GET /api/v3/meta`, and before `gh pr checks`, `gh pr
status`, `gh pr merge` and `gh issue view` it asks the schema which fields a
type has, with `__type`. The broker allows both, so the rule that refuses a
command is the one for the fields or mutation the command needs.

To find the fields and mutations a command needs, run it in the sandbox
with `GH_DEBUG=api`, which prints each query. On the host, `gh` talks to
github.com and skips the schema queries.

**What `graphql` does not limit.**

- `repos` limits where a query starts and what a mutation changes, not
  what either reads. A query that starts at a listed repository can follow
  an edge, such as an issue's `parent`, a pull request's `headRepository`,
  or a cross-reference, into another repository. `gh pr view` and `gh issue
  view` select such edges. A mutation's response can select the same edges.
- A closing keyword in a pull request or commit, such as `Fixes
  other/repo#5`, closes an issue in another repository when the pull
  request merges. The broker sees only the text.
- The REST API stays readable on every path that `paths` allows.

For each of these, the token's scope is the only limit. Use a fine-grained
token that covers only the repositories and permissions the agent needs.

A route with `guest.git` points git at the route through the environment,
and writes nothing into the guest home:

```
url.<route URL>/.insteadOf = https://github.com/
url.<route URL>/.insteadOf = git@github.com:
credential.<route URL>/.helper =
credential.<route URL>/.helper = !f() { test "$1" = get || exit 0; printf '%s\n' 'username=x-access-token' "password=$BRIG_ROUTE_GITHUB_TOKEN"; }; f
```

The empty helper resets the list for the route URL, so a helper from your own
git configuration is not asked first. The username is quoted for the shell.
A `GIT_CONFIG_COUNT` the profile already delivers keeps its entries, and the
route's entries are numbered after them.

The secret a route injects stays on the host, whatever the profile binds:

- a `files:` binding of it is dropped
- an `env:` binding whose chain names it is dropped whole, so an ambient
  value cannot stand in for it
- Brig does not read it. The broker does

A run with a `github-token` or `github-api` route also withholds `GH_TOKEN`
and `GITHUB_TOKEN`, whatever secret or variable the profile reads them from.
The route keeps the token on the host, and forwarding it as well would put
the real token in the guest beside the route's session token:

```
brig: not forwarding GH_TOKEN: this sandbox reaches GitHub through route github, which keeps the token on the host
```

The guest's git credential helper reads `GH_TOKEN`. With a `github-api`
route and no `github-token` route, git over HTTPS to github.com gets no
token, and the notice says that git needs a `github-token` route. A preset
route whose `upstream` is not the preset's own does not reach GitHub and
does not count.

A policy bound to one session with `brig policy attach -n` counts. To forward
the token anyway, set `BRIG_FORWARD_GITHUB_TOKEN=1`; Brig then says that the real
token is in the guest beside the route. Without a GitHub route, the shipped
profiles forward `GH_TOKEN` as before, and `brig info` says that a route
would keep it on the host.

A run with a route runs isolated. A run with a route and the `offline`
posture is refused.

## MCP servers

The broker also stands in front of the remote MCP servers of a sandbox. The
guest reaches one at `https://brig.internal/<sandbox-id>/mcp/<name>`, on the
same per-sandbox divert socket as its routes. The loopback port and
`169.254.170.2` never serve it. The code is the `internal/mcpproxy` package,
which does not import the broker, and the broker serves it as one of its guest
services. For what a server
sees and what the tool allowlist does not stop, see
[MCP servers](security.md#mcp-servers). The policy side is
[MCP servers](policies.md#mcp-servers).

An MCP server has its own registration, its own key file, `mcpkey`, and its
own endpoints in the [control protocol](#control-protocol). Revoking it is
the shared revocation of every guest service.

| Part | What it is |
| --- | --- |
| Credential | Read from Brig's store by the secret name of the server's `credential`, and held in the broker's memory. It is sent in the headers that `inject.headers` sets. A server with `credential.grant: required` takes it from its live [grant](#grants) and reads no store |
| Token | `typ` is `brig-mcp`. A route checks for `brig-route`, so a route refuses an MCP token and MCP a route's. The sandbox key is derived by HKDF from `mcpkey`, with the info `brig-mcp:<id>:<nonce>`. The nonce is drawn at registration |
| Revocation | `brig stop`, `brig rm` and a fresh boot remove the sandbox from the broker, routes and services together, with `DELETE /services/sandboxes/<id>`. The next exec after the MCP policy is detached removes the MCP registration alone, with `DELETE /services/mcp/sandboxes/<id>`, and keeps the routes. An exec whose policies name other servers than the registered ones removes the old registration, which revokes its token, and registers again. The next registration draws another nonce, so earlier tokens fail |
| Delivery | `BRIG_MCP_TOKEN`, in the environment of the exec only, passed to the runtime by name. `/brig/mcp/mcp.json` names the variable and holds no token. It is not in argv and not in the guest home |

A request is checked in this order, and each refusal is one line with no
host path:

1. It is not an upgrade or a `CONNECT`. If it is, 400.
2. It arrived over `brig.internal`, on the divert socket of the sandbox in
   its path. If not, 404.
3. The sandbox is registered for MCP servers. If not, 404.
4. It carries a valid MCP token of that sandbox. If not, 401.
5. The path names a server of that sandbox. If not, 404.
6. The body arrives within 10 seconds. If not, 400.
7. The sandbox has fewer than 8 MCP calls in flight. If not, 503 with
   `Retry-After: 1`.
8. A server with `credential.grant: required` has a live grant, placed for
   the MCP registration the call was authorized under. If not, 403, and
   nothing is sent to the server.

The proxy then answers a body over 1 MiB with 413, so a body that large can
get 503 first. It decides on the JSON-RPC method, as
[the policy page](policies.md#what-the-broker-forwards) lists. It sets the
headers of the server and sends `Accept-Encoding: identity`, and answers 502
to a response with any other `Content-Encoding`, because it cannot filter
one it cannot read. It filters `tools/list` in a JSON or an event-stream
response, and drops a message that has both a `method` and an `id`, a
request from the server to the agent. It replaces the credential in a
response with `[redacted]`, in each of the spellings a JSON string can give it.
A call ends after 10 minutes, an answer that is still streaming included.

Of the guest's headers, the proxy forwards `Accept`, `Mcp-Session-Id`,
`MCP-Protocol-Version`, `Last-Event-ID`, and each header that
`inject.headers.allow` names, with only the values it lists. It drops every
other header. It never takes `Authorization`, `Content-Type`,
`Content-Length`, `Accept-Encoding`, `Host`, `Forwarded`, `Via`, `X-Real-Ip`,
`Brig-Sandbox`, or an `X-Forwarded-`, `X-Brig-` or `Proxy-` header from the
guest, whatever `inject.headers.allow` says. To a server on the `nofire`
preset, and to no other, the proxy sends `Brig-Sandbox` with the sandbox's
name: the `<sandbox-id>` that the MCP token was minted for, which is the
`sandbox` of the audit line, such as `brig-7f3a`. The preset file fixes it,
and no policy field turns it on. It is set after `inject.headers`, so a
`set` entry cannot send a value of its own.

### A credential the build supplies

A server registered with a `source` takes its token from a helper, the
`brig` in the directory of the broker's resolved executable. The broker runs
it as `brig mcp-credential <args...> <url>`, with no input and only the
variables brig passes the broker: those that find your own credentials, and
`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`, their lower case forms,
`SSL_CERT_FILE` and `SSL_CERT_DIR`. brig passes the proxy and trust-store
variables to the broker with a `BRIG_HELPER_` prefix, and the broker gives
them their own names in the helper's environment alone. Under their own
names, Go would use them for the broker's own connections, which carry route
credentials. A run is bounded at 30 seconds.

When a run registers, the broker checks the helper. It must be a regular
executable file, not a link. It, its directory and every directory above it
must be owned by you or root. None may be writable by other users, except a
sticky directory that root owns, such as `/tmp`. Group write is accepted only
for root's group and, on macOS, `admin`, whose members can become root. On
macOS an ACL entry that allows a write, `append`, `add_file`,
`add_subdirectory`, `delete`, `delete_child`, `writeattr`, `writeextattr`,
`writesecurity` or `chown` fails the check. The refusal names the path and
the reason. Install `brig` and `brig-broker` in a directory that only you or
root can write, such as `~/.local/bin`.

The broker runs a private copy of the `brig` it verified when the run
registered from the host. The checks above pass a file the sandbox wrote as
you, such as `bin/brig` in a checkout mounted read-write, and a file that is
checked and then run by its path can be swapped in between. So when a
registration with a source arrives, the broker copies the checked file into
`helpers/` in its own directory, which has mode `0700`, names the copy by the
SHA-256 of its bytes and gives it mode `0500`. A run of the helper, which the
guest can trigger, runs that copy and never the original path, and refuses a
copy that is not a regular file of yours with mode `0500`. The next
registration from the host copies the helper in place, so an upgrade works
after the next `brig run`. A copy no registration uses is removed.

The helper prints one JSON line on stdout and exits 0:

| Answer | Meaning |
| --- | --- |
| `{"token": "<t>", "expiresIn": <s>}` | The token, sent in place of `{value}`, and its lifetime in seconds, an integer from 1 to one year. A token with no lifetime, or another one, is an error |
| `{"action": "<text>"}` | The person must do something on the host first. `initialize` is answered with no tools and the text in its instructions, `tools/list` is empty, and any other call gets a JSON-RPC error with the text |

Any other output, or a non-zero exit, is an error for the broker log, with
stderr and never stdout. A `brig` that has no `mcp-credential` verb is named
as a build that does not supply MCP credentials.

The broker keeps a token in memory until 120 seconds before it expires, or
for half its lifetime when that is 240 seconds or less. It keeps an action
answer for 5 seconds. After a 401 it asks the helper for a fresh token and
retries once. Calls refused together share one run, and a token the server
keeps refusing forces at most one run per 10 seconds. A registration that
carries a source drops its cached token, and so does the removal or
revocation of the last sandbox that uses it.

A server with `credential.grant: required` never takes a `source`. Brig
sends none for it, and the broker refuses a registration that carries one
with a 400, so the credential of such a server comes from whoever grants it
and never from the build.

## Audit line

The broker writes one line per request:

```
msg=broker workload=spiffe://brig.local/brig/profile/claude-code/session/refactor sandbox=brig-7f3a route=anthropic method=POST path=/v1/messages status=200 dur=1.8s
```

| Field | What it is |
| --- | --- |
| `workload` | The workload the credential was resolved for. Only a request with a valid token has one |
| `sandbox`, `route` | From the path. For a host route and a gcloud download or upload without the prefix, the sandbox comes from the arrival |
| `method` | The request method, cut to 16 bytes |
| `path` | `<rest>`, without the query, cut to 256 bytes |
| `status` | The status sent to the guest |
| `dur` | The time from the request to the end of the response |
| `check` | The check that refused the request. `body` is a `request.body` refusal or a body that is not JSON, and `tool_use` is a denied tool call that the broker rewrote in the answer |
| `arrived` | The sandbox whose divert socket the request arrived on, or, on the address listener, the sandbox registered with the IP of its connection. A request on the loopback port has none, and so does one from an IP no sandbox registered |
| `policy`, `rule`, `reason` | The refusal of a `request.allow` miss, and of a `request.body` refusal, which shares these three fields. A `request.body` refusal has `check=body`, and `reason` is `model=<name>`, `max_tokens=<n>`, `tool=<name>`, `text` or `path`. `check=tool_use` is written once per denied `tool_use` block that the broker rewrites, with `reason=tool=<name>` |
| `dropped.<header>` | The number of values that `inject.headers.allow` dropped. On a route with `request.body.tools`, `dropped.anthropic-beta` also counts the tool betas the broker drops |
| `cert` | The fingerprint of the client certificate that the connection of the request presented, `sha256:` and 16 hex digits. Only on a route with `inject.tls.clientCertificate` |
| `cert.notAfter` | The expiry of that certificate, in UTC. Written with `cert` |
| `renew` | After an upstream 401: `retried`, `failed`, `interval` when a renewal was forced for the secret less than a minute before, or `body` when the body was not kept for a retry |
| `where`, `encoding` | Where a [placeholder](#placeholder-detection) was found and how it was spelled. The `path` field of that line is `[redacted]`, and so is `method` when the token was in it |
| `placeholder` | `partial` when only the start of the body was scanned |
| `vended` | The access key id a route that vends answered with. Never the secret key or the session token |
| `grant` | The id of the grant whose value the request used. Only on a route with `credential.grant: required`, and never the value |

An MCP request writes `kind=mcp` in place of `route`, with these fields:

| Field | What it is |
| --- | --- |
| `sandbox` | The sandbox whose divert socket the request arrived on, or the one the broker recorded for it |
| `path` | The sandbox that the request path names, cut to 64 bytes |
| `server` | The server, from the policy, cut to 64 bytes |
| `method` | The JSON-RPC method, cut to 64 bytes |
| `tool` | For `tools/call`, the tool, cut to 64 bytes |
| `verdict` | `forwarded`, `refused:tool`, `refused:method`, `refused:batch`, `refused:parse`, `refused:params`, `refused:server-request`, `refused:encoding` or `error` |
| `status`, `dur` | As above |
| `check` | On a request refused before the proxy: `upgrade`, `arrival`, `sandbox`, `token`, `server`, `read`, `busy`, `grant.missing` or `grant.registration` |
| `grant` | The id of the grant whose value the call used, and never the value |

An MCP line never holds the arguments or results of a call, a header value
or the token.

The line never holds a credential, a token, a header value or a body.

The line never holds the client key.

A grant writes one line when it is placed and one when it ends:

```
msg=grant sandbox=brig-7f3a route=inventory grant=inv-1 expires=2026-01-02T04:04:05Z
msg=grant.revoke sandbox=brig-7f3a route=inventory grant=inv-1 expires=2026-01-02T04:04:05Z cause=call
msg=grant.expire sandbox=brig-7f3a kind=mcp server=nofire grant=nofire-1 expires=2026-01-02T03:34:05Z
```

| Field | What it is |
| --- | --- |
| `sandbox` | The sandbox the grant is for |
| `route`, or `kind=mcp` and `server` | The target, named as the line of a request names it |
| `grant` | The id of the grant |
| `expires` | Its expiry, in UTC |
| `cause` | On `grant.revoke`, what ended it: `call`, `replaced`, `sandbox` or `stop`. See [Grants](#grants) |

None of the three lines holds the value.

A diverted connection writes one line of its own when it ends. On
`brig.internal` and `link-local`, the requests it carried have lines of their
own beside it:

```
msg=divert sandbox=brig-7f3a dst=198.18.1.1:443 transport=brig.internal dur=41s
```

| Field | What it is |
| --- | --- |
| `sandbox` | The sandbox of the divert socket |
| `dst` | The address and port the guest dialed |
| `transport` | `brig.internal` for a connection to the sandbox's `brig.internal` address, `link-local` for one to `169.254.170.2` |
| `check` | Why the connection was not served: `preamble`, `capacity`, `capacity.host` or `port`, on `brig.internal`, `brig.internal.port`, `tls` or `stopping`, and on `link-local`, `link-local.port` or `stopping` |

Anything on the host that reaches the broker's port can send it a request.
So the line of a request whose token has not verified carries only
`method`, `status`, `dur`, `check` and `arrived`, and nothing the sender
wrote into the path. Measured on a Mac, a flood of 200,000 such requests
with 8 KiB paths in 5 seconds wrote 21 MB. The broker rotates `audit.log`
to `audit.log.1` at 64 MiB and keeps that one previous file, so the two take
at most 128 MiB. A log
that cannot rotate keeps its file, says so once on stderr, which is
`broker.log`, and tries again at the next line.
