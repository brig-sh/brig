# Terminal wire format, version 1

## Who signs what

| Statement | Signed by | Checked by |
|---|---|---|
| `brig.managed-host-command/v1` | Control Room, lease key | Host |
| `brig.terminal-attach-grant/v1` | Control Room, lease key | Host |
| `brig.terminal-host-connect/v1` | Host, enrolled key | Relay |
| `brig.terminal-host-hello/v1` | Host, enrolled key | Browser |

**The relay signs nothing and holds no signing key.** It carries the grant, the
hello and the frames. The API gives the browser the host's public key in the
attach answer.

Every statement is canonical JSON, signed with `mldsa87-ecdsa-p384` over the
exact bytes sent. Times are RFC 3339, UTC, whole seconds. Binary values are
padded standard base64, except `nonce`, which is 32 base64url characters (24
random bytes) as in v0. A reader checks the signature first, then the type,
then the exact key set. It refuses a missing key, an extra key, a repeated key
and bytes that are not canonical. Bytes that are not one JSON object with a
text `type` are `malformed`, and so is every fault after the type. A `type`
that is not the one expected at that place is `unsupported_version`. A
`connector` is a UUID.

The account is in no statement and no frame. The Control Room takes it from
the signed-in principal or from the connector.

### Sockets

Both sides connect to the relay with the subprotocol `brig-terminal.v1`. A
binary message is one frame. A text message is one JSON object with `type`:

| `type` | On | From | Further keys |
|---|---|---|---|
| `ticket` | browser socket | browser | `ticket`. First message, within 5 s |
| `connect` | host socket | host | `statement`, `signature`. First message, within 5 s |
| `grant` | host socket | relay | `statement`, `signature`. The first grant and each renewal |
| `hello` | both | host, then relay | `attachment`, `statement`, `signature` |
| `detach` | host socket | relay | `attachment`. The browser's socket is gone |
| `closed` | both | host or relay | `attachment`, `reason`, a word of "Refusal words" |
| `drain` | both | relay | none. Connect again, to any replica |

The browser's `Origin` must be the web page's exact origin. No ticket or key
is in a URL.

The host opens one socket for each session, after it starts the first
generation, and keeps it until the boot ends. It sends its agent key as the
bearer token. Its first message is a `brig.terminal-host-connect/v1` statement:
`type`, `connector`, `session`, `boot_id`, `audience` (the relay's host name),
`issued_at`, `nonce`. The relay takes one that is issued at most 60 s
before or after its own clock, for its own host name in lower case, once.
Anything else is `ticket_invalid`. A
newer socket of the same session replaces the older one.

All attachments of a session share the host's socket. The `attachment` in the
frame header says which one a frame belongs to. The relay copies frames between
the browser's socket and that attachment only, and drops a browser frame that
names another.

Text messages are not encrypted and the browser does not trust them: `closed`
and `drain` can make it reconnect, and nothing more.

### Grant

Keys: `type`, `connector`, `sandbox`, `session`, `boot_id`, `attachment`, `role`,
`epoch`, `serial`, `client_share`, `issued_at`, `not_after`.

- `role` is `read` or `write`. A reader has `epoch` 0.
- `serial` is 1 in the first grant. The host refuses another first one as
  `bad_renewal`.
- `not_after` is after `issued_at`, by at most 60 s.
- A renewal has the same keys and values except `serial`, one higher, and the
  two times. The API signs a renewal every 20 s, after it runs every check
  again.

The host refuses a grant when its own clock is more than 5 s past `not_after`,
or more than 60 s before `issued_at`. It checks the connector, session, boot,
`not_after`, `issued_at` and epoch in this order, and then, for a renewal, what
changed. The first fault gives the word. It drops an attachment when its last
grant ends. It needs no message for that.

A write grant with a higher epoch closes the earlier writer as `superseded`.
The host refuses a write grant with a lower or equal epoch from another
attachment.

### Hello

Keys: `type`, `connector`, `sandbox`, `session`, `boot_id`, `generation`,
`attachment`, `role`, `epoch`, `grant_sha256`, `host_share`.

`grant_sha256` is the lowercase hex SHA-256 of the first grant's signed bytes.
The browser refuses a hello that does not match the session, boot, attachment,
role and epoch in its attach answer. It also refuses when the grant does not
hold the share it sent. Both are `bad_hello`.

### Keys

The exchange is hybrid: ML-KEM-1024 and ECDH on P-384. Both must be broken to
read a session.

```
client_share = ML-KEM-1024 encapsulation key (1568) || P-384 point (97)
host_share   = ML-KEM-1024 ciphertext (1568)        || P-384 point (97)

transcript = SHA-384("brig.terminal/v1" || 0x00
                     || u32(len(grant)) || grant
                     || u32(len(hello)) || hello)
secret     = ML-KEM shared secret (32) || ECDH x coordinate (48)
prk        = HKDF-Extract(SHA-384, salt = transcript, ikm = secret)
key, iv    = HKDF-Expand(prk, info, 44), split 32 and 12
```

`grant` and `hello` are the exact signed bytes, without their signatures. The
hello holds the host's share, so the transcript covers both shares. `info` is
`brig.terminal/v1 client` or `brig.terminal/v1 host`, one for each direction.
Points are uncompressed. A share of another length, a point off the curve and
an encapsulation key that fails the check of FIPS 203 are `malformed`. Both sides
make new key pairs for each attachment and drop them after the exchange.

**What this protects.** The relay, its logs and anyone who takes it over cannot
read or change a session. The API signs grants, and the web page's own code
handles the plaintext, so it does not protect from those two.

## Frames

One WebSocket binary message is one frame: a 52 byte header, then the sealed
payload. Integers are big endian.

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | version, 1 |
| 1 | 1 | type |
| 2 | 2 | zero |
| 4 | 16 | attachment |
| 20 | 4 | generation |
| 24 | 8 | epoch |
| 32 | 8 | counter |
| 40 | 8 | position |
| 48 | 4 | length of the sealed payload |

The payload is AES-256-GCM with the header as associated data. The nonce is
the direction's `iv` with its last 8 bytes XORed with `counter`. `counter`
starts at 0 and goes up by one for each frame of one direction. A receiver
takes only the next value, so a frame that was dropped, repeated or moved ends
the attachment. A whole frame is at most 65,536 bytes, so a sealed
payload is at most 65,484 with its tag, and a plaintext 65,468.

A receiver checks in this order, so one fault has one word on every side:

1. Fewer than 52 bytes: `bad_frame`. Another version byte:
   `unsupported_version`. An unknown type, bytes 2 and 3 not zero, a length
   under 16 or over 65,484, or a message that is not 52 bytes plus that length:
   `bad_frame`.
2. The counter is not the next one: `broken_stream`.
3. The payload does not open: `bad_payload`.
4. The type belongs to the other side, the attachment is another one, or
   `position` is not what the table allows: `bad_frame`.
5. The plaintext is not what the table says: `malformed`.
6. The rules that need the attachment's state, in this order: `epoch` is not the
   grant's, or `resume` is not first or comes twice: `bad_frame`. A reader sent
   a frame that needs a write grant: `not_writer`. An input number was seen
   before: `duplicate_input`.

| Type | From | Name | `position` | Plaintext |
|---|---|---|---|---|
| 1 | browser | resume | next output offset wanted | u32 generation, 0 for a new view |
| 2 | browser | input | input number, from 1 in each attachment | bytes, 1 to 65,468 |
| 3 | browser | resize | 0 | u16 cols, u16 rows |
| 4 | browser | signal | 0 | u8: 1 interrupt, 2 terminate, 3 hang up |
| 5 | browser | ack | output offset drawn | empty |
| 6 | browser | diff_request | 0 | empty |
| 16 | host | output | offset of the first byte | bytes, 1 to 65,468 |
| 17 | host | snapshot | offset it stands for | u16 index, u16 count, then bytes |
| 18 | host | gap | first missing offset | u64 next offset |
| 19 | host | input_ack | last input number applied | empty |
| 20 | host | exit | last output offset | u8 kind: 1 exited, 2 signalled, 3 lost, 4 not started; u32 code, 0 for 3 and 4 |
| 21 | host | alive | last output offset | u64 host time, Unix seconds |
| 22 | host | started | 0 | u32 new generation |
| 23 | host | diff | 0 | u16 index, u16 count, then bytes |
| 24 | host | diff_failed | 0 | u8: 1 no repository, 2 too large, 3 git failed, 4 busy |

- A generation, `cols` and `rows` have the bounds of the commands.
- In `snapshot` and `diff`, `index` counts from 0 and is below `count`. The
  bytes may be empty: a diff without a change is one empty part.
- The output offset counts bytes from 0 in each generation.
- The host sends `alive` every 15 s. After 45 s without a frame that opens, the
  browser says that the host does not answer. The relay cannot fake it.
- `input`, `resize`, `signal` and `diff_request` need a write grant. From a
  reader they end the attachment as `not_writer`.
- The first browser frame is `resume`. It is the only `resume`. Another first
  frame, or a second `resume`, is `bad_frame`.
- `epoch` is the grant's. Another one is `bad_frame`.
- `generation` is the one the frame is about. The host drops `input`, `resize`
  and `signal` for a generation that does not run, so keys typed for one CLI
  never reach the next. The browser draws no output of a generation older than
  the last `started`.

### Reconnect and gaps

The host keeps at most 1 MiB of output that a viewer has not acknowledged. A
slow viewer gets a `gap` and a `snapshot`, and never holds back the program.

A snapshot is written by the host from its model of the screen: text, colours,
cursor, modes and at most 1,000 lines above the screen, 2 MiB in all. It holds
no sequence that asks the terminal a question. **Old raw output is never sent
again after a gap**, because the browser's terminal would answer old questions
as if the person typed them.

**Input is never sent twice.** After a reconnect the browser drops the input
that had no `input_ack`, and says so.

## Refusal words

| Word | Meaning |
|---|---|
| `unsupported_version` | Type name is not the expected one, or the version byte is unknown |
| `bad_signature` | A signature does not verify |
| `malformed` | Not the exact shape |
| `wrong_connector`, `wrong_session`, `wrong_boot` | For another host, session or boot |
| `not_interactive` | The boot was not made by a v1 create |
| `interactive_sandbox` | `exec` on an interactive sandbox |
| `wrong_generation` | Not the next generation, or a CLI runs |
| `start_conflict` | Same `start`, other args |
| `workspace_not_ready` | The commit is not prepared |
| `grant_expired`, `grant_not_yet_valid` | Outside its time |
| `bad_renewal` | A renewal changed more than serial and times, or came first |
| `stale_epoch`, `superseded` | Another person or tab types now |
| `not_writer` | A reader sent input |
| `bad_hello` | The hello does not match the grant |
| `bad_frame` | Header, length or type is wrong |
| `bad_payload` | The payload does not open |
| `broken_stream` | The counter is not the next one |
| `duplicate_input` | An input number was seen before |
| `ticket_invalid` | The ticket or host connect is unknown, used or over |
| `access_revoked` | A check failed at a renewal, or access was revoked |
| `session_closed` | The boot ended |
| `host_unavailable` | No host socket for the session |
| `terminal_disabled` | The deployment switch is off |

A message to a person never holds the detail of a refusal. It is logged on the
side that refused, without content.

## Vectors

`testdata/v1/manifest.json` lists each case with its kind, its input and either the decoded value (`expect`) or the refusal word (`refused`).

Bytes are `{"file": name}`, a file beside the manifest, or `{"base64": text}`.
Inside a decoded value, a share and the `data` of a payload are plain base64.
`verify_with` names a key of `keys`. `context` is what the reader knows besides
the input. A command and a connect need none.

| Kind | How to run it |
|---|---|
| `statement_connect` | Verify the signature, then decode |
| `statement_grant` | The same. With a `context`, compare the grant with it. `last_epoch` and `last_writer` are those of the last write grant, and `previous` is the grant that this one renews |
| `statement_hello` | The same, then compare it with the `grant` in the context |
| `key_exchange` | Run both sides from the private values, and compare each step with `expect`. A refused case has the `side` that refuses |
| `frame` | Open one frame from `from`, with the keys of the case `exchange`, when `next_counter` is the next counter |
| `frame_sequence` | Open all in order. In a refused case all but the last open |

