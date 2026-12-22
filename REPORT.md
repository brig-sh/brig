# Two flaky grant tests: cause, fix, proof

Both flakes were reproduced, and **both are product bugs, not test bugs**. No
assertion was weakened, no timeout was raised, and no test was renamed or
removed.

| | Flake 1 | Flake 2 |
| --- | --- | --- |
| Test | `TestTheEndOfAGrantCutsAStream` | `TestRevokingAGrantWaitsForACallTheGuestStoppedReading` |
| What the product did wrong | A stream cut by the end of its grant could reach the guest as a complete one, without `check=grant.ended` | A revoke could be held for 5.5 s by the close of the guest's connection, and be answered 504 |
| Failures before, Go 1.27.5 | 752 of 96000 | 18 of 912 |
| Failures after, Go 1.27.5 | 0 of 11520 | 0 of 1280 |
| Go 1.26.11 also fails | yes, 25 of 2000 | yes, 8 of 288 |

Neither flake is a Go 1.27 regression. Base commit: `bcdc04e`. Machine: 16
CPUs (AMD EPYC 9R14), Linux 7.0.0-1014-aws. Go 1.27.5 was used through
`GOTOOLCHAIN=go1.27.5`; the `go1.27.5 download` wrapper could not reach
`dl.google.com`.

## How the runs were made

One test binary per configuration, run as N parallel processes:

```bash
GOTOOLCHAIN=go1.27.5 go test [-race] -c -o /tmp/t ./internal/broker   # or ./cmd/brig-broker
cd internal/broker                                                    # or cmd/brig-broker
for i in $(seq $COPIES); do
  GOMAXPROCS=$P /tmp/t -test.run "^$TEST\$" -test.count=$COUNT -test.v >out.$i 2>&1 &
done; wait
```

## Flake 1: TestTheEndOfAGrantCutsAStream

Reproduction: `P=4 COPIES=48 COUNT=500` with the binary of `./internal/broker`.
48 busy processes on 16 CPUs are also the CPU load.

| Go | race | GOMAXPROCS | Failures before | Failures after |
| --- | --- | --- | --- | --- |
| 1.27.5 | no | 1 | 94 of 24000 | 0 of 2880 |
| 1.27.5 | no | 2 | 159 of 24000 | 0 of 2880 |
| 1.27.5 | no | 4 | 291 of 24000 | 0 of 2880 |
| 1.27.5 | no | 16 | 208 of 24000 | 0 of 2880 |
| 1.27.5 | yes | 1 | 0 of 1440 | 0 of 1920 |
| 1.27.5 | yes | 2 | 26 of 1440 | 0 of 1920 |
| 1.27.5 | yes | 4 | 44 of 1440 | 0 of 1920 |
| 1.26.11 | no | 4 | 25 of 2000 | 0 of 2000 |

All 752 failures of the first four rows have the two messages seen in CI.

### Cause

The body read on the upstream connection returned a real `io.EOF` after the
request was cancelled. `tls.Conn.Close` sends `close_notify` first and closes
the socket after it. In between, the upstream sees the client go, its handler
returns, and its server writes the last chunk. The broker's read is still
waiting and gets that chunk. `ReverseProxy` then has a complete response, does
not panic with `ErrAbortHandler`, and the deferred func in `ServeHTTP` has
nothing to record.

Trace of one failing run, from a copy of the Go 1.27.5 standard library with
print statements. The first column is microseconds. `:50652` is the broker's
connection to the upstream. Lines of other connections are left out, and the
lines are sorted by time.

```
340752 pc.conn.Read start 127.0.0.1:50652
340781 readLoop ctx done 127.0.0.1:50652
340786 pc.conn.Close start 127.0.0.1:50652 net/http: request canceled
340820 close_notify sent, local 127.0.0.1:50652
340829 server read ended, cancels request ctx, peer 127.0.0.1:50652
340837 server handler returned, peer 127.0.0.1:50652
340857 pc.conn.Read end 127.0.0.1:50652 5 bytes, no error      <- "0\r\n\r\n"
340923 pc.conn.Close end 127.0.0.1:50652
       ReverseProxy body read: 0 EOF
       copyResponse returned nil, request context: context canceled
```

A passing run differs in one place: the read ends with `use of closed network
connection`, and `copyResponse` returns `context canceled`.

Control: the same standard library with only the `closeNotify` call taken out
of `tls.Conn.Close` gave 0 failures in 3200 runs.

Of the possibilities listed in the task, it is the first one, `io.EOF` in some
ordering. The response had not completed before the grant ended, the redactor
passes the error on as it got it, and Go 1.26.11 does the same.

### Fix

`cutBody` in `internal/broker/redact.go` wraps the upstream body. An `io.EOF`
read after the request's context is done is returned as the context's error.
An answer that completes at the moment its grant ends is now broken off as
well, since the two cannot be told apart.

`TestAStreamTheUpstreamEndsBecauseItsGrantDidIsCut` gives the broker such a
body directly. It needs no race: it failed on the old code and passes now.

## Flake 2: TestRevokingAGrantWaitsForACallTheGuestStoppedReading

Reproduction: `P=4 COPIES=16 COUNT=15` with the binary of `./cmd/brig-broker`,
three such groups at once with `P` 1, 2 and 4.

| Go | race | GOMAXPROCS | Failures before | Failures after |
| --- | --- | --- | --- | --- |
| 1.27.5 | no | 1 | 0 of 240 | 0 of 320 |
| 1.27.5 | no | 2 | 6 of 240 | 0 of 320 |
| 1.27.5 | no | 4 | 9 of 240 | 0 of 320 |
| 1.27.5 | no | 4, with 14 busy loops | 3 of 192 | 0 of 320 |
| 1.27.5 | yes | 1 | 0 of 144 | 0 of 180 |
| 1.27.5 | yes | 2 | 3 of 494 | 0 of 740 |
| 1.27.5 | yes | 4 | 1 of 494 | 0 of 740 |
| 1.26.11 | no | 4 | 8 of 288 | 0 of 320 (with the busy loops) |

With `-race` only 4 failures were seen before the fix, in 1132 runs. The 1660
race runs after it are more than the about 1400 that 5 failures would take at
that rate.

### Cause

The write deadline of `EndWithGrant` works. The handler is blocked after it, in
the close. Goroutine dump taken when the 5 s of `grantDrain` ran out, arguments
and paths cut:

```
goroutine 341 [IO wait]:
internal/poll.(*FD).Write(..., 0x18 bytes)
net.(*conn).Write
crypto/tls.(*Conn).write
crypto/tls.(*Conn).writeRecordLocked
crypto/tls.(*Conn).sendAlertLocked
crypto/tls.(*Conn).closeNotify            conn.go:1477
crypto/tls.(*Conn).Close                  conn.go:1446
main.(*arrivedConn).Close                 briginternal.go:65
net/http.(*chunkWriter).Write             server.go:397
bufio.(*Writer).Write
net/http.(*response).Write
mcpproxy.(*exchange).stream               proxy.go:617
...
main.(*server).serveMCP                   mcp.go:626
```

After 500 ms the write to the guest fails, `net/http` closes the connection, and
`closeNotify` sets a new write deadline 5 s ahead to send an alert on the same
full socket. 0.5 s and 5 s are more than the 5 s the revoke waits. In the
failing runs the alert took 4501 to 4504 ms, which is when the test gave up and
its cleanup closed the guest's end.

It is not always so because of a race. The failed write also ends the request's
context, and the `context.AfterFunc` in `serveMCP` then sets the deadline to
now. If that comes after `closeNotify` has set its own, the alert is cut at once
and the test passes. If it comes before, `closeNotify` overrides it. Two
controls on the old code show that this order decides it:

| Change to the `AfterFunc` | Failures |
| --- | --- |
| Taken out | 48 of 48 |
| Delayed by 50 ms, so it always comes second | 0 of 120 |
| Kept, `closeNotify` taken out of the standard library | 0 of 192 |

A route has no such `AfterFunc`. There the bug is not a flake: over the divert
socket, revoking the grant of a route whose guest stopped reading was answered
504 on 48 of 48 runs. Over the address listener it was 6 of 144.

### Fix

`guestConn` in `cmd/brig-broker/briginternal.go` sits under the broker's TLS on
the divert socket and on the address listener. After a failed write it refuses
every later one at once. The guest cannot read an alert that follows a record
cut short, so nothing is lost.

`TestRevokingAGrantCutsARouteCallTheGuestStoppedReading` covers a route on both
transports. After the fix, each passed 72 of 72 runs.

## Gate

With Go 1.27.5, on the code of the two fixes:

| Command | Result |
| --- | --- |
| `gofmt -l` on the tracked Go files | empty |
| `go vet ./...` | pass |
| `go test -race ./internal/broker/ ./internal/mcpproxy/ ./cmd/brig-broker/` | pass |
| `go test -race ./...` | pass |
| `script/smoke.sh` | pass |
| `script/check-claims.sh`, `script/check-retired-spellings.sh` | pass |
| `script/check-tests-kept.sh bcdc04e HEAD` | pass |

`enterprise/` does not import the changed packages, so its gate was not run. No
real `brig run` was made.

## Found and not fixed

- **The MCP proxy has the bug of flake 1.** `exchange.stream` in
  `internal/mcpproxy/proxy.go` also takes `io.EOF` for a clean end after the
  call was cancelled. A throwaway test with a TLS upstream that streams one
  event and waits for its context, cancelled after the first write to the
  guest, ended cleanly with `Verdict:forwarded` in 16 of 1600 runs. The guest
  should see a broken stream and the line should say `verdict=error`. No test
  in the repository covers it. The check of `cutBody` would fit there too. It
  was left out because it is outside the two flakes.
- `TestAStoppedSpinnerLeavesNoGoroutine` in `internal/wrap` also failed once on
  main, as the task says. It was not looked at.

## Not explained or not measured

- Why the address listener failed in only 6 of 144 runs before the fix. A TCP
  socket may have room for the 24 bytes of the alert more often than the unix
  socket. This was not measured.
- In 9 of 12 failing traces of flake 2 the print for the `AfterFunc` comes after
  the one of `closeNotify`. The prints run before the deadline is set and not
  with it, so their order is not proof of the order of the calls. The two
  controls above are.
- `-race` with Go 1.26.11 was not run for either test.
- The CI runs themselves were not examined. The match with CI is the test
  output, which is the same.
