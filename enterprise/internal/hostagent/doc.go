// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package hostagent is the host reporting agent: brig host report <deployment>,
// a hidden command a run starts so that one agent per enrolled deployment sends
// this host's sandbox list and host log events to the deployment.
//
// The agent signs each batch with the host's own key (internal/hoststmt) and
// chains them, one chain per connector across both agent routes. It reads only
// the host's own logs through controlroom's host sources, and reports a sandbox
// only when the run journal names it under this deployment.
//
// It is its own gatekeeper. Before any request, and again every minute, it
// checks that the host record is for this deployment, holds a host key and a
// signing key, is not revoked and was made on this machine; that the kept lease
// verifies with the pinned key and grants the report capability; that no stop
// marker stands; and that the trust store in the environment is the one the
// sign-in accepted. If any check fails it exits, having sent nothing. When the
// deployment refuses the key or the signature, or says reporting is not
// granted, it writes a stop marker and exits, and no run starts it again until
// brig login removes the marker.
//
// While a sandbox is live it also renews the kept lease once half its lifetime
// has passed, so a host that goes offline mid-session keeps the other half to
// start its next run under. It reads the sign-in for that the way a run does;
// with no usable sign-in it logs one line and does not try again until it next
// starts. A failed renewal is retried after 30 s, then twice as long each time
// up to 10 min, until the lease expires. While the kept lease carries a
// relaxation, or a relaxation brig policy relax filed on this host is pending,
// it renews every minute instead.
//
// It puts the kept lease's relaxation in force on each running sandbox of the
// deployment through the runtime's egress swap, with the relaxation's
// not_after as the deadline the enforcer holds, and puts the base back at once
// when a fresh lease loses it before then. Each swap or revert that took is one
// relaxation line, sent as the run journal's lines are. An early end reaches
// the host only through a renewal: while the agent cannot renew, as with an
// expired sign-in or the deployment out of reach, the relaxation stays until
// the kept lease expires, when the gate stops the agent and it puts the base
// back, or until the relaxation's not_after, whichever comes first.
//
// A relaxation may also let a run start with routes of its Brigfile. The agent
// adds none to a running sandbox. It ends the ones a sandbox started with, at
// the credential broker, on the same step that puts the egress back; the
// broker holds their not_after.
//
// The same agent is brig host serve <deployment> for a managed host, a server
// brig host enroll enrolled with a token, run in the foreground by systemd.
// HostRecord.Managed selects its rules: it keeps a managed lease fresh with
// the host key, renewing at half its lifetime whether or not a sandbox is
// live, on the same back-off; while it holds no unexpired lease that grants
// report, contain and manage, its gate is closed and it reports nothing but
// keeps asking. A fresh lease that grants less replaces the one it holds,
// closes the gate and is renewed at half its lifetime too. It sends a
// heartbeat every 30 s and never exits for being idle. While its gate is open
// it polls for commands: a create, a stop or a remove of a sandbox, journaled
// under <state>/host/managed-<connector>/ so each is acted on once, and a kill
// or a credential revoke, which its lease's contain grant permits with no
// person's consent. A create boots only under the policy its lease carries for
// it, checked by digest, and leaves a record of the sandbox in sandboxes/
// beside the journal. A kill or a credential revoke for its sandbox ends it.
// It returns why it ended, and an end that no restart can fix matches
// ErrNoRestart, for exit status 78.
//
// A version 1 create goes the same way and makes a sandbox that no credential
// of this host enters, with a boot id and a stop time that are in its record
// before the boot. It boots once. The stopper, a goroutine apart from the gate
// and from the network, stops the sandbox at that time from the record alone,
// so also with the gate closed, and after a restart of the agent or the host.
// An agent that ends for good stays until those sandboxes are stopped. No exec
// runs in one.
//
// What runs in one is the interactive program of its boot, which a
// terminal_start starts on hull under a supervisor of its own
// (internal/termsup), started as the hidden brig host terminal-supervisor. Its
// directory is terminal/<boot id>/ beside the connectors' directories. The
// session, the generation and each start are in the record of the sandbox before
// anything is launched, and that record, not the command and not the journal,
// says which boot is current and what a repeat is answered with. The supervisor
// outlives the agent, as that of an exec does. A stop, a remove, a kill, a
// credential revoke, the stopper and a refusal of the host tell the program to
// end and do not wait for it. The report names where the program stands, once
// the control plane asked for that.
//
// Given a model of a terminal's screen (Config.newScreen), the agent also
// connects these programs to browsers, and announces that. For each boot whose
// program was started it dials one WebSocket to the relay on the deployment's
// own origin, and it takes no connection itself. A terminalLink is that session:
// it reads the output of the program at all times into a ring and the screen
// model, which its attachments share, whether the relay is there or not. The
// frames, the key exchange and the grants are those of internal/termwire. The
// epoch of the last writer is in the record of the sandbox before the writer is
// answered. The connection is closed with the boot, and nothing that ends a boot
// waits for it: only the end of the agent does.
//
// A start with a native sign-in is for a person who signs in to Claude Code in
// that terminal. It runs only in a sandbox whose create kept the state of the
// program in guest memory and showed it the managed settings, and that the guest
// still shows to be so: see nativeauth.go. The agent holds no part of the
// sign-in. It asks the program for one word of state while it runs, and the
// report carries that word alone: see signin.go.
//
// An exec runs on hull, in a sandbox the agent created, under a supervisor of
// its own (internal/execsup), started as the hidden brig host
// exec-supervisor. Its directory is exec/<command id>/ beside the journal.
// The supervisor outlives the agent, so an exec survives a restart: the next
// agent takes it up from the journal and the directory, and never runs it
// again. While it runs it holds none of the locks and slots the other commands
// need, and a stop or a remove of the sandbox ends it first. A refusal of the
// host that ends the agent ends it too. It is answered with its exit code and
// the last 32 KiB of its output, stdout and stderr merged. An environment value
// is checked against the digest the exec signed, goes to the supervisor on its
// pipe and to hull in its environment, and the agent writes it to no file, log
// or answer of its own. The command's output can still hold one: the supervisor
// masks a value of 4 bytes or more that the command prints as it is, and the
// output, which the stream, the answer and the journal's done line carry, keeps
// a shorter value or one printed encoded.
//
// The output is also sent while the command runs, from the masked spool, about
// once a second. The deployment stores at most 64 MiB of it, as much as the
// spool holds. An empty append every 30 s keeps the stream of a silent command
// open. The next agent after a restart asks the deployment for its offset and
// goes on from there. The sender stops once the deployment says that the stream
// ended or was cut, refuses an append for good, names an offset that is out of
// bounds, or refuses the host. The first three do not touch the command.
// Otherwise it stops once the command ended and the rest is sent, for which the
// answer waits at most 5 s.
//
// Its lock, chain, state and log live under the host directory of brig's state
// directory, one set per deployment:
//
//	<state>/host/report-<id>.lock    an flock; a second agent finds it held
//	<state>/host/report-<id>.chain/  the batch chain's head
//	<state>/host/report-<id>.state   the reporter's offsets and seen sandboxes
//	<state>/host/report-<id>.log     one line per notable event, 0600
//	<state>/host/report-<id>.stopped a refusal that no run may restart through
//	<state>/host/report-<id>.relaxations.jsonl  the relaxation lines
//	<state>/host/report-<id>.relax-pending      a relaxation filed, not decided
//
// where <id> is the per-deployment id the lease files use. It is part of Brig
// Enterprise and carries no compatibility promise.
package hostagent
