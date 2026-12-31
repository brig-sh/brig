// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package termsup supervises one long-lived interactive program in a sandbox
// from a process of its own, so the program and its terminal outlive a restart
// of the host agent that asked for it.
//
// The agent calls Start, which launches the supervisor in a session of its own,
// hands it a socket and sends it the Job on a pipe. The supervisor calls Run,
// which opens one pseudo-terminal, runs one program on it through an injected
// Program, and serves the socket until that program has ended. The agent, and
// any later one, connects with Dial and reads the directory with Inspect.
//
// # What is kept, and where
//
// The directory holds state.json and the socket. The first names the session,
// the boot, the generation, the start and the supervisor, and says how the
// program stands or ended. What the terminal carries, input and output, is only
// in the memory of the supervisor and of its clients: the last 1 MiB of the
// output, and the input the program has not read yet. No part of it is written
// to a file, a log line or an error, and the supervisor turns its own core dump
// off. It does not lock its memory, so a host that swaps can swap it. The
// output is not masked: a client gets a value that the program prints.
//
// Brig hands the environment values of a Job to the supervisor only on its pipe,
// as execsup does, and trims the supervisor's own environment by the same rule
// (execsup.LaunchEnv).
//
// # Output
//
// The output is a stream of bytes, whose offsets count from 0 for each
// generation. A client subscribes from an offset, and one that lost its
// connection goes on from the offset after its last byte. The supervisor reads
// the terminal at all times, with a slow client or with none, so a client never
// holds up the program. One that falls more than 1 MiB behind is told the first
// offset still held, and goes on from there.
//
// The supervisor stays for up to ExitGrace after the program has ended, for the
// clients to read the rest, and goes as soon as one has and none is behind.
//
// # Whether a supervisor is alive
//
// A supervisor holds a file lock for its whole life. Start takes the lock on a
// new file and hands the open file over, so there is no moment at which a
// supervisor that was launched does not hold it. The supervisor closes its copy
// in what it starts, so the lock is free once the supervisor is gone, also when
// the program lives on. A held lock means alive and a free one gone. The pid in
// the state decides nothing, as a later process can have it, and a /proc mounted
// with hidepid shows neither.
//
// # What an end proves
//
// An End sends SIGHUP to the program's process group on the host, then SIGTERM
// after HangUpGrace, then SIGKILL after TerminateGrace, and stops when the
// program has ended. The program on the host is the runtime's client, and an
// outcome of Exited proves that this client ended, and how. It is no proof that
// the process in the guest ended. That depends on the client passing the signal
// on, which it cannot do for SIGKILL, and on what the guest makes of it: a
// caller that must be sure stops the sandbox. When the client did not end within
// KillGrace either, the outcome is Lost.
package termsup
