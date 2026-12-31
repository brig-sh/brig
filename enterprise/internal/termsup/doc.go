// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package termsup supervises one long-lived interactive program in a sandbox
// from a process of its own, so the program and its terminal outlive a restart
// of the host agent that asked for it.
//
// Start launches the supervisor in a session of its own, hands it a socket and
// sends it the Job on a pipe. Inspect reads how the program stands or ended from
// the state file, which holds nothing of the terminal. The messages for the
// socket and the ring that holds the end of the output in memory are here too.
// What the supervisor itself does is not yet.
package termsup
