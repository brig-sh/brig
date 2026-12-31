// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package termsup supervises one long-lived interactive program in a sandbox
// from a process of its own, so the program and its terminal outlive a restart
// of the host agent that asked for it.
//
// It has three parts so far: the messages between a supervisor and its clients,
// the ring that holds the end of the output in memory, and the state file that
// says how the program stands or ended. The state file holds nothing of the
// terminal.
package termsup
