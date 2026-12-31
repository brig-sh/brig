// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package termwire holds the wire format of an encrypted terminal, version 1:
// the frames that carry a terminal between a browser and a host.
//
// It does no I/O. It opens no socket, reads no file and no environment
// variable, and starts no goroutine. A caller hands it bytes and a clock.
package termwire
