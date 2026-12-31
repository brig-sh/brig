// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package termwire holds the wire format of an encrypted terminal, version 1:
// the frames that carry a terminal between a browser and a host, and the key
// exchange behind them. It is the host's side.
//
// It does no I/O. It opens no socket, reads no file and no environment
// variable, and starts no goroutine. A caller hands it bytes and a clock.
//
// # Who is who
//
// A relay stands between the browser and the host, because the host takes no
// connection from outside. It copies frames and holds no key. One terminal
// session runs in one boot of a sandbox. Each browser tab that opens it is an
// attachment, with a grant and keys of its own. At most one attachment writes,
// the others read. The epoch goes up with each new writer.
//
// Three statements, all in package hoststmt, set an attachment up:
//
//	grant    signed by the deployment, checked by the host. It holds the
//	         browser's share, lives a minute and is renewed every 20 seconds.
//	connect  signed by the host, checked by the relay. It opens the host's
//	         one socket for the session.
//	hello    signed by the host, checked by the browser. It holds the host's
//	         share, and names its grant by digest.
//
// # Keys
//
// A share is an ML-KEM-1024 encapsulation key from the browser, or a ciphertext
// from the host, and then an uncompressed P-384 point. grant and hello are the
// exact bytes that were signed, without the signatures:
//
//	transcript = SHA-384("brig.terminal/v1" || 0x00
//	                     || u32(len(grant)) || grant
//	                     || u32(len(hello)) || hello)
//	secret     = ML-KEM shared secret (32) || ECDH x coordinate (48)
//	prk        = HKDF-Extract(SHA-384, salt = transcript, ikm = secret)
//	key, iv    = HKDF-Expand(prk, info, 44), cut into 32 and 12
//
// info is "brig.terminal/v1 client" for what the browser seals and
// "brig.terminal/v1 host" for what the host seals.
//
// So the relay, its logs and whoever takes it over can neither read a session
// nor change it. This does not protect from the deployment, which signs the
// grants, nor from the web page, whose code handles the plaintext.
//
// # Frames
//
// A frame is one message: a header of 52 bytes in the clear, laid out at
// Header, and a payload under AES-256-GCM with the header as associated data.
// The nonce is the iv with its last 8 bytes XORed with the counter, which
// starts at 0 in each direction and goes up by one. The types and what their
// payloads and positions hold are at the payload types, from Resume to
// DiffFailed.
//
// A host reads a frame with an Opener and then with Rules. Together they make
// every check in one fixed order, so a fault has the same word on every side.
//
// # What is left to the caller
//
// A refusal ends the attachment, and its Reason is what the browser is told.
// Beyond that, the caller:
//
//   - drops an attachment when its last grant ends, with no message to wait for
//   - closes the earlier writer, as superseded, when a grant with a higher epoch
//     is accepted
//   - drops the input, resize and signal of a generation that does not run
//   - answers each applied input with an input_ack, and seals an alive every 15
//     seconds: after 45 without a frame, the browser says that the host is gone
//   - sends a gap and a snapshot to a viewer that is too slow, and never makes
//     the program wait for one
package termwire
