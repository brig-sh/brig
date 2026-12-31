// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package mcplogin supplies the credential of the nofire MCP preset from
// brig login: Credential, the build's wrap.MCPCredential, and brig
// mcp-credential, the hidden command that hands the broker a NOFire AI MCP
// token for a person signed in with brig login.
//
// The broker serves the nofire MCP preset of a run, and it is a core binary:
// it must not link the login store, so that no code that starts a run can read
// the login token. It runs this command instead, with the deployment and the
// MCP URL as the only arguments. The command reads the login for exactly that
// deployment, exchanges it at the deployment for a token that is good for MCP
// only, and prints only that token. The login token never leaves this
// process: it is not printed, not in an error, and not handed to the broker.
//
// It is the one caller of login.AccessToken besides the session recorder, and
// the architecture tests of enterprise/internal/recordings pin that.
//
// Credential names the deployment to the broker for a run with a nofire
// server, and its Prepare offers brig login's sign-in when brig run starts
// without a login, after core approved the run.
//
// CredentialFor does the same for a build that hands a run the nofire server
// of a host lease. The deployment it names for that server is the one of the
// host record the lease was verified against, never one resolved here.
//
// The answer is one JSON line on stdout, which the broker in
// cmd/brig-broker/mcpsource.go decodes:
//
//	{"token":"<mcp token>","expiresIn":<seconds>}
//	{"action":"<text for the person>"}
//
// An action answer means only brig login can help: there is no usable login,
// or the deployment refused it. Any other failure, such as a keychain that
// does not answer or a deployment that is down, exits non-zero with one line
// on stderr for the broker log, so the broker tries again later.
package mcplogin
