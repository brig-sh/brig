# Claims and the tests behind them

Each row in [the table](#the-table) quotes one sentence from
[security.md](security.md) and names the tests that defend it. security.md
states what the guest can and cannot reach. Where a promise there rests on
detail another page holds, such as [broker.md](broker.md),
[runtimes.md](runtimes.md) or [secrets.md](secrets.md), a row quotes that
page instead.

`script/check-claims.sh` reads the table on every pull request. It fails when
a quoted sentence is gone from its page, or when a named test no longer
exists. `make claims` runs the same check after its self-test.

## Reading a row

A row has three cells.

**Claim.** The cell quotes the page. The check matches only the part in
double quotes. A note in parentheses after the quote says which part of the
sentence the row covers. Quote the whole sentence, through its period. Then a
qualifier added to the sentence on the page ends the match. A list item or a
table cell with no period is quoted whole. The pages wrap their prose, so
the match ignores line breaks and runs of spaces.

**Section.** The cell names the heading the sentence is under. The quote must
be under that heading or under a heading nested in it. A sentence of a page
other than security.md names its page first, with a colon, such as
`broker.md: Placeholder detection`. The page is in `docs/`, and is not
claims.md. A page's `#` title is not a section, since it holds the whole
page.

**Defended by.** Each defence is one token:

- `go:TestName` is a Go test, found as `func TestName(` in a `_test.go` file.
- `smoke:<text>` is an assertion in `script/smoke.sh`, found as its
  `ok "<text>"` line.
- `vm:<check>` is a check in `script/claims-vm.sh`, found as its
  `vm_check <check>` line.
- `macos:TestName` is a Go test that runs on macOS alone, found as a `go:`
  test is.
- `macos-smoke:<text>` is an assertion in the part of `script/smoke.sh` that
  runs on macOS alone, found as a `smoke:` assertion is.

Any other token, a row with no token, or text beside the tokens fails the
check.

Every line after the table's delimiter row is a row, up to the first blank
line, with or without its outer pipes. A line there that is not three cells
fails the check. A pipe line outside the table fails it too.

## Checks that need a Mac

CI runs on Linux. There a `macos:` test skips, and smoke never reaches a
`macos-smoke:` assertion. The CI check resolves both by name and lists them
as not run in CI. Before a merge that touches the broker, run
`go test ./...` and `script/smoke.sh` on a Mac.

## Checks that need a sandbox

A `vm` check needs a booted sandbox, and CI has no runtime. The CI check
resolves a `vm` row by name and lists it as not yet run.

Before a merge that touches the run path, run `make claims-vm`. It builds
`brig` from this checkout and runs the `vm` checks against that binary where
hull or nerdctl is on `PATH`. It skips where neither is. Run by hand,
`script/claims-vm.sh` tests the `brig` on `PATH` unless `BRIG` names another.

CI does run `script/claims-vm.sh --self-test`. The self-test answers every
check from a fake guest that leaks one thing at a time, and each check must
fail on its own leak. A few checks also run their real probes through a stub
`brig` on the host, so a probe with no answer fails too. The self-test proves
that each check judges an answer correctly. Only a booted sandbox proves that
the guest has none.

## The table

| Claim | Section | Defended by |
| --- | --- | --- |
| "Beyond those, the guest does not have your keychain, your SSH agent, your secret manager, or any other directory on the host." (your keychain) | The boundary | `go:TestTheRunPathReadsNoKeychain` `vm:keychain-not-reachable` `vm:secret-service-not-reachable` |
| "Beyond those, the guest does not have your keychain, your SSH agent, your secret manager, or any other directory on the host." (your secret manager) | The boundary | `go:TestTheRunPathCannotReachTheImporter` `go:TestUnresolvedReferencesAreRejectedButOrdinaryURLsAreNot` |
| "Beyond those, the guest does not have your keychain, your SSH agent, your secret manager, or any other directory on the host." (your SSH agent) | The boundary | `vm:ssh-agent-not-forwarded` `vm:no-agent-socket` |
| "Beyond those, the guest does not have your keychain, your SSH agent, your secret manager, or any other directory on the host." (any other host directory) | The boundary | `vm:other-host-directory` |
| "Forwarded values go into the runtime process's own environment, and only the variable *name* appears on its command line." | Not in argv | `go:TestSplitEnvKeepsValuesOutOfArgv` `go:TestRunArgsKeepsSecretValuesOutOfArgv` `smoke:credential values reach the runtime, but never through argv` `smoke:argv names the variables only` |
| "Brig does not forward the token to a guest, and does not write it into the guest home." | The NOFire AI login token | `go:TestRunPathCannotOpenTheLoginStore` `go:TestOnlyTheLoginVerbReachesTheLoginStore` `go:TestOnlyTheLoginStoreNamesItsService` |
| "A profile cannot name a keychain service named `sh.brig` or `sh.brig.*` as a source." | The NOFire AI login token | `go:TestSourceRefusesBrigsOwnKeychainServices` `go:TestProfileRefusesBrigsOwnKeychainServices` |
| "Brig does not put the sign-in URL on a command line." | The NOFire AI login token | `go:TestOpenerGetsAPrivatePageNotTheURL` `go:TestRedirectPageEscapesTheURL` |
| "Such an error is printed as one line." | The NOFire AI login token | `go:TestTransportErrorTextIsCleaned` `go:TestCertificateErrorTextIsCleaned` `go:TestLoginErrorsAreCleaned` |
| "Brig Community does not link the recorder, and a run with no recorder hook has no relay and goes the way it always did." | Session recording | `go:TestCommunityLinksNoRecorder` `go:TestARunWithNoRelayIsUnchanged` `go:TestAHookRelayRunsTheAttachedExecAndItsStatusIsTheRuns` `go:TestTheHookIsAskedOnlyForHullAndGetsTheRun` |
| "A run whose input or output is not a terminal, or whose stdin and stdout are different terminals, is not recorded and runs exactly as it does without recording." | Session recording | `go:TestARunThatIsNotATerminalSessionIsNotRecordedAndTouchesNothing` |
| "Ctrl-Z does not stop the command: your terminal is in raw mode, so the key reaches the command's own pseudo-terminal as a byte, and the stop signal that terminal raises is discarded because the command is the leader of its own session." | Session recording | `go:TestCtrlZDoesNotStopTheCommand` |
| "The token is not in the argv or the environment of the recorded command, in the spool, or in anything Brig prints." | Session recording | `go:TestTheTokenIsNotInTheChildTheOutputOrTheSpool` |
| "One small package of Brig Enterprise reads it and hands it to the recorder as a value." | Session recording | `go:TestOnlyTheRecordingsGlueCallsAccessToken` `go:TestOnlyTheLoginVerbReachesTheLoginStore` |
| "The recorder cannot open the login store." | Session recording | `go:TestTheRecorderCannotOpenTheLoginStore` |
| "A recording is sent only to the deployment the token was stored for, and Brig does not follow a redirect from it." | Session recording | `go:TestATokenForOneDeploymentIsNotSentToAnother` `go:TestAFlushSendsATokenOnlyToTheDeploymentItWasStoredFor` `go:TestARedirectOfTheOpenIsNotFollowed` `go:TestARedirectOfAnUploadIsNotFollowed` `go:TestNewHTTPClientDoesNotFollowARedirect` |
| "If `SSL_CERT_FILE` or `SSL_CERT_DIR` is set and was not accepted when you signed in with the same value, Brig does not record, because with a CA of its own whoever set the variable could read the token, and a run cannot ask you as `brig login` does, except in the pause for an expired sign-in, described below." | Session recording | `go:TestATrustStoreFromTheEnvironmentStopsTheRecorder` `go:TestAccessTokenWithATrustStoreFromTheEnvironment` `go:TestAValueWithAParentElementIsNeverAccepted` `go:TestLoginRefusesAValueWithAParentElement` `go:TestARelativeTrustStoreIsAcceptedOnlyFromTheDirectoryItWasAcceptedIn` `go:TestLoginStoresTheTrustStoreItAccepted` `go:TestLogoutRemovesTheAcceptedTrustStore` |
| "The spool directory is 0700 and its files are 0600." | Session recording | `go:TestTheSpoolIsPrivate` |
| "A terminal run on hull whose stored token for the deployment has expired pauses before the command starts, prints a line that names the deployment, and runs the sign-in `brig login` runs, in the same code: the same flow, the same questions about a deployment from `BRIG_NOFIRE_URL` and about a trust store from the environment, the same storage and the default lifetime." | Session recording | `go:TestAnExpiredSignInPausesSignsInAndTheRunIsRecorded` `go:TestSignInReplacesAnExpiredLoginWithTheFlowBrigLoginPicks` `go:TestAccessTokenSaysWhenTheStoredLoginHasExpired` `go:TestSignInRefusesADeploymentBrigLoginWouldNotUse` `go:TestSignInWithoutATerminalCannotConfirmADeploymentFromTheEnvironment` |
| "If it fails, times out or you press Ctrl-C, Brig prints the sign-in's error, cleaned as `brig login` cleans it, then one line that says the sign-in did not finish and names `brig login`, sends nothing to the recording routes, and the run goes unrecorded." | Session recording | `go:TestASignInThatDoesNotFinishLeavesTheRunUnrecordedWithOneLine` `go:TestASignInErrorThatSaysToRevokeATokenReachesThePerson` `go:TestCtrlCDuringSignInCancelsOnlyTheSignIn` |
| "The error can say that a token the deployment issued is still valid and must be revoked from the dashboard." | Session recording | `go:TestASignInErrorThatSaysToRevokeATokenReachesThePerson` |
| "Ctrl-C ends the sign-in only: it does not end Brig and the command does not receive it." | Session recording | `go:TestHeldContextKeepsCatchingCtrlCAfterTheFirst` `go:TestCtrlCDuringSignInCancelsOnlyTheSignIn` `go:TestSignInSurvivesASecondCtrlC` `go:TestCtrlCWhileAQuestionIsAnsweredCancelsTheSignIn` |
| "A SIGINT that Brig inherited as ignored is ignored again when the sign-in ends." | Session recording | `go:TestHeldContextLeavesAnIgnoredSIGINTIgnored` |
| "That sign-in is the one other place Brig writes the login store, and it writes it only for the deployment whose token expired." | Session recording | `go:TestOnlyTheRecordingsGlueCallsSignIn` `go:TestSignInRefusesADeploymentBrigLoginWouldNotUse` |
| "The line says that Ctrl-C runs the command without recording." | Session recording | `go:TestAnExpiredSignInPausesSignsInAndTheRunIsRecorded` `go:TestCtrlCDuringSignInCancelsOnlyTheSignIn` |
| "The sign-in waits at most 30 seconds for each keychain call, and Ctrl-C ends the wait. A token that is not stored by then is revoked, and the sign-in has failed." | Session recording | `go:TestSignInEndsWhenTheKeychainDoesNotFinishTheSave` `go:TestCtrlCEndsASignInThatWaitsOnTheKeychain` `go:TestSignInEndsWhenTheKeychainDoesNotOpen` |
| "Two runs with the same expired login do not undo each other: a sign-in that finds an unexpired stored token, before it starts or when it comes to save, keeps that token and revokes only the one it obtained, so both runs use the stored token." | Session recording | `go:TestSignInReturnsAtOnceWhenAnotherRunAlreadySignedIn` `go:TestSignInKeepsALoginAnotherRunStoredAndRevokesItsOwnToken` `go:TestLoginAgainRevokesTheEarlierToken` |
| "The pause is always on the terminal the run uses: when stderr is not that terminal, because it is a file, a pipe or another terminal, everything the pause prints goes to stdout instead, so a redirected stderr cannot hide a sign-in that waits for you." | Session recording | `go:TestThePauseGoesToTheTerminalWhenStderrIsNotOne` `go:TestSignInWritesQuestionsAndNotesToItsWriterAndNotToStderr` |
| "A run that cannot be recorded for any local reason, such as a pipe, two terminals, another runtime or `--json`, does not pause and starts no sign-in." | Session recording | `go:TestAnExpiredSignInOnARunThatCannotBeRecordedStartsNothing` `go:TestTheHookIsAskedOnlyForHullAndGetsTheRun` |
| "A recording id, a batch size or an offset that the deployment sends is checked before Brig uses it." | Session recording | `go:TestOpenRefusesARecordingIDThatIsNotOnePlainSegment` `go:TestARecordingIDIsEscapedIntoOnePathSegment` `go:TestOpenRefusesHostileSizes` `go:TestAHostileNextOffsetIsNotBelieved` `go:TestAHostileAnswerToABatchDoesNotMoveTheOffset` `go:TestABatchSizeSmallerThanAFrameIsFatal` |
| "A 200 whose body is not the deployment's JSON reply, as a proxy or a captive portal can send, counts as no answer: Brig waits and sends again, and does not end the upload or remove the spool for it." | Session recording | `go:TestA200ThatIsNotTheDeploymentsReplyIsRetried` `go:TestACloseThatIsNeverAnsweredByTheDeploymentKeepsTheSpool` |
| "A deployment that refuses the recording for good while the run goes on stops it at once: Brig removes the spool and writes no more of the run's output to disk." | Session recording | `go:TestARecordingRefusedMidRunStopsSpoolingAtOnce` |
| "A spool is removed after 30 days only when the deployment says the recording is not that login's, its details file cannot be used, or the deployment names a position outside the spool." | Session recording | `go:TestAFlushRemovesSpoolsThatCannotBeSentAfterThirtyDays` `go:TestAFlushRemovesASpoolWhoseDeploymentNamesAnOffsetOutsideItAfterThirtyDays` |
| "A lease `mcp` entry is taken only when it names the `nofire` preset and lists its tools one by one." | The host lease | `go:TestVerifyLeaseTakesOnlyTheNofireEntry` `go:TestVerifyLeaseDropsMCPEntriesItDoesNotTake` |
| "Brig drops an entry with a `url`, an `inject`, a `credential`, another preset or the wildcard `*`, and names it as not enforced." | The host lease | `go:TestVerifyLeaseDropsMCPEntriesItDoesNotTake` `go:TestPolicySourceTakesTheNofireServerAndNamesTheRest` `go:TestLeaseRoutesAndBadMCPEntriesReachNoRun` |
| "A lease cannot add a route, bind a secret of your host or name an upstream." | The host lease | `go:TestVerifyLeaseDroppedMCPBindsNothing` `go:TestLeaseRoutesAndBadMCPEntriesReachNoRun` `go:TestASuppliedSetCannotCarryARouteOrASecret` |
| "Brig takes that deployment from the host record the lease was verified against, never from `BRIG_NOFIRE_URL` or another login." | The host lease | `go:TestLeaseServerSignsInAtTheLeasesDeployment` `go:TestMCPDeploymentOnlyForALeaseWithAServer` `go:TestLeaseServerThatCannotBeServedIsUnserved` |
| "Your routes and your other MCP servers stay as in a run with no lease: the broker serves them with your secrets, which stay on the host." | The host lease | `go:TestLeaseLeavesThePersonsRoutesAndOtherServers` `go:TestASuppliedSetLeavesRoutesAndOtherMCPServers` `go:TestASuppliedSetKeepsRoutedSecretsOnTheHost` `go:TestASuppliedSetKeepsMCPCredentialsOnTheHost` |
| "Under a lease that names `nofire`, your own `nofire` server does not apply: the lease's does, with the lease's tool list." | The host lease | `go:TestASuppliedNofireServerReplacesTheLocalOne` |
| "The secret your own `nofire` server names stays on the host." | The host lease | `go:TestASuppliedNofireServerReplacesTheLocalOne` `go:TestASuppliedSetKeepsMCPCredentialsOnTheHost` |
| "A lease whose `mcp` entries were all dropped takes no server from you." | The host lease | `go:TestPolicySourceDroppedMCPOwnsNoServer` `go:TestASuppliedSetWithNoServerLeavesTheLocalNofire` `go:TestLeaseWithNothingTakenLeavesTheRunAsItWas` |
| "A run of another profile gets no MCP server from a lease and is not isolated for it." | The host lease | `go:TestASuppliedMCPServerIsSkippedForAnotherAgent` `go:TestLeaseServerIsSkippedForAnotherAgent` |
| "Under a lease that carries egress, the egress of the run is the lease's, and your own egress rules do not apply." | The host lease | `go:TestPolicySourceDecidesTheRunsPolicies` `go:TestLeaseGivesEgressAndTheNofireServer` |
| "Nothing is written into the guest home from the host for this." | Credentials | `smoke:no credential is written into the workspace` |
| "So every host-side read and write Brig makes inside the guest home goes through an `os.Root` opened on it." | Writing into the workspace | `go:TestMarkerWriteRefusesAPlantedSymlink` `go:TestSetupGitRefusesASymlinkedGitconfig` |
| "A variable on the profile's `deny` list is refused, with the reason." | Credentials | `go:TestDenyAppliesToRefdValues` `go:TestOffSpellingsDoNotForwardADeniedCredential` `smoke:the metered key is refused, and says why` `smoke:a denied key never reaches the guest env line of a run` `smoke:a denied key's value never reaches argv, even under BRIG_ENV_ARGV=1` |
| "Inside Brig, the guest has your guest home mounted as its home, read-write." | The boundary | `smoke:the workspace is mounted as the guest home` `vm:guest-home-read-write` |
| "Name a project on the run line and that project is a second host directory, also mounted read-write, at `/work/<name>`." | The boundary | `smoke:the project is mounted at /work/<basename>` `vm:project-at-work` |
| "The guest gets only the credentials you deliver to it." | What the agent can reach | `smoke:an undeclared ambient variable and its value reach no runtime argv or env line` `smoke:an undeclared ambient variable stays out under an override too` `smoke:the declared credential name reaches the guest` |
| "`--home` pointed at a symlink is refused for the same reason, with the same kind of message, and is fixed by naming the real directory." | Writing into the workspace | `go:TestWorkspaceStillRefusesASymlinkAtTheWorkspace` `go:TestSymlinkedWorkspaceRootIsRefused` `go:TestWorkspaceRefusesASymlinkedParentComponent` |
| "An image under our registry whose signature does not verify stops the boot, under `warn` too." (an image under `ghcr.io/brig-sh/`) | Guest images | `smoke:a bad signature on our own image is reported` `smoke:a bad signature stops the boot (exit 5) with no terminal to ask` `go:TestVerifyRefusesAFailedSignatureWithNoTerminal` `go:TestVerifyRefusesAFailedSignatureWithStdinOnDevNull` |
| "A `scheme://` value read from the environment is refused as an unresolved secret-manager reference." | Credentials | `smoke:a secret-manager reference is not forwarded` `go:TestUnresolvedReferencesAreRejectedButOrdinaryURLsAreNot` `go:TestEnvRefsStillGetTheUnresolvedRefGuard` |
| "The object cosign checked is the object that runs, and the success line names the digest instead of the tag it came from." (the object that runs) | Digest pinning | `go:TestVerifyResolvesVerifiesAndPinsAMatchingDigest` `go:TestRunArgsBootsThePinnedDigest` `go:TestNerdctlBootsTheVerifiedDigest` `smoke:the verified digest is what hull was told to boot` |
| "`brig info --json` names the channel of each credential as its `source`: `environment`, `secret`, `file` or `broker`." (`broker`) | Credentials | `go:TestEnvelopeHasABrokerRow` |
| "A request that fails one step gets the error of that step, and the upstream is never dialed." | broker.md: Request path | `go:TestTokenOfAnotherSandboxIsRefused` `go:TestTokenForAnotherRouteIsRefused` `go:TestPlaceholderInEveryPositionAndEncodingIsRefused` `go:TestRequestAllowMissIsRefusedBeforeResolve` `go:TestNonCanonicalPathIsRefused` `go:TestUpgradeIsRefused` |
| "every request trailer. The rules here edit the headers, and a trailer would carry past them what they remove" | broker.md: Headers | `go:TestRequestTrailersAreNotForwarded` |
| "drops every `Set-Cookie`" | broker.md: Response | `go:TestReflectedCredentialIsRedacted` |
| "drops every header and trailer whose value holds an injected string" | broker.md: Response | `go:TestReflectedCredentialIsRedacted` |
| "replaces each injected string in the body with `[redacted]`, as the body streams" | broker.md: Response | `go:TestReflectedCredentialIsRedacted` `go:TestRedactedEventStreamIsNotBuffered` |
| "So after the token verifies, and before `request.allow` and the credential, the broker scans the request for every live token of the sandbox." | broker.md: Placeholder detection | `go:TestPlaceholderInEveryPositionAndEncodingIsRefused` `go:TestPlaceholderInAHeaderNameIsRefused` `go:TestPlaceholderInTheMethodIsNotAudited` `go:TestTokensStayLiveUntilTheyExpire` |
| "Sent as the carrier of the other route, it fails the route check with 401 before the scan." | broker.md: Placeholder detection | `go:TestPlaceholderOfAnotherRouteIsRefused` `go:TestTokenForAnotherRouteIsRefused` |
| "Each request carries the sandbox whose socket it arrived on." | broker.md: Transports | `go:TestBrigInternalRefusesATokenOnAnotherSandboxsSocket` |
| "The arrival check refuses a request for another sandbox with `404` and `check=arrival`, before the sandbox is looked up or a token is read, so a guest cannot tell another sandbox from one that does not exist." | broker.md: Transports | `go:TestBrigInternalRefusesATokenOnAnotherSandboxsSocket` `go:TestAnotherSandboxsPathReadsAsUnknownFromThisSocket` |
| "A sandbox registered for `brig.internal` is refused on the loopback port the same way." | broker.md: Transports | `go:TestBrigInternalRefusesATokenOnAnotherSandboxsSocket` |
| "The key never leaves the broker." | broker.md: Transports | `go:TestTheCAHandedOverHoldsNoKey` `go:TestTheBrigCAIsCheckedBeforeTheGuestGetsIt` `go:TestTheBrigCAIsDeliveredWithoutItsKey` `macos-smoke:an endpoint run on hvi routes brig.internal to the broker and hands the guest the CA alone` |
| "A diverted connection to it is served as `brig.internal` and never dialed." | broker.md: Transports | `go:TestBrigInternalIsServedOnTheDivertSocket` `go:TestBrigInternalServesTLSOnPort443Alone` |
| "It refuses by closing the socket, and the diverter then resets the guest's connection." | broker.md: Transports | `go:TestDivertClosesOnABadPreamble` `go:TestBrigInternalServesTLSOnPort443Alone` |
| "A connection over either is closed." | broker.md: Transports | `go:TestDivertCapsConnectionsAcrossSandboxes` |
| "`brig policy check` refuses the same runs, with the same words, before a run is tried." | policies.md: MCP servers | `go:TestCheckRefusesMCPServersTheRunRefuses` |
| "The table refuses every other port of the bridge address, except DNS." | policies.md: Routing brig.internal | `go:TestRulesetDivertsBrigInternalOnPort443Alone` |
| "A policy that names another mode still parses." | broker.md: Route modes | `go:TestRouteValidateLeavesAnotherModeToTheBuild` `go:TestAPresetRefusesAModeItDoesNotList` |
| "`brig policy check` refuses the route, and a run refuses it before boot with exit `7`:" | broker.md: Route modes | `go:TestCheckRefusesARouteInAModeNotInThisBuild` `go:TestARouteInAModeNotInThisBuildIsRefused` `macos-smoke:policy check refuses a route in a mode this build does not serve, with stdout one name per line` `macos-smoke:a run bound to a route in a mode this build does not serve is refused with exit 7` `macos-smoke:nothing reached the runtime for a run refused for its route mode` |
| "A route in mode `endpoint` or `host` is refused where its run path cannot reach the broker:" | broker.md: Route modes | `go:TestARunBoundToARouteIsRefusedBeforeBoot` `go:TestCheckRefusesAnEndpointRouteItCannotServe` `go:TestCheckBrigInternal` `go:TestHullRefusesBrigInternalOffTheGateway` `macos-smoke:policy check refuses an endpoint route on vz, naming why` `macos-smoke:a run bound to a route on vz is refused with exit 7, naming why` |
| "`GET /status` on the control socket counts the refusals per sandbox." | broker.md: Placeholder detection | `go:TestPlaceholdersAreCounted` `go:TestStatusCountsPlaceholderRefusals` |
| "A carrier that holds another token is refused." | broker.md: Placeholder detection | `go:TestCarrierHoldingAnotherTokenIsRefused` |
| "the body, up to 8 MiB, and the trailers of a body read to its end. The trailers are not forwarded" | broker.md: Placeholder detection | `go:TestPlaceholderEndingAtTheCapIsFound` `go:TestPlaceholderInATrailerIsRefused` `go:TestRequestTrailersAreNotForwarded` |
| "It looks for each token in these spellings:" (`raw`, `percent`, `json`, `hex` and `base64`, each in upper and lower case, in the path, the query, a header and the body) | broker.md: Placeholder detection | `go:TestPlaceholderInEveryPositionAndEncodingIsRefused` `go:TestBase64AtEveryAlignmentIsFound` `go:TestSpellingsTheScanFindsAndMisses` |
| "So a token split across lines is found, such as base64 wrapped at 76 columns, also inside a JSON string." | broker.md: Placeholder detection | `go:TestPlaceholderInEveryPositionAndEncodingIsRefused` `go:TestSpellingsTheScanFindsAndMisses` `go:TestScanCarriesAnEscapeAcrossWrites` |
| "A gzip or deflate body is scanned as it decompresses, and the encoding is named `gzip+raw` and so on." | broker.md: Placeholder detection | `go:TestCompressedBodies` |
| "A sandbox that is removed takes its tokens and its count with it." | broker.md: Placeholder detection | `go:TestLiveTokensAreBoundedAndPruned` |
| "The tokens of other sandboxes are not looked for." | broker.md: Placeholder detection | `go:TestTokenOfAnotherSandboxInTheBodyPasses` |
| "A body the budget cannot hold is never forwarded unscanned." | broker.md: Holding the body | `go:TestBodyTheBudgetCannotHoldIsRefused` |
| "So one sandbox that stalls its bodies leaves the rest of the budget to the others." | broker.md: Holding the body | `go:TestOneSandboxCannotDrainTheBodyBudget` `go:TestASandboxHoldsAtMostItsShareOfTheBudget` |
| "Each sandbox has its own key, so a token of one sandbox fails the signature check on the path of another." | broker.md: Session tokens | `go:TestSandboxKeysDiffer` `go:TestTokenOfAnotherSandboxIsRefused` `go:TestATokenOfAnotherSandboxIsRefusedOverLoopback` |
| "Removing a sandbox from the broker refuses its tokens from the next request on, with 404." | broker.md: Session tokens | `go:TestRemovedSandboxTokensAreRefused` `go:TestControlProtocolRegistersMintsAndRevokes` |
| "A sandbox added again under the same id has a new nonce and a new key, so the tokens minted before the removal fail the signature check with 401." | broker.md: Session tokens | `go:TestReAddedSandboxDoesNotReviveOldTokens` `go:TestReRegisteringKeepsTokensAndChangingRoutesRevokesThem` |
| "A passthrough route has no session token, so only where its request arrived binds it to the sandbox." | broker.md: Passthrough routes | `go:TestPassthroughRefusesAnUnboundArrival` `go:TestNodeBrokerServesAPassthroughRoute` |
| "A sandbox with neither is refused at registration, with a 400 that names the route." | broker.md: Passthrough routes | `go:TestAPassthroughRouteNeedsABinding` |
| "Brig refuses a run whose merged egress would let the guest reach the upstream's host past the broker." | Credentials | `go:TestAMergedAllowOfThePassthroughUpstreamIsRefused` `go:TestAPassthroughRouteWithNoEgressIsRefused` `go:TestAPassthroughRouteUnderAnAllowDefaultIsRefused` `go:TestARunWhoseEgressReachesAPassthroughUpstreamIsRefused` `go:TestCheckRefusesAPassthroughRouteThatEgressReaches` |
| "A policy whose own `egress.allow` covers the upstream of its passthrough route is refused when it is read, with a message that names the host to remove." | broker.md: Passthrough routes | `go:TestStarterWithAPassthroughRouteIsRefused` `go:TestAnAllowGlobOverAPassthroughUpstreamIsRefused` `go:TestAnAllowCIDRWithAPassthroughRouteIsRefused` |
| "A beta off the list, such as `mcp-client-2025-04-04`, is dropped before the request goes upstream." | broker.md: Passthrough routes | `go:TestPassthroughKeepsTheBetaAllowList` `go:TestClaudeCodePassthroughKeepsAuthorization` |
| "`brig stop`, `brig rm` and `brig rm --all` remove each sandbox they stop from the broker." | broker.md: Lifecycle | `go:TestStopAndRemoveRevokeTheSandboxTokens` `go:TestRemoveAllRevokesEverySandboxsTokens` |
| "The line never holds a credential, a token, a header value or a body." | broker.md: Audit line | `go:TestAuditHoldsNoSecret` `go:TestPlaceholderAuditHoldsNoToken` `go:TestTheAuditLogHoldsNoValueOrToken` |
| "So the line of a request whose token has not verified carries only `method`, `status`, `dur`, `check` and `arrived`, and nothing the sender wrote into the path." | broker.md: Audit line | `go:TestAuditLineOfAnUnverifiedRequestCarriesNoPath` `go:TestAFloodOfUnverifiedRequestsIsBounded` `go:TestAnotherSandboxsPathReadsAsUnknownFromThisSocket` |
| "If the journal cannot be written, the refresh is not sent, Brig reports it as failing, and the broker tries again 30 seconds later at the earliest." | secrets.md: The renewal journal | `go:TestARefreshIsNotSentWithoutItsJournal` |
| "A refused access token in that window is not renewed again." | secrets.md: The renewal journal | `go:TestAFailedPromotionIsServedAndRetried` |
| "It also does this when a sandbox registers a route for the secret, without waiting for a request." | secrets.md: The renewal journal | `go:TestRegistrationRecoversAnInterruptedRefresh` |
| "Writes the journal's document to the secret, and deletes the journal. It does not call the provider" (a crash after the provider answered and the journal took the answer: `renewed`, with the secret still the document the refresh started from) | secrets.md: The renewal journal | `go:TestACrashAfterTheJournalPromotesIt` `go:TestRegistrationRecoversAnInterruptedRefresh` |
| "Keeps the secret, deletes the journal, and renews once at the next request, whatever the expiry." (a crash before the journal took the answer: `renewing`) | secrets.md: The renewal journal | `go:TestACrashBeforeAnyWriteRenewsOnceAndReportsSpent` `go:TestAJournalWhoseRefreshNeverLeftRenewsOnce` |
| "If the provider refuses the token as spent, the secret is reported as failing and is not renewed again." | secrets.md: The renewal journal | `go:TestACrashBeforeAnyWriteRenewsOnceAndReportsSpent` |
| "`renewed`, and the secret already holds the journal's document" (a crash after the secret took the document: the journal is deleted, and nothing else is written or called) | secrets.md: The renewal journal | `go:TestACrashAfterPromotionOnlyClearsTheJournal` |
| "Any journal, and the secret changed since the refresh started" (the journal is deleted, and the secret imported again stays) | secrets.md: The renewal journal | `go:TestARenewedJournalLosesToAReimport` |
| "A journal of another broker that still runs, younger than 10 minutes" (left alone, and not renewed) | secrets.md: The renewal journal | `go:TestAYoungJournalBlocksAndAStaleOneIsIgnored` `go:TestTwoCachesOverOneStoreAgree` |
| "A journal of another broker, older than 10 minutes or dated in the future" (treated as left by a broker that stopped) | secrets.md: The renewal journal | `go:TestAYoungJournalBlocksAndAStaleOneIsIgnored` `go:TestAJournalFromTheFutureIsStale` |
| "A journal of this broker that it did not know of" (deleted, and the renewal goes on) | secrets.md: The renewal journal | `go:TestAnOrphanJournalOfThisCacheIsDeleted` |
| "A journal Brig cannot read: damaged in the store, not one Brig wrote, or a `renewed` document that is not a credential of the secret's kind" (not promoted, and cleared) | secrets.md: The renewal journal | `go:TestAHalfWrittenJournalIsReportedAndCleared` `go:TestAJournalDocumentThatDoesNotParseIsNotPromoted` |
| "Serves the stored document, and reads the journal again 30 seconds later at the earliest" (the store does not answer) | secrets.md: The renewal journal | `go:TestAJournalThatCannotBeReadIsReported` |
| "A broker counts as running when a process of yours has that id and that start time." | secrets.md: The renewal journal | `go:TestAJournalOwnerIsThisUsersProcessWithItsStartTime` |
| "`brig secret delete` removes the journal with the secret." | secrets.md: The renewal journal | `go:TestDeleteAlsoRemovesTheRenewalJournal` `go:TestADeletedSecretTakesItsJournal` |
| "`brig secret read` and `delete` refuse a journal's own name, because a journal can hold the only valid copy of a renewed credential." | secrets.md: The renewal journal | `go:TestReadAndDeleteRefuseAJournalName` |
| "The broker keeps the keys in memory and writes none of them to the secret store or to a file." | The aws route | `go:TestNothingVendedOnDisk` |
| "The broker binds each request to the sandbox registered with the IP the connection came from." | The aws route | `go:TestNodeBrokerServesABoundSandboxOverTLS` `go:TestAnUnregisteredPeerIsRefusedBeforeTheToken` |
| "The broker refuses a loopback or link-local sandbox address for that reason." | The aws route | `go:TestANodeBrokerRefusesALoopbackOrLinkLocalAddress` |
| "A registration that carries the pod UID replaces a registration of the same address with another UID, and the tokens of the old sandbox stop working." | The aws route | `go:TestANewPodReplacesTheStaleRegistrationOfItsAddress` `go:TestAnAddressWithoutTwoUIDsIsNotReplaced` |
| "That broker refuses this route, and a `gcp` route whose secret is a gcloud pointer, because both run a CLI on the host." | The aws route | `go:TestANodeBrokerRefusesAVendingRoute` `go:TestANodeBrokerRefusesAGCloudPointerRoute` `go:TestANodeBrokerNeverRunsGCloudForAPointerThatAppearsLater` |
| "The audit line names the access key id it handed out, and never the secret key or the session token." | The aws route | `go:TestVendAuditHasNoSecret` |
| "`brig broker revoke` keeps it from the route until `brig broker reinstate`: every later run and exec of it is refused." | The aws route | `go:TestARevokedSandboxCannotRegisterAgain` `go:TestARevocationOutlivesTheBrokerUntilReinstated` `go:TestARevocationSurvivesTheSandboxBeingRemoved` `smoke:an exec of a revoked sandbox is refused before the guest gets a token, naming how to reinstate it` |
| "A run with a route that vends is refused when the profile or `BRIG_FORWARD_ENV` also hands the guest `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_PROFILE`, `AWS_DEFAULT_PROFILE`, `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_ARN`, or an `AWS_CONTAINER_*` variable." | The aws route | `go:TestAVendingRunThatForwardsAWSVariablesIsRefused` |
| "It is also refused when `~/.aws` would be in the guest: a guest home that already holds `.aws/credentials` or `.aws/config` (for example `--home ~`), or a profile volume, `files:` binding, onboarding file or host config seed at `.aws`, a host config seed into the guest home itself, or a seed copied from your own `~/.aws` or a directory that holds it." | The aws route | `go:TestAVendingRunRefusesAGuestHomeWithAWS` `go:TestAVendingRunRefusesAWSPutInTheGuestHome` |
| "Brig compares `.aws` as a macOS file system can: with the case folded, and with a letter that is not ASCII taken for the ASCII letters it could fold into." | The aws route | `go:TestAVendingRunRefusesAWSPutInTheGuestHome` |
| "A run with a gcp route is refused when the profile or `BRIG_FORWARD_ENV` also hands the guest `GOOGLE_APPLICATION_CREDENTIALS`, `CLOUDSDK_CONFIG`, `CLOUDSDK_CORE_ACCOUNT`, `CLOUDSDK_ACTIVE_CONFIG_NAME`, a `CLOUDSDK_AUTH_*` variable or a `GCE_METADATA_*` variable." | The gcp route | `go:TestAGCPRunThatForwardsGoogleIdentityVariablesIsRefused` |
| "A profile that sets `HOME` to anything but the guest home is refused too, since `HOME` moves `.config/gcloud` as `CLOUDSDK_CONFIG` does." | The gcp route | `go:TestAGCPRunThatMovesHOMEIsRefused` |
| "`brig broker revoke` keeps it from the route until `brig broker reinstate`: every later run and exec of it is refused." | The gcp route | `go:TestARevokedSandboxCannotRegisterAgain` `go:TestARevocationOutlivesTheBrokerUntilReinstated` `go:TestARevocationSurvivesTheSandboxBeingRemoved` `smoke:an exec of a revoked sandbox is refused before the guest gets a token, naming how to reinstate it` |
| "The boot ends only when Brig stops or removes the sandbox because you asked: `brig stop`, `brig rm`, `brig rm --all`, or `brig run --target <name> --recreate`." | A revocation for one boot | `go:TestBrigStopOrRmThenARunLiftsTheBootRevocation` `go:TestARevokedGuestThatStoppedItselfRunsAgainAfterBrigStop` `go:TestRemoveAllEndsEachSandboxsBoot` `go:TestRecreateEndsTheBoot` `go:TestABootRevocationHoldsUntilTheBootLift` `smoke:brig stop and a fresh brig run lift a boot-scoped revocation, and the new sandbox gets a token` |
| "A guest that powers itself off, a stop that the runtime or a host agent makes, and a restart that Brig makes on its own do not end the boot, and the revocation stays." | A revocation for one boot | `go:TestAGuestThatStoppedItselfKeepsItsBootRevocation` `go:TestARestartBrigMakesOnItsOwnKeepsTheBootRevocation` `go:TestARevokedGuestWithAServerIsNotRestartedUntilItIsStopped` |
| "gcloud creates both stores with no rows whenever it opens them, and an empty store is allowed; a store Brig cannot read as empty is refused." | The gcp route | `go:TestAGCPRunRefusesOnlyAGCloudStoreWithARow` `go:TestEmptySQLiteReadsPageHeaders` |
| "A gcloud configuration in `.config/gcloud/configurations`, or the legacy `.config/gcloud/properties`, that sets an `[auth]` property is refused, since `credential_file_override` or `impersonate_service_account` there points gcloud at an identity elsewhere; one Brig cannot read is refused too." | The gcp route | `go:TestAGCPRunRefusesAGCloudConfigurationThatSetsAuth` |
| "A tmpfs at `.config/gcloud` or `.config` is allowed: it carries nothing from the host." | The gcp route | `go:TestAGCPRunAllowsATmpfsOverGCloud` |
| "Brig compares `.config/gcloud` and `.config` as a macOS file system can: with the case folded, and with a letter that is not ASCII taken for the ASCII letters it could fold into." | The gcp route | `go:TestAGCPRunRefusesGCloudPutInTheGuestHome` |
| "The rest of `.config/gcloud`, which gcloud in the guest writes itself, is allowed." | The gcp route | `go:TestAGCPRunRefusesAGuestHomeWithAGCloudIdentity` `go:TestAGCPRunRefusesGCloudPutInTheGuestHome` |
| "A route that proxies does not send such a pointer upstream: it answers 502 with `check=credential.vendonly`, since the pointer names your AWS profile and role." | secrets.md: A secret behind a route | `go:TestAVendOnlySecretIsNotSentUpstream` `go:TestAWSPointerDocIsVendOnly` |
| "A document of kind `aws` that is not a valid pointer is held back the same way." | secrets.md: A secret behind a route | `go:TestAWSPointerDocIsVendOnly` `go:TestIsMatchesADocumentThatNamesTheKind` |
| "A route that proxies does not send upstream a secret that starts a JSON object and does not decode, such as a pointer cut short before its kind: it answers 502 with `check=credential.malformed`." | secrets.md: A secret behind a route | `go:TestAMalformedJSONSecretIsNotSentUpstream` |
| "A route without `credential.field` does not send upstream a secret that is a whole JSON object, such as a pointer with no `kind` field: it answers 502 with `check=credential.document`." | secrets.md: A secret behind a route | `go:TestAJSONDocumentIsNotSentUpstreamWhole` |
| "In role mode they last 30 minutes, or 25 minutes to an hour with `brig secret import --session-duration`." | The aws route | `go:TestPointerSessionBounds` `go:TestFetchAsksForThePointersSession` `go:TestImportAWSRefusesASessionOutOfRange` |
| "It refuses credentials with no expiry, such as the long-lived keys of an IAM user." | The aws route | `go:TestFetchRefusesNoExpiration` |
| "Self mode is never a default: `brig secret import` refuses an import that names no mode, or more than one." | The aws route | `go:TestImportAWSNeedsAnAnswer` `go:TestImportAWSScopedNeedsOneAnswer` |
| "In scoped mode they last 30 minutes, or 25 minutes to an hour with `--session-duration`, and never longer than the credentials of your AWS profile." | The aws route | `go:TestPointerScopedSessionBounds` `go:TestFetchScopedArgv` `go:TestFetchScopedRetryDoesNotOutliveTheSession` |
| "A scoped secret never yields unscoped keys: the broker fetches its keys only with `aws sts get-scoped-credentials`, always with the policy, and a call that fails hands out nothing." | The aws route | `go:TestFetchScopedNeverExportsCredentials` `go:TestFetchScopedFailureReturnsNoKeys` `go:TestFetchScopedRetryKeepsThePolicy` `go:TestFetchArgsDefaultRunsNothing` `go:TestScopedVendNeverRunsExportCredentials` `go:TestScopedVendFailureHandsOutNoKeys` |
| "Each run and exec prints a line that names the role and its session policies, says that the sandbox has your own identity narrowed by a scope policy, or says that it has your own identity." | The aws route | `go:TestServeRoutesSaysWhoseAWSIdentity` `go:TestServeRoutesNamesSessionPolicies` `go:TestServeRoutesScopedDoesNotClaimYourWholeIdentity` |
| "A secret you import again with another role, mode or scope policy takes effect at the next fetch: the broker does not serve keys it fetched for the old secret, and fetches again." | The aws route | `go:TestCacheRefetchesOnPointerChange` `go:TestCacheRefetchesOnScopePolicyChange` |
| "The secret holds that pointer and no key." | The aws route | `go:TestImportAWSStoresNoCredential` |
| "The broker runs `aws` with every `AWS_` variable removed from its environment, so a variable in your shell, such as `AWS_PROFILE` or `AWS_ACCESS_KEY_ID`, never decides which identity a sandbox gets." | The aws route | `go:TestBrokerAWSEnvHasNoAWSVars` `go:TestFetchEnvIsExactlyCLIEnv` `go:TestEnvironDropsAWSVariables` `go:TestExecEmptyEnvIsEmpty` |
| "No package on the run path links the code that runs `aws`." | The aws route | `go:TestTheRunPathCannotReachAWS` `go:TestOnlyTheImportVerbReachesAWSFromTheCLI` |
| "The guest holds only the session token of the route." | The gcp route | `go:TestGuestEnvGCPRouteHoldsNoSecret` `go:TestServicesRouteForwardsToTheService` `go:TestServicesRouteGuestNeverSeesTheGoogleToken` |
| "A service that allows `POST` has to list paths that name their verb exactly, such as `/v2/entries:list`." | The gcp route | `go:TestServicesRouteVerbPathIsExact` `go:TestServicesRouteWildcardMatchesAVerb` `go:TestServicesRouteLoggingPostRead` |
| "The broker refuses the method-override headers `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override`, the query parameters `$httpMethod` and `httpMethod`, and batch requests." | The gcp route | `go:TestServicesRouteRefusesMethodOverride` `go:TestServicesRouteRefusesBatch` |
| "Self mode is never a default: `brig secret import` refuses a `gcloud` import that names neither mode, or both." | The gcp route | `go:TestGCloudImportNeedsAMode` `go:TestGCloudImportRefusesTwoModes` |
| "A token lives as long as `gcloud` makes it, about an hour, and the broker mints a new one when it has less than 2 minutes left." (the 2 minutes) | The gcp route | `go:TestGetMintsAgainUnderTheMargin` `go:TestAMintCloseToExpiryIsServedForTheFloor` |
| "A minted token is sent only on a route with `services`, to its Google APIs." | The gcp route | `go:TestAGCPRouteInjectsTheMintedToken` `go:TestAPointerOnARouteWithoutServicesIsRefused` |
| "A pointer on any other route is refused with `check=credential.gcponly`." | The gcp route | `go:TestAPointerOnARouteWithoutServicesIsRefused` |
| "A self-mode pointer also names the account of the login, and a token for any other account is refused." | The gcp route | `go:TestMintSelfRefusesAnotherAccount` `go:TestGCloudImportSelfNeedsAnAccount` |
| "In impersonate mode, a token that tokeninfo does not name as the service account is refused." | The gcp route | `go:TestMintRefusesAnotherIdentity` `go:TestMintImpersonateNeedsAnEmail` |
| "The secret holds that pointer and no token." | The gcp route | `go:TestGCloudImportStoresAPointerNotAToken` |
| "It runs `gcloud` without `GOOGLE_APPLICATION_CREDENTIALS`, `CLOUDSDK_CORE_ACCOUNT`, `CLOUDSDK_ACTIVE_CONFIG_NAME` and every `CLOUDSDK_AUTH_*` variable, so a variable in its environment does not decide which identity a sandbox gets." | The gcp route | `go:TestEnvironDropsIdentityVariables` `go:TestTheBrokersEnvironmentDoesNotPickTheIdentity` |
| "The import applies the same rule." | The gcp route | `go:TestDefaultGCloudCLIDropsIdentityVariables` |
| "Neither keeps `CLOUDSDK_CONFIG`, so both read the logins under `$HOME/.config/gcloud`, and the import refuses while `CLOUDSDK_CONFIG` is set." | The gcp route | `go:TestEnvironDropsIdentityVariables` `go:TestGCloudImportRefusesWhileCloudSDKConfigIsSet` |
| "No package on the run path links the code that runs `gcloud`." | The gcp route | `go:TestTheRunPathCannotReachGCloud` |
| "A secret you import again with another configuration, mode or service account takes effect at the next request." | The gcp route | `go:TestAPointerChangeIsNotServedTheOldToken` |
| "When `gcloud` can mint no token, a new run is refused with exit `6`, and a request from a running guest gets a 502." | The gcp route | `go:TestRegistrationIsRefusedWhenTheMintFails` `go:TestCredentialRefusalExits6` `go:TestAFailedMintSendsNothing` |
| "An upstream 401 to a minted token goes back to the guest, with no new mint and no retry." | The gcp route | `go:TestAMintedTokenPassesA401Through` `go:TestAMintedTokenIsNotRenewedOnARouteWithALifecycle` |
| "No token is on a command line, and no error repeats stdout." | broker.md: Minting a token | `go:TestMintArgvPerMode` `go:TestMintNeverEchoesStdout` |
| "So a new run on a lapsed gcloud login is refused at its start, and not at the agent's first Google call." | broker.md: Registration of a gcp route | `go:TestRegistrationIsRefusedWhenTheMintFails` `go:TestRegistrationMintsOnceForAPointer` |
| "A sandbox that was not registered before leaves no tokens behind." | broker.md: Registration of a gcp route | `go:TestRegistrationIsRefusedWhenTheMintFails` |
| "The broker serves only a route that vends on that path, and refuses any other route before it reads the token." | The aws route | `go:TestLinkLocalRefusesARouteThatDoesNotVend` `go:TestVendOnlyArrivalRefusesOtherRoutes` |
| "Brig adds no `allow` rule for it." (the link-local address of a route that vends) | Host services | `go:TestAVendingRunAllowsNoLinkLocalAddress` `go:TestRulesetDivertsTheLinkLocalAddress` |
| "A run without one diverts no link-local address." | broker.md: Transports | `go:TestARunWithoutAVendingRouteHasNoLinkLocalDivert` |
| "The broker closes a connection to any other port of the address." | broker.md: Transports | `go:TestLinkLocalOtherPortIsClosed` |
| "Every other route answers a token sent that way with 401." | broker.md: Routes that vend | `go:TestRawAuthorizationOnlyOnVendRoutes` |
| "The route serves its URL alone, with or without a trailing `/`." | broker.md: Routes that vend | `go:TestVendRefusesPostAndSubpaths` |
| "No key is on a command line, and no error repeats stdout." | broker.md: Fetching keys | `go:TestExecFakeAWS` `go:TestFetchErrorCarriesNoStdout` `go:TestFetchBadOutputCarriesNoOutput` `go:TestFetchTimesOut` |
| "A failed fetch is an error even when older keys are held, since those are about to expire." | broker.md: Fetching keys | `go:TestCacheNeverServesExpired` |
| "The error of the last row goes to `broker.log`, with the sandbox and the route, and never to the guest or to the audit log." | broker.md: Fetching keys | `go:TestAWSFailureGoesToTheBrokerLog` `go:TestVendErrorText` |
| "So a new run that cannot get AWS credentials is refused at its start, and not at the agent's first AWS call." | broker.md: Registration | `go:TestIdenticalRegistrationStillChecks` `go:TestServeRoutesMapsCredentialRefusal` `go:TestCredentialRefusalExits6` |
| "A sandbox that was not registered before leaves nothing behind." | broker.md: Registration | `go:TestRefusedRegistrationLeavesNoState` |
| "The client key never leaves the broker." | broker.md: Upstream | `go:TestTheClientKeyNeverReachesAuditLogOrBody` `macos-smoke:the client key never reaches the broker's audit or log` `vm:client-key-not-in-guest` |
| "A request on a route with `inject.tls` that fails a check before the dial does not reach the upstream." | broker.md: Upstream | `go:TestExpiredClientCertificateNeverDials` `go:TestNotYetValidClientCertificateNeverDials` `go:TestBadClientCertificateSecretIsTLSCertificate` `go:TestBadCASecretIsTLSCA` |
| "A certificate that cannot be read, that is not yet valid, or whose key does not match is `tls.certificate`, and a CA that cannot be read is `tls.ca`." | broker.md: Upstream | `go:TestBadClientCertificateSecretIsTLSCertificate` `go:TestNotYetValidClientCertificateNeverDials` `go:TestBadCASecretIsTLSCA` |
| "A handshake that fails is `tls.handshake`." | broker.md: Upstream | `go:TestUpstreamNotChainingToTheRouteCAIsRefused` `go:TestClientCertificateFromAnotherCAIsRefused` `go:TestHTTP2UpstreamRefusingTheClientCertificateIsAHandshakeFailure` `go:TestAResetIsAHandshakeFailureOnlyOnANewConnection` |
| "On a connection that served requests before, the handshake finished long ago, and a reset there is `upstream`." | broker.md: Upstream | `go:TestAResetIsAHandshakeFailureOnlyOnANewConnection` `go:TestRoundTripReportsANewConnectionOnlyOnce` |
| "every header in `inject.headers.remove` and `inject.headers.set`, with `Authorization` always among them" (a route with a client certificate and no credential) | broker.md: Headers | `go:TestCertificateOnlyRouteSendsNoSessionTokenUpstream` `macos-smoke:the upstream of a certificate-only route gets no Authorization and no session token` |
| "Two sandboxes never share a connection, even when they name the same route and the same upstream." | broker.md: Upstream | `go:TestTwoSandboxesNeverShareAClientCertificateConnection` |
| "It takes over no TLS session cache, key log or setting that skips verification, so no TLS session is shared across sandboxes or certificates." | broker.md: Upstream | `go:TestRouteTransportSharesNoTLSStateWithTheBase` |
| "On a route with `inject.tls.ca`, the `ca` certificates replace the system roots." | broker.md: Upstream | `go:TestRouteCAReplacesTheSystemRoots` `go:TestUpstreamNotChainingToTheRouteCAIsRefused` |
| "A route with `inject.tls.clientCertificate` and no `ca` still verifies the upstream with the system roots." | broker.md: Upstream | `go:TestRouteCAReplacesTheSystemRoots` |
| "The broker presents the certificate and signs the handshake with the key." | broker.md: Upstream | `go:TestClientCertificateIsPresentedUpstream` `vm:client-certificate-presented` |
| "Rotating the secret needs no restart of the sandbox or the broker." | broker.md: Upstream | `go:TestRotatedClientCertificateIsPresentedOnTheNextConnection` `go:TestRotationReachesTheNextRequestWhileAnHTTP2ConnectionIsBusy` `go:TestRotationOfTheCAReachesTheNextRequest` |
| "A request that was already in flight finishes on the connection it started on, with the old certificate, and that connection closes after it." | broker.md: Upstream | `go:TestRotationReachesTheNextRequestWhileAnHTTP2ConnectionIsBusy` |
| "A sandbox that is removed or replaced closes its connections the same way." | broker.md: Upstream | `go:TestRemovedSandboxDropsItsTransports` `go:TestRemovedSandboxBuildsNoTransportAfterwards` |
| "The line never holds the client key." | broker.md: Audit line | `go:TestTheClientKeyNeverReachesAuditLogOrBody` `macos-smoke:the client key never reaches the broker's audit or log` |
| "On success `create` and `update` print to stderr the certificate's subject, issuer and expiry, the length of the chain, and the subject of each certificate that will not be sent, and never the key." | secrets.md: Getting a value in | `go:TestSecretCreateTypeTLSNeverPrintsTheKey` `go:TestSecretCreateTypeTLSAcceptsEveryLayout` |
| "They print it after the value is stored, so a `create` that is refused because the name exists prints nothing." | secrets.md: Getting a value in | `go:TestSecretCreateTypeTLSPrintsTheSummaryOnlyAfterTheWrite` |
| "The next certificate is one that signed the one before and is a CA (basic constraints `CA:TRUE`), so a matching name is not enough." | secrets.md: Getting a value in | `go:TestParseClientCertificateTakesTheIntermediateThatSignedTheLeaf` `go:TestParseClientCertificatePrefersTheCrossSignedCopy` `go:TestParseClientCertificateNeverSendsANonCAWithTheIssuersName` `go:TestParseClientCertificateAcceptsEachKeyKind` |
| "the certificate's extended key usage does not allow client authentication" (a leaf whose extended key usage holds neither `clientAuth` nor `anyExtendedKeyUsage`) | secrets.md: Certificates and CA bundles | `go:TestParseClientCertificateRefusesEachStoreTimeCase` `go:TestParseClientCertificateAcceptsEachClientAuthUsage` |
| "A certificate that appears twice, byte for byte, counts once." | secrets.md: Getting a value in | `go:TestParseClientCertificateCountsTheSameCertificateOnce` `go:TestSecretCreateTypeTLSTakesTheSameCertificateOnce` `go:TestParseClientCertificateRefusesTwoCertificatesThatMatchTheKey` |
| "Any other block whose type ends in `PRIVATE KEY` is refused by name, not read as a missing key." | secrets.md: Getting a value in | `go:TestParseClientCertificateCountsOnlyThreeKeyBlockTypes` `go:TestParseClientCertificateSaysWhyInWords` |
| "The refusal reads `<verb> <name>: the value is not a client certificate: <reason>` for `tls`" | secrets.md: Getting a value in | `go:TestSecretCreateTypeTLSRefusesEachBadValue` `go:TestSecretCreateTypeTLSRefusesAnAmbiguousLayout` |
| "So the order of the blocks never matters, and a bundle that also carries the CA works as it is." | secrets.md: Getting a value in | `go:TestParseClientCertificateBuildsTheChainInAnyOrder` `go:TestSecretCreateTypeTLSAcceptsEveryLayout` |
| "The files are appended in the order given, with a line break between two when the first does not end in one, and the result is stored as given." | secrets.md: Getting a value in | `go:TestSecretCreateSeveralFilesAreAppendedInOrder` `go:TestSecretCreateTypeTLSAcceptsEveryLayout` |
| "The roots are then the certificates in that bundle that are CAs (basic constraints `CA:TRUE`), and the broker does not read the private key in it for that." | secrets.md: Getting a value in | `go:TestParseCAKeepsOnlyTheCertificatesThatAreCAs` `go:TestRouteCAMayNameTheClientCertificateSecret` |
| "A run of a target boots only a configuration you approved." | Brigfile targets | `go:TestRunTargetWithoutApprovalBootsNothing` `go:TestRunTargetAnswersOtherThanYesRefuse` `go:TestRunTargetApprovalIsInvalidatedByEachChange` `go:TestRunTargetApproveTakesOnlyTheCurrentDigest` `smoke:run --target with no approval and no terminal boots nothing, exits 8 and names the digest` `smoke:an edit to a policy the Brigfile names is a run the approval does not cover, and the refusal names it` |
| "A change to the Brigfile or to a file it names while Brig asks does not reach the boot." | Brigfile targets | `go:TestRunTargetBootsTheApprovedSnapshot` |
| "It reads a value from the store only after you approve." | Brigfile targets | `go:TestRunTargetReadsNoSecretBeforeTheApproval` |
| "A project that holds the state directory, or lies inside it, is refused before Brig asks." | Brigfile targets | `go:TestRunTargetRefusesTheStateDirectoryInTheProject` `go:TestTheApprovalStore` |
| "brigd, and every other path that boots a sandbox, refuses one." | Brigfile targets | `go:TestEnsureRunningRefusesATargetThatWasNotAdmitted` `go:TestBrigdStartsNoSessionOfABrigfileTarget` |
| "An approval of `dev` does not approve `review`, another session of `dev`, or `dev` in another checkout of the same repository." | brigfile.md: Where approvals are kept | `go:TestRunTargetApprovalIsForOneSession` |
| "It holds no secret value." (the approval) | brigfile.md: What an approval covers | `go:TestRunTargetShowsNoSecretValue` `go:TestTheApprovalSubjectHoldsNoValue` |
| "A change to another file in the project, such as your source code, does not." | brigfile.md: What an approval covers | `go:TestRunTargetApprovalSurvivesASourceEdit` |
| "A profile the repository wrote cannot name a host path, a host program, the source of a secret, a variable from your environment, the shared network or a hypervisor." | Brigfile targets | `go:TestARepositoryProfileMayNotReachTheHost` `go:TestAnInlineProfileMayNotReachTheHost` `go:TestARepositoryProfileMayNotWeakenTheNetwork` `go:TestARepositoryProfileKeyInTheWrongCaseIsRefused` `smoke:a refused Brigfile exits 1 and names the file and the field` |
| "A file that a Brigfile names must lie inside the project." | Brigfile targets | `go:TestParseRefusesAFilePathThatIsNotPlain` `go:TestLoadRefusesASymlinkThatLeavesTheRoot` `go:TestLoadRefusesABrigfileThatLeavesTheRoot` |
| "A link that leaves the project is refused, and the file it points to is not loaded." | Brigfile targets | `go:TestLoadRefusesASymlinkThatLeavesTheRoot` `go:TestLoadRefusesABrigfileThatLeavesTheRoot` |
| "A link that stays inside the project is accepted." | Brigfile targets | `go:TestLoadAcceptsASymlinkInsideTheRoot` |
| "`builtin:` takes the profile Brig ships." | Brigfile targets | `go:TestLoadBuiltinIgnoresAUserOverride` |
| "It ignores a profile file of the same name in your profile directory." (`builtin:`) | Brigfile targets | `go:TestLoadBuiltinIgnoresAUserOverride` `go:TestConfigNotesAnIgnoredUserOverride` |
| "The policies you attached to a built-in profile apply to a target on that profile only." | Brigfile targets | `go:TestPlanTargetAppliesAttachmentsOnlyToABuiltIn` |
| "A profile the repository wrote gets none of them, and reads none of the settings you keep for a profile of the same name." | Brigfile targets | `go:TestPlanTargetAppliesAttachmentsOnlyToABuiltIn` `go:TestPlanTargetReadsNoSettingOfTheProfileNameItChose` |
| "Each session of a target has its own sandbox and its own guest home." | Brigfile targets | `go:TestPlanTargetSession` |
| "Two checkouts of one repository, and two targets of one checkout, never share either." | Brigfile targets | `go:TestPlanTargetSandboxesAreTheirOwn` `go:TestBRIGNameMayNotTakeATargetsName` `go:TestARepositoryClaudeCodeNeverReachesYourSession` `smoke:two checkouts of one Brigfile get different sandbox names and homes` |
| "`brig target ls` and `brig config` write nothing, and `brig init` writes only the Brigfile." | Brigfile targets | `go:TestBrigfileVerbsTouchNothing` |
| "None of them looks for a runtime, opens your secret store or starts a sandbox." | Brigfile targets | `go:TestBrigfileVerbsTouchNothing` `smoke:the Brigfile verbs ran nothing` |
| "A route of a repository policy may take over git only for the host it sends to." | Brigfile targets | `go:TestARepositoryRouteTakesGitOnlyForItsOwnUpstream` `go:TestARepositoryRouteMayTakeGitForItsOwnUpstream` `go:TestAPolicyOfYourOwnIsNotHeldToTheRepositoryRules` `smoke:config refuses a repository route that takes over git for another host` `smoke:plan refuses a repository route that takes over git for another host` |
| "A repository policy may not declare a passthrough route." | Brigfile targets | `go:TestARepositoryPolicyMayNotDeclareAPassthroughRoute` |
| "A repository policy may not change how a preset sends its secret." | Brigfile targets | `go:TestARepositoryPolicyKeepsAPresetAsItShips` `go:TestARepositoryPolicyMayUseEveryPresetAsItShips` |
| "the preset's git rewrites move with it" (`github-token` on another host) | Brigfile targets | `go:TestAPresetsGitRewritesFollowItsUpstream` |
| "The row lists the git URLs that the route takes over and the guest variables that it sets." | Brigfile targets | `go:TestTheRouteRowSaysWhatPutsTrafficOnTheRoute` `go:TestPlanRoutesCarryTheGuestWiring` `smoke:plan --target says which git URLs a route takes over, and that a preset was moved` |
| "A tool the policy does not name never reaches the server." | MCP servers | `go:TestServeRefusedCallNeverReachesUpstream` `smoke:brig.internal answers a call to a tool the policy does not name with a JSON-RPC error, and a token it never minted with 401` |
| "The credential of a server is never in the guest: not in the environment, in argv, in `/brig/mcp/mcp.json`, in the guest home or in a response body that echoes it." (not in the environment, argv or the configuration) | MCP servers | `go:TestMCPConfigHoldsNoToken` `go:TestMCPSecretIsWithheldFromTheGuestEnv` `smoke:an MCP run on hvi hands the guest its token in the environment and an MCP configuration without it` |
| "The credential of a server is never in the guest: not in the environment, in argv, in `/brig/mcp/mcp.json`, in the guest home or in a response body that echoes it." (not in a response body that echoes it) | MCP servers | `go:TestServeRedactsCredentialFromResponse` |
| "A profile that binds the secret of an MCP credential has the binding dropped." | MCP servers | `go:TestMCPSecretIsWithheldFromTheGuestEnv` `go:TestMCPSecretIsWithheldFromTheGuestFiles` |
| "It is signed with a key of its own, `mcpkey`, so it is no route token, and a route token is no MCP token." | MCP servers | `go:TestMCPRefusesRouteTokens` `go:TestRoutesRefuseMCPToken` |
| "The plan, and the approval prompt of a target, list each server with its upstream, its secret and its tools." | MCP servers | `go:TestPlanListsMCPServers` `smoke:brig plan names the MCP server, its upstream, its secret and its tools` |
| "The broker gets the token by running the `brig` installed beside it, and only if that file, its directory and every directory above it are owned by you or root and no other user can write them." | MCP servers | `go:TestAddMCPSourceRefusesAnUntrustedHelper` `go:TestHelperOwnerChecked` `go:TestHelperAncestorsChecked` `go:TestHelperACLChecked` `go:TestAddMCPSourceNoHelperBesideTheBroker` `go:TestHelperTokensRecheckTheHelper` |
| "The registration does not name the helper." | MCP servers | `go:TestAddMCPRegistrationCannotNameTheHelper` `go:TestHelperTokensArgsFixed` |
| "The broker runs a private copy of the `brig` it verified when the run registered from the host, because a sandbox that can write the original, such as through a checkout mounted read-write, writes it as you." | MCP servers | `go:TestAddMCPSourceRunsThePrivateCopy` `go:TestHelperTokensRecheckTheHelper` `go:TestHelperTokensRunOnlyAPinnedHelper` |
| "The broker sends the supplied token only to a preset server, never to a server with a `url` you wrote, to another server or to a route." | MCP servers | `go:TestAddMCPSourceOnlyForPreset` `go:TestAddMCPSourceNotSentToOtherServer` `go:TestMCPSourceSetOnRegistration` `go:TestMCPCredentialSourceChecked` |
| "The broker holds the supplied token in memory until shortly before it expires, and drops it when a sandbox registers its source again and when the last sandbox that uses it is removed or revoked." | MCP servers | `go:TestHelperTokensCachesUntilNearExpiry` `go:TestMCPSourceCacheClearedByRegistrationAndRemoval` |
| "The broker replaces the supplied token in a response, as it does any credential." | MCP servers | `go:TestProxySourceTokenRedacted` |
| "A secret that a supplied credential replaces stays out of the guest." | MCP servers | `go:TestSourceReplacedSecretStillWithheld` |
| "A run whose build supplies no credential refuses a preset server with no `credential.secretRef`." | MCP servers | `go:TestCommunityRefusesNoFireWithoutCredential` `smoke:brig refuses a preset MCP server with no credential when the build supplies none` |
| "The plan and the approval show the source's name and its address, with any character a terminal would not show as itself escaped." | MCP servers | `go:TestPlanMCPSourceTextIsPrintable` `go:TestApprovalDigestChangesWithCredentialSource` |
| "A step of the build that may ask you something runs only after the approval." | MCP servers | `go:TestMCPCredentialPrepareWaitsForTheApproval` `go:TestMCPCredentialPrepareRunsBeforeTheBoot` |
| "The helper exchanges the login only for the MCP URL that the deployment publishes." | MCP servers | `go:TestHelperRefusesAnotherURL` |
| "The helper prints only the derived token, and no login token appears in its output or its errors." | MCP servers | `go:TestHelperPrintsToken` `go:TestHelperErrorsNeverHoldToken` `go:TestHelperErrorsNeverHoldALongTokenPrefix` `go:TestHelperErrorsNeverQuoteTokenType` |
| "The broker and the guest cannot open the login store." | MCP servers | `go:TestRunPathCannotOpenTheLoginStore` |
| "A deployment's MCP URL that is not printable ASCII is refused." | MCP servers | `go:TestDiscoverMCPResourceRefusesUnprintable` |
| "Brig holds it for at most 168 hours whatever lifetime NOFire AI states." | MCP servers | `go:TestExchangeClampsTheLifetime` |
| "The route refuses every other call except `GET /v1/models` and `GET /v1/models/{id}`." | What is still exposed | `go:TestRequestBodyRefusesCallsOutsideTheAllowList` `go:TestMessagesSiblingsAreRefusedOnABodyRoute` |
| "On an Anthropic route, `request.body` checks `POST /v1/messages` for the model, the tool names, `max_tokens` and every string in the body." | What is still exposed | `go:TestRequestBodyRefusalsHappenBeforeResolve` `go:TestRequestBodyTextRuleReadsTheWholeBody` `go:TestRequestBodyReadsKeysAsTheUpstreamDoes` |
| "The patterns read the path and the query of every call the route serves as well." | What is still exposed | `go:TestRequestBodyTextRuleReadsThePathAndTheQuery` `go:TestRequestBodyRefusedCallWithholdsAMatchedPath` `go:TestUnescapeLeniently` |
| "With `models` set, a `GET /v1/models/{id}` is refused for a model the rule does not take." | What is still exposed | `go:TestRequestBodyModelsRuleReadsTheModelOfARead` |
| "On a route with `request.body.tools`, the broker drops the `Anthropic-Beta` values `inline-tools-2026-09-15` and `mid-conversation-tool-changes-2026-07-01` before it forwards a request." | broker.md: `request.body` | `go:TestRequestBodyToolsDropsToolBetas` |
