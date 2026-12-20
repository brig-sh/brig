# Brief: file and test lists

Line numbers are for an older commit; match by symbol and text.

### B4. `feat(runtime)!: remove the nerdctl runtime`

**internal/runtime, delete whole files** **[ran: builds without them]**

- `nerdctl.go`, `nerdctlegress.go`, `nerdctlbriginternal.go`
- `ttyeof_linux.go`, `ttyeof_other.go` (`consumePendingEOF` is called only at
  `nerdctl.go:835,855`)
- `default_other.go`, `default_darwin.go` and with them `lookHull`
  (`defaultKind` is `"hull"` everywhere; inline it in `DetectFor`). Not
  compiled. `default_other_test.go` keeps `TestDefaultKindOnLinuxFollowsHull`,
  rewritten against `DetectFor` with an empty `PATH` instead of `lookHull`
- Tests: `nerdctl_test.go`, `nerdctl_exists_test.go`, `nerdctldivert_test.go`,
  `nerdctlegress_test.go`, `ttyeof_linux_test.go`

**internal/runtime, move out of the deleted files first** **[ran]**

| Symbol | From | To | Why it stays |
| --- | --- | --- | --- |
| `(DivertRoute).arg` | `nerdctlegress.go:391` | `gateway.go`, beside `gatewayDivert` (:781) | hull's gateway calls it |
| `GatewayDir` | `nerdctlegress.go:332` | `gateway.go` | `internal/wrap/projects.go:265` |
| `EgressDir`, `egressDir` | `nerdctlegress.go:317-328` | `host.go` | `internal/wrap/projects.go:269` (`checkMountGateway`). Keep the refusal |
| test helper `stageBootAssets` | `nerdctl_test.go:12` | `boot_test.go` | `boot_test.go`, `bootresolve_test.go`, `hull_test.go` use it |
| tests `TestBootKernelNameFollowsArch`, `TestWithDigest`, `TestBootArtifactsReportsWhichFileIsMissing` | `nerdctl_test.go` | `boot_test.go`, `runtime_test.go` | they never touch the driver |
| `var _ NetworkInspector = &hull{}` | `TestNerdctlSandboxNetworkConfirmsAbsence` | `networkinspect_test.go` top level | compile-time check |

**internal/runtime, edit**

| File | Change |
| --- | --- |
| `runtime.go` | Package comment (:1-10). `DetectFor` (:604-646): no `defaultKind`, `case "nerdctl"` returns the removed-setting error of 5.2, default says `(want hull)`. Delete `OnPath` (:653-660, not compiled): its only callers are `index.go:563,571`, and "never looks for nerdctl or docker on PATH" is a done-when. `otherRuntimeBin` (:678-701): keep the `hull` arm, which reads a base name and a version word and no PATH; drop `case "nerdctl"`. Comments at :91, :207, :213, :221, :244, :494, :506, :597, :783 |
| `hull.go` | :104-112 one Linux message (5.3). :152-162 `Fallback`: delete. Comments at :29, :140, :182, :387, :483, :865, :940, :1098, :1336, :1372, :1393, :1863 |
| `capability.go` | `records` rows :89-95 for nerdctl and docker, `dockerWhy` :98, comments :28, :57-65 |
| `routemode.go` | `EndpointNerdctlWhy` :63-64 (no other user), `endpointDockerWhy` :69, `runcBackend` :81, rows :97-104, `modeKey` :155-171, the nerdctl branch of `CheckBrigInternal` :261-263, `RoutePath` :280-297 |
| `rootfsmode.go` | Delete `(n *nerdctl) overlayRoot`, `rootfsMode`, `overlayMonitor`, `isUruncShim`; the `*nerdctl` cases in `OverlayRootFor` :103 and `OverlayMonitorFor` :134; reword :106. Keep `containerdSnapshotter`, `nerdctlToml`, `tomlSnapshotter` |
| `isolation.go` | The two `dockerDriver` branches (:157-166, :211-217). Leave `shimBoundary` and `containerdIsolation`: hull on Linux builds its row with them (`hull.go:210,222`) |
| `vm.go` | Delete `(n *nerdctl) VM`, `GatewayFiles`, `procCmdline`; drop the `path/filepath` import |
| `networkinspect.go` | Delete `(n *nerdctl) SandboxNetwork` :162-223 and `addresslessUruncTAP` |
| `egressswap.go` | Delete `(n *nerdctl) SwapEgress`, `RevertEgress` :229-269; comments :18-38, :82-90 |
| `boot.go` | :295 `_ BootResolver = (*nerdctl)(nil)`; comments :20, :132 |
| `place.go` | `case kind == "nerdctl"` :24, comment :14-16 |
| `bundleenv.go`, `fallback.go`, `publish.go:23`, `doctor.go:47,93` | comments only |

**internal/wrap**

| File | Change |
| --- | --- |
| `index.go` | Keep `unrecordedRuntime() == "nerdctl"` on Linux: it is history, and it is what makes hull refuse those entries. `OtherRuntimeError` and `runtimeSetting` (:505-531): for a recorded `nerdctl` or `docker` use the text of 5.4, with no setting to set. `runtimeRefusal` (:548-573): drop both `OnPath` calls and the `OnPath` field. Comments :117-119, :446-472 |
| `run.go` | `mountRefusal` :185-200: keep the non-hull branch (fail closed for a runtime Brig cannot name), reword the comment. Comments :164, :216, :645, :895, :906 |
| `briginternal.go:176` | Refusal text "and on nerdctl with urunc; run there" |
| `approval.go:318` | `CONTAINERD_RUNTIME` in `approvalGlobalSettings`. **Check before removing**: if the list feeds an approval digest, removing a name invalidates stored approvals. If it does, leave it |
| `network.go:77, 362, 397-399`, `routes.go:176`, `envelope.go:145`, `verify.go:382, 743`, `brokerreport.go:271`, `plugins.go:58` | comments only |

**internal/cli**

| File | Change |
| --- | --- |
| `main.go` | Help text :187 `BRIG_RUNTIME hull`. Beside `RemovedDirSetting` (:498) call a new `runtime.RemovedSettings()`; the same at `cmd/brigd/main.go:864`. Comments :8, :4756 |
| `doctor_host.go` | Not compiled. Delete `cniDirs`, `defaultCNIDir`, `cniPlugins`, `cniCheck`, `cniCheckIn` (:320-408) and the call at :90-92. `notTheBundle` (:445) is always "" for hull: delete it and its use in `runtimeCheck`. `rootlesskitPath` (:188-208): keep, reword. Comment :60-72 |
| `doctor.go:462`, `fallback.go:6`, `logs.go:29`, `shtarget.go:32`, `telemetry.go:300` | comments only |

**Elsewhere in the core module**

- `internal/policy/coverage.go:22` `EnforcementNote`: drop "nerdctl or". The
  string is mirrored at `docs/policies.md:51, 1011, 1259, 1262, 1292, 1644,
  1842`.
- `internal/telemetry/telemetry.go:166`, `internal/profile/profile.go:161`,
  `internal/divert/divert.go:8`: comments.
- `internal/profile`, `internal/verify`: no runtime code. Everything there is
  registry credentials, Docker config and image references, and stays.

**test/conformance** **[agent]**

- `backend.go`: the `"nerdctl"` entry (:37) and comments :27-32, :39-41;
  `bundleMismatch` :91-100; `nerdctlStack` :157-191; `nftRow` :195-203;
  `nerdctlDigest` :316-338; `nerdctlExitRE`, `nerdctlExit` :354-381.
- `runner.go`: `case "nerdctl"` :210-217, branches :657-658, :683-685,
  :760-762.
- `main.go`: flag help :41-45; `defaultBackend` :154-159 returns `hull-linux`
  on Linux.
- `cases.go:163-168`: the generic `unprovenWhy` is reached only on nerdctl.
- `runner_test.go` fake: `nerdctlExits`, `bootedByTag`, `fakeNFT`, the `nft`
  case.

**enterprise/ (separate module; run its four gates)** **[agent; never built
without the driver, so compile it first]**

| File | Change |
| --- | --- |
| `internal/hostagent/report.go:611-626` `runtimeName` | fallback `"nerdctl"` becomes `"hull"` |
| `internal/hostagent/contain.go:119-137` `runtimeState` | nerdctl status words. Delete with `TestANerdctlStatusReadsBackInHullsWords`, or keep both. Check first what a Linux hull prints in `ps` **[assumed]** |
| `cmd/brig/agentstart.go:39` | drop `BRIG_CONTAINERD_RUNTIME` from the forwarded names |
| `internal/nofireauth/resultpage.go:29`, `docs-pending/host-agent.md:72` | wording |
| `script/smoke.sh:259-314` | ported in B1; B4 only deletes what is left |
| `script/smoke.sh:206-236` | `plan` checks run with no `BRIG_RUNTIME` under `PATH=/usr/bin:/bin`. On a CI runner today that resolves to docker. After B4 it is "no hull". Give `mcp_env` the hull stub (do it in B1) |
| `internal/hostlease/relaxation.go:59`, `relax_test.go:417`, `relaxation_test.go:201` | `egress.ErrNoKernelDeadline`: B5 |

**Scripts, install, build, CI** **[agent, spot-checked]**

| File | Lines | Change |
| --- | --- | --- |
| `script/smoke.sh` | 2719-2772 | Delete the section (10 labels). In "exit codes" (near :3187, where `BRIG_RUNTIME=podman` exits 4) add: `BRIG_RUNTIME=nerdctl` exits 4 and names hull; `BRIG_CONTAINERD_RUNTIME` set is refused; a Linux run with no hull names the bundle |
| | 2773-2954 | Delete what is left after B1's ports: the shim loops, the kata/runc `--isolation` refusals, the running-sandbox inspect checks |
| | 2674-2718 | "no runtime": L2715 expects `BRIG_RUNTIME_BIN` in the `ls` text. Keep that word in 5.3 |
| `script/egress-conformance.sh` | 12-18, 78-91, 105 | hull-linux is the Linux backend; export `BRIG_RUNTIME=hull` unconditionally on Linux |
| `script/claims-vm.sh` | 6, 683, 712, 720, 723 | `for cand in hull`; the skip string is compared verbatim by the self-test, change all three together |
| `script/network-isolation-vm.sh` | 18, 30-33, 152, 182 | Linux arm sets `BRIG_RUNTIME=hull`; drop the nerdctl exec form |
| `script/check-guest-image.sh` | 118-143, 244-262, 389 | hull only; the `create`/`export` listing fallback goes |
| `script/hull-linux-boot.sh` | 59 | keep `BRIG_RUNTIME=hull` until B7 |
| `install.sh` | 12-13, 42-44, 75-78 | comments and the `BRIG_INSTALL_RUNTIME=0` help. It prints nothing about nerdctl today |
| `Makefile` | 71 | comment |
| `.goreleaser.yaml` | 312-314, 361-362 | cask caveats |
| `.github/ISSUE_TEMPLATE/bug_report.md` | 28, 50 | `hull ps`, `hull --version` |
| `.github/pull_request_template.md` | 32 | "hull on macOS and Linux" |
| `.github/workflows/*` | | no runtime mention; `hull-linux.yml:84-87` has a stale note, optional |

**Docs (step 2)** **[agent]** The per-line list is long; the executor should
re-grep, since #826 moves lines. Whole sections that go:

- `docs/runtimes.md`: row :32; rows :56, :89, :93, :136-139; the nerdctl
  command block :248-280; :330-375 rewritten (one runtime, leftover sessions);
  the nerdctl block of "What Brig requires of each" :464-488; :518-521;
  docker and shim rows of "Swapping one out" :651-664; :648-649.
- `docs/policies.md`: "How nerdctl enforces a policy" :1850-1927 with its four
  sub-headings; six error rows :1770-1777; rows :1807, :1812 and paragraph
  :1815-1816.
- `docs/security.md`: :81-85, six ISOLATION examples :105-110, :113-117, :139,
  :972-980 (read to its end first), row :1884, :1896-1904, :1917-1927; reword
  :79, :1887, :1908, :2245. Leave the dated measurement at :2001.
- `docs/troubleshooting.md`: rewrite :55-73 and :149-165; delete :892-905,
  :907-933, :935-973; :975-1020 trimmed: the flag stays and still refuses, but no runtime Brig drives reports less than a microVM.
- `docs/install.md`: :7, :277-297 (where hull comes from without the bundle),
  :328, :405. `README.md:35` and `install.md:371` stay true.
- `docs/releasing.md:306-360`: the Linux half of the conformance procedure.
- `docs/broker.md`: rows :1485, :1557; sentences :11, :1426, :1459, :1469,
  :1514-1517.
- `docs/cli.md`: :109, :706-708, :754-771, :1443, :1463-1471, :1499-1503,
  :1626-1628 (row :1626 says `hull`, and what a retired value does), drop
  :1631; `--isolation` text :1327, :1477-1488trimmed the same way. Keep :333-338, the
  `on nerdctl` rows of `brig ls`.
- One-line edits: `docs/cli-enterprise.md:445, 590, 616`,
  `docs/migration.md:215-216` and the "Removed in" table, `docs/stability.md`,
  `docs/telemetry.md:47, 207`, `docs/secrets.md:802`,
  `docs/profiles.md:873-875`, `docs/guest-image.md:154, 178-180`,
  `docs/brigfile.md:445-447`, `docs/brigd.md:153-157`,
  `docs/completions.md:104`, `CONTRIBUTING.md:13, 78`, `AGENTS.md:85`,
  `SECURITY.md:39-41`.
- `docs/claims.md`: drop row :138 (its sentence and its test go in B5); remove
  the token `go:TestNerdctlBootsTheVerifiedDigest` from row :121; keep the
  quoted sentence of row :241 intact when editing `security.md:1931-1933`,
  and replace its token `go:TestRulesetDivertsTheLinkLocalAddress` in B5;
  prose :65.

Stays, untouched: every file in `docs/manual-tests/` (dated records, including
the two `egress-conformance-nerdctl-*` files and their links at
`docs/policies.md:1962-1965`); `DOCKER_CONFIG`, credential helpers,
`docker.io/...` references, `docker buildx` in CI; `docs/non-goals.md`.
Two manual-test pages read as living procedure and link into text B4 removes:
`egress-policy-linux.md:11,17-26` and `sandbox-reachability.md:24-40`. Leave
them, and fix only the dead anchor in `egress-policy-linux.md:11` if a link
checker complains **[assumed: no anchor checker found]**.


## Tests

**Session tests: rewrite in B4, names kept.** They use fakes and compile
after the removal, but encode "set `BRIG_RUNTIME=nerdctl`" as the way out.

- `internal/wrap/sessionruntime_test.go`:
  `TestASessionOnOneRuntimeIsRefusedOnAnother`,
  `TestASessionWithNoRecordedRuntimeIsAnyRuntimes`,
  `TestSandboxesOfOtherRuntimes`, `TestTheRefusalNamesASettingThatWorks`
  (asserts the three settings: now asserts the retired text for nerdctl and
  docker), `TestStopAndRemoveOnAnotherRuntimeAreRefused`,
  `TestTheRefusalNamesForgetWhenTheRuntimeIsOffPath` (the PATH distinction
  goes: a retired runtime always names `--forget`),
  `TestOnLinuxHullRefusesASessionWithNoRecordedRuntime`,
  `TestOnLinuxListingUnderHullKeepsASessionWithNoRecordedRuntime` (drop the
  nerdctl-reader half), `TestOnMacOSASessionWithNoRecordedRuntimeIsHulls`,
  `TestTheRefusalOfAnUnrecordedSessionCountsDockerAsReachingIt` (its subject,
  the PATH lookup of docker, is removed: delete under the label).
- `internal/cli/sessionruntime_test.go`:
  `TestRemoveOnAnotherRuntimeTouchesNothing`,
  `TestForgetForgetsASessionOnAnotherRuntime`,
  `TestForgetIsOnlyForASessionOnAnotherRuntime`,
  `TestListingUnderOneRuntimeKeepsAnothersSession`,
  `TestRemoveUnderHullOfASessionWithNoRecordedRuntime`,
  `TestTheCommandLineForgetsASessionOnAnotherRuntime`,
  `TestForgetATargetsSessionOnAnotherRuntime`,
  `TestListingShowsTheSessionsOfAnotherRuntime`. These stay almost as they
  are: a session recorded on nerdctl is exactly the leftover case. Drop the
  `pathWith("nerdctl")` variants.

### 4.2 Truly nerdctl-only: delete in B4 under `removes-tests`

`internal/runtime` (74) **[agent]**

- `nerdctl_test.go`: `TestNerdctlRefusesGenericBootOnDocker`,
  `TestTmpfsReachesTheCreateLine`, `TestRepoDigest`,
  `TestSandboxNetworkIsNamedAfterTheSandbox`,
  `TestPruneNetworksKeepsWhatIsInUseAndWhatIsNotOurs`,
  `TestNerdctlRefusesASharedKernelShim`,
  `TestNerdctlDoesNotRefuseUruncOrAnUnknownShim`,
  `TestNerdctlRefusesAPathToASharedKernelRuntime`,
  `TestNerdctlLeavesAPathToAnUnknownBinaryUnplaced`,
  `TestTheSharedKernelRefusalCoversASandboxAlreadyRunning`
- `nerdctldivert_test.go`: `TestEgressSpecRecordsTheDivert`, `TestDivertArgs`,
  `TestARunWithADivertStartsTheResolver`,
  `TestARunWhoseDivertCannotBeSetUpIsRefused`,
  `TestARunWithNothingToDivertStartsNoResolver`
- `nerdctlegress_test.go`: `TestParseBridge`, `TestOrphanTables`,
  `TestUpstreamsReadsIPv4Nameservers`, `TestWithDNSGoesBeforeTheImage`,
  `TestBootMark`, `TestABootLeavesARunningSandboxAlone`,
  `TestARunGivesTheGuestTheResolver`,
  `TestABootWhoseBridgeIsElsewhereIsRefused`,
  `TestNerdctlRefusesWhenNFTFailsInTheNamespace`,
  `TestAResolverThatExitsFailsTheBoot`
- `bootresolve_test.go`: `TestNerdctlResolveRefusesDockerBeforeFetching`
- `briginternal_test.go`: `TestNerdctlProbeBrigInternal`
- `canrun_test.go`: `TestDockerRefusesAPolicyItCannotEnforce`
- `capability_test.go`: `TestNerdctlRefusesWhenTheNFTProbeFails`,
  `TestNerdctlRefusesAPolicyWithoutANetworkOfItsOwn`,
  `TestDockerRefusalNamesDocker`
- `egressswap_test.go`: `TestEgressControlIsNoOtherSandboxesLock`,
  `TestEgressControlFitsAUnixSocket`, `TestNerdctlSwapsThroughTheResolver`
- `fallback_test.go`: `TestNerdctlFallbackToDockerIsReported`,
  `TestNerdctlFoundSaysNothing`, `TestDockerNamedBySettingSaysNothing`
- `isolation_test.go`: `TestNerdctlReportsAMicroVMOnTheUruncShim`,
  `TestNerdctlReportsASharedKernelWhenTheShimIsReplaced`,
  `TestNerdctlWillNotGuessAtAnUnknownShim`, `TestDockerIsReportedAsDocker`,
  `TestNerdctlReportsASharedKernelForAPathToRuncOrCrun`,
  `TestNerdctlRefusesTheRuncShimBinaryByNameOrPath`,
  `TestNerdctlKeepsTheUruncShimBinaryAllowedByNameOrPath`,
  `TestNerdctlPlacesAShimNameByTheShimContainerdStarts`,
  `TestNerdctlDoesNotCallARuncShimUnderAUruncPrefixAMicroVM`,
  `TestNerdctlNamesNoHypervisorItDidNotPass`,
  `TestDockerNamesNoHypervisorOnAGenericBoot`, `TestNerdctlNamesNoRootfsType`,
  `TestNerdctlNamesNoSettingWhenUnset`,
  `TestNerdctlNamesTheSettingBehindTheShim`,
  `TestNerdctlNamesTheMonitorItPassesOnAGenericBoot`,
  `TestNerdctlNamesTheRootfsModeItPasses`,
  `TestNerdctlNamesAnUnknownMonitorAsAsked`,
  `TestDockerIsAnUnknownBoundaryOnTheDefaultShim`,
  `TestIsolationNamesTheSettingBehindAWeakerBoundary`,
  `TestSandboxIsolationReadsWhatTheSandboxWasCreatedWith`,
  `TestSandboxIsolationOnDockerIsNotShownToBeAMicroVM`,
  `TestSandboxIsolationIsAnErrorWhenItCannotBeRead`
- `networkinspect_test.go`:
  `TestNerdctlSandboxNetworkReadsPersistedNetworkMode`,
  `TestNerdctlSandboxNetworkRecoversTheLegacyInterfaceName`,
  `TestNerdctlSandboxNetworkRecognizesUruncHelperTAP`
- `runtime_test.go`: `TestContainerdRuntimeDefaultsToUrunc`
- `ttyeof_linux_test.go`: all seven (`TestPendingEOFBecomesNULWhenRaw`,
  `TestConsumePendingEOFLeavesNoNUL`, `TestConsumePendingEOFKeepsTypedLine`,
  `TestConsumePendingEOFDoesNotBlock`,
  `TestReplaceConsumesPendingEOFBeforeTheHandover`,
  `TestAttachConsumesPendingEOFBeforeTheHandover`,
  `TestReplaceLeavesStdinAloneWithoutATTY`)
- `vm_test.go`: `TestNerdctlVMParsesInspect`,
  `TestNerdctlVMLeavesAnEmptyCommandLineBlank`,
  `TestNerdctlVMReadsTheMonitorCommandLine`,
  `TestNerdctlVMOfAStoppedContainer`

`internal/runtime`, general property with a hull test already in place (34).
Delete the nerdctl copy; put this mapping in the PR body **[agent; each hull
test was opened]**:

| nerdctl test | hull test that covers it |
| --- | --- |
| `TestNerdctlPassesBootAnnotations`, `TestNerdctlNamesTheMonitor`, `TestNerdctlOmitsAnnotationsWithoutGenericBoot`, `TestNerdctlBootsTheVerifiedDigest`, `TestNerdctlBootsTheTagWhenNoDigestResolved`, `TestNerdctlOmitsAnUnsetHostname` | `TestLinuxHullRunArgs`, `TestLinuxHullRunArgsOfAnImageWithItsOwnKernel`, `TestRunArgsBootsThePinnedDigest`, `TestWithDigest` |
| `TestNerdctlPassesTheRootfsMode` | `TestHullOnLinuxBootsTheRootfsModeDoctorReports`, `TestLinuxHullRefusesWhatItCannotRunYet` (devmapper comes from the B1 port) |
| `TestNerdctlCanRunRefusesGUI`, `TestNerdctlRunsNonGUIProfile`, `TestNerdctlCanRunRefusesUlimits` | `TestLinuxHullRefusesWhatItCannotRunYet`, `TestLinuxHullRunBootsTheLinuxCommandLine`, `TestLinuxSupportsRefusesUlimits` |
| `TestNerdctlIsolatedAsksForItsOwnNetwork` | `TestLinuxHullRunArgsNetwork`, `TestTwoIsolatedSandboxesOnLinuxHullShareNoGateway` |
| `TestNerdctlExistsUsesAllContainers`, `TestNerdctlExistsHonorsInspectionDeadline` | `TestHullExists`, `TestHullExistsHonorsInspectionDeadline` |
| `TestDivertArgsRouteBrigInternalToTheBridgeAddress`, `TestResolverArgsAddAHostRecordPerHostRoute`, `TestEgressSpecChangesWithHosts`, `TestEgressSpecIgnoresOrderAndKeepsSides` | `TestGatewayArgsRouteBrigInternalToTheGatewayAddress`, `TestGatewayArgsAddAHostRecordPerHostRoute`, `TestGatewaySpecChangesWithHosts`, `TestGatewaySpec` |
| `TestNerdctlNetworkStale`, `TestAStoppedSandboxLosesItsRules`, `TestARunWithoutAPolicyDropsThePreviousRules`, `TestPruneLeavesASandboxThatBootedSince` | `TestNetworkStale`, `TestLinuxHullNetworkStaleWhateverTheHypervisor`, `TestStopClearsTheRecordsAndTheLog`, `TestASharedBootStopsTheIsolatedGatewayLeftUnderItsName`, `TestPruneNetworksStopsTheGatewayOfAGoneSandbox` |
| `TestNerdctlGivenBootAssetsDoesNotFetch` | `TestRunArgsGivenBootAssetsNeitherLocatesNorFetches` |
| `TestADivertOnlyRefusalNamesTheRouteMode` | `TestHullRefusesBrigInternalOffTheGateway`, `TestLinuxHullServesARouteOnlyOnHvi` |
| `TestNerdctlSwapToADeadControlSocketCannotSwap` | `TestASwapToAGatewayWithNoSocketCannotSwap` |
| `TestNerdctlPassesTheHostname` | `TestLinuxRunArgsPassesTheHostname` |
| `TestNerdctlSandboxNetworkRefusesUnknownMetadata`, `TestNerdctlSandboxNetworkConfirmsAbsence` | `TestHullSandboxNetworkRefusesUnknownMetadata`, `TestLinuxHullSandboxNetworkReadsTheNetworkLabel`, `TestHullSandboxNetworkDistinguishesAbsenceFromFailure` |
| `TestNerdctlRunsWithTheHostHome` | `TestHullRunsWithTheHostHome` and the B1 Linux port |
| `TestNerdctlRunningReportsARuntimeThatCannotAnswer`, `TestNerdctlRunningReportsAMissingBinary`, `TestNerdctlRunningTellsUpFromAbsent` | the three `TestHullRunning...` |
| `TestNerdctlOutputHonoursCtx`, `TestNerdctlOutputSaysTheGuestTimedOut`, `TestNerdctlOutputSaysTheCallerCancelled` | `TestHullOutputHonoursCtx`, `TestHullOutputSaysTheGuestTimedOut`, `TestHullOutputSaysTheCallerCancelled`, `TestLinuxHullOutputEndsATimedOutCallWithSIGTERM` |

`internal/runtime`, tables that keep their name and lose rows (28): 
`TestReplaceAndAttachBuildTheSameCommand`,
`TestResolveBootAssetsReturnsThePair`, `TestBothAdaptersAnswerCanRun`,
`TestEgressContractAnswersEveryRunPath`,
`TestRunPathWithNoBackendNamesTheRuntimeAlone` (needs a synthetic path),
`TestARunThatNeedsNoEnforcementAsksNothing`,
`TestDefaultKindOnLinuxFollowsHull` (now: hull is the kind with or without one
on PATH, and `DetectFor` then wraps `ErrNoRuntime`),
`TestSwapOfASandboxWithNoEnforcerIsRecognisable`,
`TestLinuxHullIsolationIsTheUruncRow`, `TestBootsLinuxBundle`,
`TestHullVersionSaysWhetherTheVersionWasRead` (use `kindOnly`),
`TestLogsStopsAtTheDeadline`, `TestASetupIsCheckedAndCarried`,
`TestADivertIsRefusedAsItsRouteMode`, `TestOutputWaitsForAsLongAsTheSpecSays`,
`TestContainerdPlace`, `TestDetectForSentinelMarksOnlyTheMissingRuntime`,
`TestDetectForRefusesTheOtherRuntimesBinary` (the three "as hull" rows stay),
`TestDetectForTakesABinaryThatNamesNoOtherRuntime`,
`TestOnPathLooksTheRuntimeUp` (its subject `OnPath` is deleted: delete under
the label), `TestOverlayMonitorFor`,
`TestEndpointIsServedOverBrigInternalAndRefusedElsewhere`,
`TestCheckBrigInternal`, `TestRoutePathNamesTheBackend`, `TestGatewayFiles`,
`TestGatewayFilesOwns`, `TestOutputIsCapped`. One-line edits:
`TestHullExists`, `TestHullSaysItDoesNotReadTheContainerdRuntime`,
`TestContainerdSnapshotter`, `TestARegisteredModeAddsItsRows`, the
package-level `_ VMInspector = (*nerdctl)(nil)` in `vm_test.go`.

Other packages, delete in B4:

- `cmd/brigd/daemon_test.go`: `TestTheDaemonSaysWhenItFellBackToDocker`,
  `TestTheDaemonSaysNothingWhenNerdctlIsThere`
- `internal/cli`: `TestLogsSaysWhenTheRuntimeFellBack`,
  `TestAFailedNFTProbeExits7` (hull twin `TestAFailedGatewayProbeExits7`),
  `TestRuntimeRowSaysWhenItIsNotTheBundle`,
  `TestRuntimeRowDefersToTheBundleLine`,
  `TestCNICheckFollowsWhereNerdctlLooks`,
  `TestCNICheckTakesNerdctlsFirstDefault`
- `internal/wrap`: `TestCheckBackendRefusesAPathToASharedKernelRuntime`,
  `TestCheckBackendRefusesAShimNameThatResolvesToRunc`,
  `TestARunRequiringAMicroVMIsRefusedOnEachDowngradePath`,
  `TestARunNotRequiringAMicroVMIsNotRefusedForIsolation`,
  `TestOnLinuxNerdctlKeepsASessionWithNoRecordedRuntime`,
  `TestTheRefusalOfAnUnrecordedSessionCountsDockerAsReachingIt`
- `test/conformance/backend_test.go`: `TestNerdctlRunIsFiledUnderTheBundle`,
  `TestTheNerdctlBackendNamesNerdctlToBrig`,
  `TestNerdctlWithoutABundleIsFiledUnderNerdctl`,
  `TestNerdctlExitIsTheGuestCommands`,
  `TestNerdctlLosingTheExitStatusDoesNotThrowOutAProbe`,
  `TestHviDoesNotReadNerdctlsExitLine`, `TestNerdctlDigestIsTheSandboxs`,
  `TestARuntimeThatIsNotTheBundlesIsFiledUnderNoRecord`,
  `TestARuntimeThatIsTheBundlesIsFiledUnderIt`,
  `TestRootlessAndPlainBundlesAreFiledApart` (each has a `HullLinux` twin)
- Tables that lose rows, names kept: `internal/cli/exit_test.go`
  (`TestAPolicyNothingEnforcesExits7`,
  `TestOtherRefusalsAndBootFailuresDoNotExit7`,
  `TestAWindowRefusalAnswersBeforeThePolicy`), `policy_test.go`
  (`TestCheckRefusesEgressTheRunCannotEnforce`,
  `TestCheckListsRoutesAndPosture`), `attach_test.go`
  (`TestTheHookIsAskedOnlyForHullAndGetsTheRun`), `doctor_host_test.go`
  (`TestLinuxHostRowsStayOffElsewhere`, `TestDoctorAsksHullOnLinuxForNoCNI`),
  `internal/wrap` (`TestAnEndpointRunOnHviReachesBrigInternal`,
  `TestAVendingRunDivertsTheLinkLocalAddress`,
  `TestAVendingRunAllowsNoLinkLocalAddress`,
  `TestARunRequiringAMicroVMThatGetsOneIsNotRefused`,
  `TestARunBoundToARouteIsRefusedBeforeBoot`,
  `TestARouteInAModeNotInThisBuildIsRefused`,
  `TestANewSandboxBootsOnItsOwnNetworkByDefault`,
  `TestCursorUsesTheBackendNetworkDefault`,
  `TestExistingNetworksSurviveMissingOrMismatchedSessionIndexes`,
  `TestAnUnrecordedSandboxKeepsItsActualNetworkOnUpgrade`),
  `test/conformance` (`TestOnlyHviAsksForAHypervisor`,
  `TestUnknownBackendBootsNothing`,
  `TestEachBackendProbesThroughAVerbThatRunsWithoutATerminal`,
  `TestUnprovenReasonIsTheBackendsOwn`,
  `TestRecordGivesTheBackendsOwnUnprovenReason`,
  `TestBackendNamesReadAsAList`), enterprise
  (`TestSandboxesAreReportedUnderTheRuntimeThatListsThem`).

Three of the claims in `docs/claims.md` (:88/:107, :140, :141) are defended by
tests in the row-losing list. They keep their names, so `check-claims.sh`
keeps passing; check that the rows left still defend the sentence.


## Behaviour

### 5.2 `BRIG_RUNTIME=nerdctl` after the removal

Exit 4 (`ErrBadRuntime`, the class `docs/cli.md:1443` already gives an unknown
`BRIG_RUNTIME`), on every verb, `ls` included, as for any bad value today:

```
brig: runtime unavailable: BRIG_RUNTIME=nerdctl was removed in v0.8.0, and brig drives hull alone. Unset BRIG_RUNTIME. If you did not set it, your runtime bundle did: install the current one (https://github.com/brig-sh/brig/blob/main/docs/install.md#linux)
```

`BRIG_RUNTIME=docker` keeps today's answer with the new list:
`unknown BRIG_RUNTIME "docker" (want hull)`. `BRIG_RUNTIME_BIN=docker` or
`nerdctl`, and a profile's `runtimeBin` naming either, are already refused
under hull by `otherRuntimeBin` (`runtime.go:638-642`): keep that, reword to
drop "Point ... at hull" duplication only if needed.

### 5.3 A Linux host without hull

Exit 4, wraps `ErrNoRuntime` so `info`, `plan`, `ls` and (after B2)
`rm --forget` still degrade:

```
brig: no runtime found on PATH: brig drives hull, and none was there. The runtime bundle carries one: see https://github.com/brig-sh/brig/blob/main/docs/install.md#linux, or point BRIG_RUNTIME_BIN at a build
```

One message for Linux whether or not `BRIG_RUNTIME=hull` is set
(`hull.go:107-111` has two today). Brig does not look for nerdctl to add a
hint: that lookup is what the ticket removes.

### 5.4 Sessions recorded on nerdctl or docker

Today, under hull **[ran, macOS, stub hull, entry `"runtime":"nerdctl"`]**:

- `brig ls`: row `on nerdctl`, exit 0; `--json` has `state: other-runtime`,
  `recordedRuntime: nerdctl`. Not pruned.
- `brig stop`, `brig rm`: exit 1, `the sandbox X runs on nerdctl, not hull:
  set BRIG_RUNTIME=nerdctl to use it or to remove it. brig finds no nerdctl on
  PATH; if it is gone, brig rm --forget ...`. Nothing touched.
- `brig run`, `brig sh`: refused the same way (`run.go:124`) **[agent]**.
- `brig rm <ref> --forget`: works. `forgot ubuntu@x1, which nerdctl booted; no
  sandbox was touched`, the index entry is gone, the guest home and its file
  are still there. `--dry-run` works.
- With no runtime on PATH, or an unknown `BRIG_RUNTIME`: see 0.2.
- An entry with no recorded runtime on Linux is read as nerdctl's
  (`index.go:448-482`) **[read]**.

After B4, with B2 in:

- `ls`: unchanged under hull. With no hull the rows still show (B2). With
  `BRIG_RUNTIME=nerdctl` it exits 4 with 5.2, which says how to get past.
- `stop`, `rm`, `run`, `sh`, `plan`: still refused, exit 1, new text:
  ```
  brig: the sandbox X was booted on nerdctl, which brig no longer drives. `brig rm <ref> --forget` forgets the session, touches no sandbox and keeps its guest home. A sandbox that still runs has to be removed with nerdctl itself
  ```
- `rm --forget`: works under hull and with no runtime.
- Reattach: there is none. hull does not see the sandbox, and the refusal
  above is what stops a second VM booting on the same guest home.
- What `--forget` leaves: the nerdctl container, its CNI network, its nftables
  table and resolver process if it had a policy, and files under
  `~/.brig/egress`. Brig never cleans these again (`pruneEgress`,
  `PruneNetworks` go with the driver). `docs/migration.md` has to say so and
  give the manual clean-up.
- One sharp edge to document: `forgetNotes` (`main.go:3155-3161`) says a home
  Brig created for an ephemeral session "stays on the host; the next run of
  <ref> deletes it". If the nerdctl sandbox still runs on that home, the next
  hull run deletes it underneath. That is today's behaviour; the notice's
  "run `brig rm` before you upgrade" is the defence.


## Decisions

- The removal ships in v0.8.0. No release carried a notice before it, so it is
  a breaking change named in the release notes.
- `BRIG_CONTAINERD_RUNTIME` is a removed setting. When it is set to a non-empty
  value brig refuses, the way a removed setting does today:
  `BRIG_CONTAINERD_RUNTIME was removed in v0.8.0 with the nerdctl runtime: hull boots every sandbox through io.containerd.urunc.v2. Unset it`
- `--isolation microvm` stays, with its refusal and exit code.
- `nerdctl.toml` and `NERDCTL_TOML` are still read for the snapshotter, since
  installed runtime bundles set it there. Name it "the snapshotter setting of
  the runtime bundle" in comments, not nerdctl's default.
- `internal/egress` and `internal/divert` code that nothing calls any more goes
  in a follow-up change. Leave it.
- What hull on Linux does not do, for the docs and the release notes: it refuses
  an image whose USER is a name; an image with a numeric non-root USER can boot
  with no network; a run with a network boots only on hvi; firecracker is
  refused; another containerd shim cannot be chosen.
