package runtime

// FallbackReporter is a runtime that can say it settled for a binary nobody
// asked for, or that a setting it does not read is set.
//
// Either is a run that is not what the reader asked for, with no line saying
// so. The CLI and brigd type-assert for this after they detect a runtime and
// print the note at default verbosity. No runtime in this build has a note to
// give: hull takes only the binary it is pointed at, and a setting it does not
// read is refused before it runs (see RemovedSettings).
//
// Optional on the same terms as NetworkPruner. A runtime with nothing to fall
// back to needs no stub to say so.
type FallbackReporter interface {
	// Fallback is the one line to print, or "" when the binary is the first
	// choice or a setting named it, and every setting is read.
	Fallback() string
}
