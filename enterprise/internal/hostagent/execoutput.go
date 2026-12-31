// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net/http"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/execsup"
)

const (
	// outputFlushEvery is how often a running exec's spool is looked at for
	// output to send.
	outputFlushEvery = time.Second
	// outputKeepalive is how long a stream goes without an append before an
	// empty one is sent. The deployment gives up on an exec whose stream is
	// silent for 2 minutes, so a few can be lost.
	outputKeepalive = 30 * time.Second
	// outputRetryMin and outputRetryMax bound the back-off after an append
	// that failed.
	outputRetryMin = time.Second
	outputRetryMax = 30 * time.Second
	// outputRateWait is the wait after a 429 that names none.
	outputRateWait = 2 * time.Second
	// outputFinalWait is the most an exec that ended waits for the rest of its
	// output to be sent before it is answered.
	outputFinalWait = 5 * time.Second
	// outputMinBatch is the smallest batch limit that failed appends lead to.
	outputMinBatch = 64 << 10
)

// outputPace is the cadence of an outputSender. A zero field takes the
// constant above.
type outputPace struct {
	flush, keepalive, final time.Duration
}

// outputSender sends the output of one exec to the deployment while it runs.
// It reads the spool, which the supervisor masked before it wrote it, so what
// it sends holds no more than the answer does. No log line here holds a byte
// of it.
//
// It sends nothing while the managed gate is closed, as the agent reports
// nothing then. It keeps its offset, and goes on from there once the gate
// opens.
//
// It holds none of the commander's locks or slots. A failure to send never
// touches the exec: the command runs on, and the signed result answers it.
type outputSender struct {
	client managedClient
	logf   func(string, ...any)
	id     string
	dir    string
	pace   outputPace
	// permitted reports whether the managed gate is open. It is asked before
	// each append, an empty one included.
	permitted func() bool
	// refused reports whether the deployment refused the host for good. The
	// managed gate is closed by then, and does not open again.
	refused func() bool

	cancel context.CancelFunc
	// ending is closed once the exec has ended, and done once run returned.
	ending, done chan struct{}
}

// sendOutput starts the sender of the exec id, whose supervisor keeps its
// state in dir. takenUp is whether an agent before this one started the exec
// and may have sent some of its output. The sender ends with ctx, the command
// loop's; the caller ends it with finish otherwise.
func (m *managedCommander) sendOutput(ctx context.Context, id, dir string, takenUp bool) *outputSender {
	ctx, cancel := context.WithCancel(ctx)
	s := &outputSender{client: m.client, logf: m.logf, id: id, dir: dir, permitted: m.permitted, refused: m.isHostRefused, cancel: cancel,
		pace: outputPace{
			flush:     orDefault(m.outputPace.flush, outputFlushEvery),
			keepalive: orDefault(m.outputPace.keepalive, outputKeepalive),
			final:     orDefault(m.outputPace.final, outputFinalWait),
		},
		ending: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		s.run(ctx, takenUp)
	}()
	return s
}

// finish tells the sender that the exec has ended, and returns once the rest
// of its output is sent, or once pace.final has passed: the result is not held
// back for longer. After the command loop has ended it returns at once.
func (s *outputSender) finish() {
	close(s.ending)
	defer time.AfterFunc(s.pace.final, s.cancel).Stop()
	<-s.done
	s.cancel()
}

// run sends until the exec has ended and its output is sent, the deployment
// wants no more of it, or ctx ends.
//
// The offset is in this agent's memory alone. An agent that takes an exec up
// first sends an empty append at 0: the deployment answers with the count of
// bytes it holds, and the stream goes on from there. The spool holds the whole
// output, so any offset it names can be read again.
func (s *outputSender) run(ctx context.Context, takenUp bool) {
	var (
		offset int64
		// ask is whether the deployment's count is still to be asked for.
		ask = takenUp
		// held is whether the last look left an unfinished line unsent.
		held bool
		// moved is whether the last append was answered with another offset.
		moved    bool
		limit    = controlroom.MaxOutputBatch
		answered = time.Now()
		backoff  time.Duration
		unread   bool
	)
	for ctx.Err() == nil {
		// Before the read: what the command wrote before it ended is then in it.
		final := s.ended()
		spooled, _, err := execsup.ReadOutput(s.dir, offset, limit)
		if err != nil && !errors.Is(err, fs.ErrNotExist) && !unread {
			unread = true
			s.logf("could not read the output of exec %s to send it: %s", s.id, cleanReason(err))
		}
		if final && len(spooled) == 0 {
			if err == nil || errors.Is(err, fs.ErrNotExist) {
				return
			}
			// A failed read does not say that nothing is left. finish bounds
			// how long this looks again.
			s.wait(ctx, s.pace.flush, true)
			continue
		}
		if !s.permitted() {
			if s.refused() {
				// No lease can come, so waiting would only hold back the
				// exec's answer.
				return
			}
			// Before held is judged, so that a line's one more look comes after
			// the gate opens. An exec that ended waits here too, until finish
			// gives up on it: a renewed lease may come in time.
			s.wait(ctx, s.pace.flush, true)
			continue
		}
		var batch []byte
		if !ask {
			batch = wholeLines(spooled, len(spooled) == limit, held, final)
			held = len(batch) < len(spooled)
			if len(batch) == 0 && time.Since(answered) < s.pace.keepalive {
				s.wait(ctx, s.pace.flush, true)
				continue
			}
		}
		ans, err := s.client.AppendCommandOutput(ctx, s.id, offset, batch)
		if ctx.Err() != nil {
			return
		}
		if err == nil && ans.State != controlroom.OutputOpen {
			why := ans.State
			if ans.CutBy != "" {
				why += ", " + ans.CutBy
			}
			s.logf("the deployment takes no more output of exec %s (%s); the exec is not affected", s.id, why)
			return
		}
		if err == nil && len(batch) > 0 && ans.NextOffset <= offset {
			// Sent again at once, the same batch could go round without end.
			err = controlroom.ErrOutputAnswer
		}
		if err == nil && ans.NextOffset > offset+int64(len(batch)) {
			// It cannot hold more than this batch brought. Taken at its word,
			// it would leave a gap in the stream, or an offset past the spool,
			// from which only keepalives would ever go out.
			s.logf("the deployment says it holds more output of exec %s than was sent; not sending more of it", s.id)
			return
		}
		if err == nil {
			// Bytes sent, or the count learned: there may be more to send. A
			// running exec is looked at once each flush all the same, which
			// keeps a busy one near the deployment's rate.
			again := ask || final
			offset, ask, moved, backoff, answered = ans.NextOffset, false, false, 0, time.Now()
			limit = min(2*limit, controlroom.MaxOutputBatch)
			if !again {
				s.wait(ctx, s.pace.flush, true)
			}
			continue
		}

		var mismatch *controlroom.OffsetMismatchError
		if errors.As(err, &mismatch) {
			past, readErr := s.pastSpool(mismatch.NextOffset)
			if past {
				s.logf("the deployment names an offset outside the output of exec %s; not sending more of it", s.id)
				return
			}
			if readErr != nil {
				// Whether the offset is good is not known, so it is not taken:
				// the next append, at the old one, is told it again.
				err = readErr
			}
		}
		if errors.As(err, &mismatch) {
			again := !moved && mismatch.NextOffset != offset
			// answered is cleared so that an append at the right offset goes
			// out now, an empty one if there is nothing to send: whether this
			// one counted as a sign of life is not known.
			offset, ask, held, moved, answered = mismatch.NextOffset, false, false, true, time.Time{}
			if again {
				continue
			}
		} else {
			// The deployment may have stored the append and its answer been
			// lost. The mismatch that the next one then meets is the first.
			moved = false
		}
		var status *controlroom.StatusError
		if errors.As(err, &status) && status.Status == http.StatusTooManyRequests {
			// Not cut short by the exec's end, and not logged: a busy exec
			// meets the deployment's rate as a matter of course.
			s.wait(ctx, min(orDefault(status.RetryAfter, outputRateWait), outputRetryMax), false)
			continue
		}
		if refusedForGood(err) {
			s.logf("the deployment refused the output of exec %s: %s; not sending more of it", s.id, cleanReason(err))
			return
		}
		if backoff == 0 {
			s.logf("could not send the output of exec %s: %s; trying again", s.id, cleanReason(err))
		}
		// A smaller batch can pass where this one was too large, or too slow
		// for the request timeout. A stream that gets nothing through goes
		// silent, and the deployment then gives up on the exec.
		limit = max(limit/2, outputMinBatch)
		backoff = min(max(2*backoff, outputRetryMin), outputRetryMax)
		wait := backoff
		if status != nil {
			wait = min(max(wait, status.RetryAfter), outputRetryMax)
		}
		s.wait(ctx, wait, true)
	}
}

// pastSpool reports whether offset is outside the output spooled so far: below
// 0, or past its end.
func (s *outputSender) pastSpool(offset int64) (bool, error) {
	if offset <= 0 {
		return offset < 0, nil
	}
	// The spool reaches offset if it holds the byte before it.
	b, _, err := execsup.ReadOutput(s.dir, offset-1, 1)
	return err == nil && len(b) == 0, err
}

// refusedForGood reports whether an append fails the same way however often
// it is sent: a 4xx that says so of the request itself, or of an exec that was
// not delivered to this host. A refusal of the key or of the lease can pass.
// When the deployment refuses the host for good, the managed leaser finds that
// out when it asks for a lease, and ends the agent. A lease that lapsed or
// grants less does not end it: run then holds its appends until the gate opens.
func refusedForGood(err error) bool {
	if errors.Is(err, controlroom.ErrCommandID) || errors.Is(err, controlroom.ErrOutputBatch) {
		return true
	}
	var se *controlroom.StatusError
	if !errors.As(err, &se) || se.Status < 400 || se.Status > 499 {
		return false
	}
	switch se.Status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusRequestTimeout, http.StatusConflict,
		http.StatusRequestEntityTooLarge, http.StatusTooManyRequests:
		return false
	}
	return true
}

// wholeLines is the part of spooled to send now. The deployment masks each
// batch on its own, so one ends at a line end where it can. An unfinished line
// waits for one more look and is then sent as it is, as a prompt or a progress
// bar may never end its line: held says that it has waited. full is whether
// spooled is as long as a batch gets, and final whether the exec has ended.
func wholeLines(spooled []byte, full, held, final bool) []byte {
	if final && !full {
		return spooled
	}
	if n := bytes.LastIndexByte(spooled, '\n') + 1; n > 0 {
		return spooled[:n]
	}
	if held || full {
		return spooled
	}
	return nil
}

// ended reports whether the exec has ended.
func (s *outputSender) ended() bool {
	select {
	case <-s.ending:
		return true
	default:
		return false
	}
}

// wait waits for d, or until ctx ends. With wake it also ends when the exec
// does, unless that had ended before.
func (s *outputSender) wait(ctx context.Context, d time.Duration, wake bool) {
	var ending <-chan struct{}
	if wake && !s.ended() {
		ending = s.ending
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ending:
	case <-ctx.Done():
	}
}
