package wrap

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/brig-sh/brig/internal/runtime"
)

// spinnerFrames are the braille frames of briandowns/spinner's set 14. They are
// written out here, so brig takes no dependency for them.
var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

// spinnerTick is how often the frame turns.
var spinnerTick = 100 * time.Millisecond

// spinSignals are the signals that end brig while a frame is on screen. The
// spinner clears the frame and raises the signal again, so brig handles it as
// it would have. Without that, the shell prompt lands after the frame.
var spinSignals = []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT}

// The signal calls Spin makes, as variables so a test can hand it a signal
// without delivering one to the test binary.
var (
	notifySpin  = signal.Notify
	stopSpin    = signal.Stop
	spinIgnored = signal.Ignored
	reraiseSpin = func(s os.Signal) {
		if sig, ok := s.(syscall.Signal); ok {
			_ = syscall.Kill(os.Getpid(), sig)
		}
	}
)

// inForeground is foreground, as a variable so a test can answer for a
// pseudo-terminal that is not the test binary's controlling terminal.
var inForeground = foreground

// InForeground reports whether brig is in the foreground process group of the
// terminal f is. A job in the background that reads from the terminal is
// stopped, so it must not ask anything there.
func InForeground(f *os.File) bool {
	return inForeground(f.Fd())
}

// canSpin returns whether a spinner may draw on f: a readable terminal (see
// readable), with brig in its foreground process group. A job in the
// background would redraw over the line the user is typing on.
func canSpin(f *os.File) bool {
	return readable(f) && inForeground(f.Fd())
}

// spinnerElapsed is how long a phase runs before its frame shows the seconds
// it has taken. A step that ends sooner needs no counter.
var spinnerElapsed = 2 * time.Second

// spinner is the notice writer for a terminal at the default level. It draws
// what the run is doing on one line that redraws in place, and clears the line
// when the run stops doing it. See runtime.Spinner.
//
// A run has one spinner, and Spin calls nest. The innermost operation is on
// screen, and the one around it comes back when it ends. So a pull that hull
// reports inside "starting sandbox" shows as the pull, and the rest of the
// boot shows as the boot.
//
// Nothing else writes to the terminal while a frame is up. A phase covers a
// step that prints nothing, and a notice goes through Write.
type spinner struct {
	w io.Writer
	// cols returns the terminal's width, or 0 when it is not known.
	cols func() int
	// fg returns whether brig is in the terminal's foreground process group.
	// The spinner draws and clears only while it is, so a run sent to the
	// background with Ctrl-Z and bg stops writing over the shell. nil means
	// always.
	fg func() bool
	// now is the clock a phase's seconds are read from. nil means time.Now.
	now func() time.Time

	// life serialises Spin and the stop it returns. They can run on different
	// goroutines: hull's pull is read on the goroutine that copies its stderr.
	life sync.Mutex
	// quit and gone stop the goroutine that turns the frame. Both are nil
	// while nothing spins.
	quit, gone chan struct{}

	mu sync.Mutex
	// drawn is whether a frame is on screen now.
	drawn bool
	// phases are the operations on show, innermost last.
	phases []*phase
	// ticking is whether the goroutine is turning the frame. A signal ends the
	// goroutine before the phases end, and no frame is drawn after that.
	ticking bool
	// turn counts the ticks since the first frame.
	turn int
}

// phase is one operation a spinner shows.
type phase struct {
	what  string
	since time.Time
}

var _ runtime.Spinner = (*spinner)(nil)

// newSpinner returns a spinner drawing on the terminal f.
func newSpinner(f *os.File) *spinner {
	return &spinner{
		w:    f,
		cols: func() int { return termWidth(f.Fd()) },
		fg:   func() bool { return inForeground(f.Fd()) },
	}
}

// owns returns whether the spinner may write to the terminal now.
func (s *spinner) owns() bool { return s.fg == nil || s.fg() }

// clock returns the time now.
func (s *spinner) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// width returns the terminal's width, or 0 when it is not known.
func (s *spinner) width() int {
	if s.cols == nil {
		return 0
	}
	return s.cols()
}

// Write passes a plain notice through. A frame on screen is cleared first, so
// the notice gets a line of its own and the next frame goes below it.
func (s *spinner) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clear()
	return s.w.Write(p)
}

// Spin draws what behind a turning frame until stop is called. The first frame
// is on screen when Spin returns. stop puts back the operation Spin was called
// inside, or clears the line when there is none. When stop returns, no frame
// of what is drawn again. A second call to stop does nothing.
func (s *spinner) Spin(what string) (stop func()) {
	p := &phase{what: what, since: s.clock()}
	s.life.Lock()
	s.mu.Lock()
	s.phases = append(s.phases, p)
	first := len(s.phases) == 1
	s.mu.Unlock()
	if first {
		s.start()
	} else {
		s.redraw()
	}
	s.life.Unlock()
	var once sync.Once
	return func() { once.Do(func() { s.end(p) }) }
}

// start draws the first frame and starts the goroutine that turns it. The
// caller holds life.
func (s *spinner) start() {
	// Registered before the first frame, so a signal that ends brig finds a
	// handler whenever a frame is up. A signal brig was started with ignored
	// is left out: Notify would stop it being ignored. Notify with no signals
	// relays every signal, so with all of them ignored Spin asks for none.
	var watch []os.Signal
	for _, sig := range spinSignals {
		if !spinIgnored(sig) {
			watch = append(watch, sig)
		}
	}
	sigs := make(chan os.Signal, 1)
	if len(watch) > 0 {
		notifySpin(sigs, watch...)
	}
	s.mu.Lock()
	s.ticking, s.turn = true, 0
	s.mu.Unlock()
	s.redraw()
	quit, gone := make(chan struct{}), make(chan struct{})
	s.quit, s.gone = quit, gone
	go func() {
		defer close(gone)
		tick := time.NewTicker(spinnerTick)
		defer tick.Stop()
		var caught os.Signal
	spin:
		for {
			select {
			case <-quit:
				break spin
			case caught = <-sigs:
				break spin
			case <-tick.C:
				s.mu.Lock()
				s.turn++
				s.mu.Unlock()
				s.redraw()
			}
		}
		s.mu.Lock()
		s.ticking = false
		s.clear()
		s.mu.Unlock()
		stopSpin(sigs)
		// A signal that arrives as stop is called can lose the select to quit.
		// Once Stop returns nothing more reaches sigs, so one already there is
		// read here and still ends brig.
		if caught == nil {
			select {
			case caught = <-sigs:
			default:
			}
		}
		if caught != nil {
			reraiseSpin(caught)
		}
	}()
}

// end takes p off the screen. The last phase to end stops the goroutine, which
// clears the line. Any other phase puts back the one around it.
func (s *spinner) end(p *phase) {
	s.life.Lock()
	defer s.life.Unlock()
	s.mu.Lock()
	for i, q := range s.phases {
		if q == p {
			s.phases = append(s.phases[:i], s.phases[i+1:]...)
			break
		}
	}
	last := len(s.phases) == 0
	s.mu.Unlock()
	if !last {
		s.redraw()
		return
	}
	close(s.quit)
	<-s.gone
	s.quit, s.gone = nil, nil
}

// frame returns the line for the innermost phase at turn i, or "" when there
// is none. The caller holds mu.
func (s *spinner) frame(i int) string {
	if len(s.phases) == 0 {
		return ""
	}
	p := s.phases[len(s.phases)-1]
	line := spinnerFrames[i%len(spinnerFrames)] + " " + p.what + "..."
	if took := s.clock().Sub(p.since); took >= spinnerElapsed {
		line += fmt.Sprintf(" (%ds)", int(took/time.Second))
	}
	return line
}

// redraw draws the frame of the phase on screen now. It draws nothing once the
// goroutine has stopped, so a frame never outlives the clear it made.
func (s *spinner) redraw() {
	if !s.owns() {
		return
	}
	width := s.width()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ticking {
		return
	}
	if line := s.frame(s.turn); line != "" {
		s.put(line, width)
	}
}

// draw replaces the line the cursor is on with line, cut to the terminal's
// width, and leaves the cursor at its end.
func (s *spinner) draw(line string) {
	if !s.owns() {
		return
	}
	width := s.width()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.put(line, width)
}

// put writes line over the current one. The caller holds mu.
func (s *spinner) put(line string, width int) {
	_, _ = fmt.Fprint(s.w, "\r\033[K"+fit(line, width))
	s.drawn = true
}

// clear erases a frame on screen. The caller holds mu. In the background the
// cursor is on the shell's line, so the frame is left where it is.
func (s *spinner) clear() {
	if !s.drawn {
		return
	}
	s.drawn = false
	if s.owns() {
		_, _ = fmt.Fprint(s.w, "\r\033[K")
	}
}

// fit returns line cut to one column less than cols, so a frame never wraps
// onto a second row, which "\r\033[K" would leave behind. Every rune of a frame
// takes one column. A cols of 0 or 1 leaves the line whole.
func fit(line string, cols int) string {
	if cols < 2 {
		return line
	}
	r := []rune(line)
	if len(r) < cols {
		return line
	}
	return string(r[:cols-1])
}
