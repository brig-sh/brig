// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package termscreen is a model of the screen of a terminal. It reads the
// output of a program on a pseudo-terminal, and knows what a terminal that had
// read the same would show.
//
// A viewer that comes back too late cannot be sent the old output again: it can
// hold queries, the viewer's terminal would answer them, and the program would
// read the answers as typed input. While nobody is attached, a program that
// asks its terminal something waits for an answer that no terminal gives. The
// model is for both: it can write the screen out as a snapshot, and it gives
// the answers itself.
//
// The package does no I/O, starts no goroutine and logs nothing. The program is
// not trusted: no input makes a Screen fail, take more memory than its size
// allows, or take a time out of proportion to the input. The largest screen, of
// 1,000 by 1,000 cells, takes less than 200 MiB with a mark on every cell of it
// and of the 1,000 lines above, and an empty one next to nothing. One call of
// Snapshot allocates less than 10 MiB on top of that, what it returns included,
// whatever the screen holds. A Screen prints as a fixed text, whatever the verb.
// What Snapshot returns is what the terminal shows, so a caller must not log it.
//
// # What it follows
//
// The parser is the state machine that Paul Williams described for the DEC
// VT500, over characters of UTF-8 in place of bytes. A byte that is not UTF-8
// is shown as U+FFFD. A C1 control is one when it comes as a character, U+0080
// to U+009F, as xterm takes it. Where terminals differ, the model does as
// xterm.js does, as that draws the snapshot:
//
//   - Each buffer has its own scroll region, saved cursor, tab stops and stack of
//     kitty keyboard flags. The alternate screen is cleared when it is entered,
//     by 47 too, and nothing of it is kept while the main one is shown.
//   - A resize puts a tab stop at every eighth column after the last one, if only
//     the rows change too, and keeps those that it takes off the screen.
//   - A line that leaves the main screen at the top goes above it when the
//     scroll region starts there, even if the region ends before the last row.
//     SU and DL do not move lines there.
//   - A cursor that DECSC saves in a full line does not wrap after DECRC.
//   - DECSC saves DECAWM too, and DECRC sets it, as in the betas of xterm.js 6.1
//     but not in 6.0. DECSTR leaves the character sets, DECOM and DECAWM saved.
//   - Of the mouse modes 1000, 1002 and 1003, the last one set holds, and a
//     reset of any switches the mouse off.
//
// # Characters
//
// A cell holds one character and up to 7 marks. The East Asian Wide and
// Fullwidth characters take two cells, and all others one, the ambiguous ones
// too. These take none, and go on the character before the cursor: the
// non-spacing and enclosing marks, the vowels and final consonants of Hangul,
// ZERO WIDTH JOINER and ZERO WIDTH NON-JOINER.
//
// So each emoji of a joined sequence takes its own two cells, with the joiner
// on the one before, and VARIATION SELECTOR-16 is kept as a mark and does not
// make a character wide. xterm.js does the same with its Unicode 11 widths. A
// viewer with other widths shows such a line shifted, in live output as well as
// in a snapshot.
//
// The model drops the other format characters, among them those that change
// the direction of text, the line and paragraph separators, and the code points
// that Unicode keeps for characters that are not drawn. They take no cell.
//
// # The snapshot
//
// Snapshot returns at most 2 MiB that draw the present state on a terminal of
// the same size, a new one or one that showed something else. It is made of a
// fixed set of sequences, numbers and the characters of the cells, and copies
// nothing else that the program wrote, apart from the start of what the output
// ended in. None of the sequences makes a terminal answer. It holds, in this
// order:
//
//   - CAN, as the terminal may be inside a string: an ESC would end that, and the
//     terminal would answer a query that the model has answered;
//   - a reset: the main screen, no modes, nothing on the screen or above it;
//   - the lines above the main screen, and that screen;
//   - the alternate screen, if it is shown;
//   - the tab stops, the saved cursor, the scroll region, the keyboard flags
//     and the modes;
//   - the position of the cursor, and the last character of the line again if
//     the next one is to wrap, which is the only way to say so;
//   - what would change that character, and so comes after it: the attributes,
//     the character sets, IRM, LNM, DECAWM and whether the cursor is seen;
//   - the start of the sequence or string, and of the character, that the output
//     ended inside, if it did.
//
// With that start, a terminal that gets the output from there on after the
// snapshot reads the rest as one that got all of it. A query that the model
// answers is asked there if its last byte is in the rest, and not if it is in
// what came before. Another query is lost if the output ended inside it and it is
// in a string, as one of OSC 4 for the palette is.
//
// The start of a control sequence has its parameters as the model read them,
// without the C0 controls in it, which have run. One that the model ignores gets
// a start that a terminal ignores too. So does a string, which is then read to
// its end and dropped: a part of a title, a link or a text for the clipboard must
// do nothing. Two kinds of string are there as they came, as the terminal has to
// answer them: an OSC of up to 32 bytes that can be a query for colours, and a
// DECRQSS. A DECRQSS that asks for no end of a sequence gets a request that is
// not valid either.
//
// A line that wrapped is written so that the terminal wraps it itself, and
// knows that the two lines are one. A terminal that lacks a mode ignores it.
// Synchronized output (2026) is always off after a snapshot.
//
// If all that is over 2 MiB, the oldest lines above the main screen go first. A
// screen that is still too large loses the following, one after the other until
// it fits: the attributes of the main screen while the alternate one is shown,
// all attributes, the marks, the text of the main screen while the alternate one
// is shown, and what is not ASCII, which becomes '?'. The last two happen only
// to a screen of more than 250,000 cells. The largest screen always fits.
//
// A snapshot of its own snapshot is the same bytes. It does not hold the tab
// stops to the right of the screen, which no sequence can set, so they are gone
// if the terminal gets wider later. Nor does it hold the character printed last,
// so a REP that the output goes on with repeats nothing, or that the first line
// goes on from one that is gone, which shows if that line moves down later.
//
// # Queries
//
// Answers returns these. What it holds is fixed text and numbers, and is at
// most 4 KiB.
//
//	DA1          CSI c             CSI ? 1 ; 2 c
//	DA2          CSI > c           CSI > 0 ; 276 ; 0 c
//	DSR          CSI 5 n           CSI 0 n
//	CPR          CSI 6 n           CSI row ; column R, from the top left, DECOM or not
//	DECXCPR      CSI ? 6 n         CSI ? row ; column R
//	DECRQM       CSI ? mode $ p    CSI ? mode ; state $ y, state 1 for set, 2 for
//	                               reset and 0 for a mode that the model does not know
//	             CSI mode $ p      CSI mode ; state $ y, for IRM (4) and LNM (20)
//	Colours      OSC 10 ; ? ST     OSC 10 ; rgb:ffff/ffff/ffff ST, the text
//	             OSC 11 ; ? ST     OSC 11 ; rgb:0000/0000/0000 ST, the background
//	             OSC 12 ; ? ST     OSC 12 ; rgb:ffff/ffff/ffff ST, the cursor
//	XTVERSION    CSI > q           DCS > | terminal ST
//	Keyboard     CSI ? u           CSI ? flags u, the kitty keyboard flags in force
//	Text size    CSI 18 t          CSI 8 ; rows ; columns t
//	DECRQSS      DCS $ q any ST    DCS 0 $ r ST, which says that it is not valid
//
// # What is not modelled
//
// Hyperlinks (OSC 8) are dropped, and their text stays. The window title, the
// clipboard (OSC 52), the palette and every other OSC, DCS, APC, PM and SOS
// string are read to their end and dropped, images included. So are the window
// operations, protected cells (DECSCA), margins at the left and right, double
// size lines, overline, reverse wrap, the sets G2 and G3, and the character sets
// other than ASCII and DEC line drawing. A selective erase erases all.
//
// REP prints one line of characters at most. Resize moves no text to another
// column and does not join or cut wrapped lines again.
package termscreen
