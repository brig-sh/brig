// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package termscreen is a model of the screen of a terminal. It reads the
// output of a program on a pseudo-terminal, and knows what a terminal that had
// read the same would show. While nobody is attached, a program that asks its
// terminal something waits for an answer that no terminal gives, and the model
// gives that answer.
//
// The package does no I/O, starts no goroutine and logs nothing. The program is
// not trusted: no input makes a Screen fail, take more memory than its size
// allows, or take a time out of proportion to the input. The largest screen, of
// 1,000 by 1,000 cells, takes less than 200 MiB with a mark on every cell of it
// and of the 1,000 lines above, and an empty one next to nothing. A Screen
// prints as a fixed text, whatever the verb.
//
// # What it follows
//
// The parser is the state machine that Paul Williams described for the DEC
// VT500, over characters of UTF-8 in place of bytes. A byte that is not UTF-8
// is shown as U+FFFD. A C1 control is one when it comes as a character, U+0080
// to U+009F, as xterm takes it. Where terminals differ, the model does as
// xterm.js does, as that is what people attach with:
//
//   - Each buffer has its own scroll region, saved cursor and stack of kitty
//     keyboard flags. The alternate screen is cleared when it is entered, by 47
//     too, and nothing of it is kept while the main one is shown.
//   - A line that leaves the main screen at the top goes above it when the
//     scroll region starts there, even if the region ends before the last row.
//     SU and DL do not move lines there.
//   - A cursor that DECSC saves in a full line does not wrap after DECRC.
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
// viewer with other widths shows such a line shifted.
//
// The model drops the other format characters, among them those that change
// the direction of text, the line and paragraph separators, and the code points
// that Unicode keeps for characters that are not drawn. They take no cell.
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
