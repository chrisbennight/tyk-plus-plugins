// Package sse reads the lines and fields of a server-sent event stream as the
// WHATWG HTML standard's "Parsing an event stream" defines them
// (https://html.spec.whatwg.org/multipage/server-sent-events.html). Every
// part of the plug-in that reads an event stream uses it, so no two of them
// can split the same bytes into different events.
package sse

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

// ErrTooLong is returned when a line would take more bytes than allowed.
var ErrTooLong = errors.New("event stream line too long")

// Lines reads the lines of an event stream. A line ends at CRLF, LF or CR,
// and one byte order mark at the start of the stream is removed.
type Lines struct {
	source  *bufio.Reader
	started bool
	afterCR bool
}

// NewLines reads lines from r.
func NewLines(r io.Reader) *Lines {
	return &Lines{source: bufio.NewReader(r)}
}

// Next returns the next line without its ending, and the number of bytes it
// counts for the line, including its ending. It returns ErrTooLong when the
// line would take more than max bytes, so a line without an end cannot grow
// without limit. At the end of the
// stream it returns io.EOF: a final line the stream ended before its line
// ending is not a line, and is not returned, so an event can only ever be
// completed by a blank line that was actually sent. Any other read error is
// returned as it is.
func (l *Lines) Next(max int) ([]byte, int, error) {
	var line []byte
	n := 0
	for {
		b, err := l.source.ReadByte()
		if err != nil {
			return nil, n, err
		}
		if l.afterCR {
			l.afterCR = false
			if b == '\n' {
				// The LF of a CRLF whose CR ended the previous line. It is
				// skipped when it arrives rather than waited for, so a
				// CR-ended line is not held back, and it counts toward
				// neither line.
				continue
			}
		}
		n++
		if n > max {
			return nil, n, ErrTooLong
		}
		switch b {
		case '\n':
			return l.trimBOM(line), n, nil
		case '\r':
			l.afterCR = true
			return l.trimBOM(line), n, nil
		}
		line = append(line, b)
	}
}

func (l *Lines) trimBOM(line []byte) []byte {
	if !l.started {
		l.started = true
		return bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
	}
	return line
}

// Field splits a non-empty line into its field name and value. The name is
// the text before the first colon and the value the text after it, without
// one leading space; a line with no colon is a field with an empty value. A
// line starting with a colon is a comment, with an empty name.
func Field(line []byte) (name, value []byte) {
	name, value, _ = bytes.Cut(line, []byte(":"))
	return name, bytes.TrimPrefix(value, []byte(" "))
}
