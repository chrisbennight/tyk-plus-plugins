package sse

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func lines(t *testing.T, stream string, max int) ([]string, error) {
	t.Helper()
	l := NewLines(strings.NewReader(stream))
	var out []string
	for {
		line, _, err := l.Next(max)
		if err != nil {
			return out, err
		}
		out = append(out, string(line))
	}
}

func TestLinesEndAsTheStandardDefines(t *testing.T) {
	for name, c := range map[string]struct {
		stream string
		want   []string
	}{
		"LF":                     {"a\nb\n", []string{"a", "b"}},
		"CRLF":                   {"a\r\nb\r\n", []string{"a", "b"}},
		"CR":                     {"a\rb\r", []string{"a", "b"}},
		"mixed":                  {"a\r\n\rb\n\n", []string{"a", "", "b", ""}},
		"byte order mark":        {"\xef\xbb\xbfa\n", []string{"a"}},
		"only one mark removed":  {"\xef\xbb\xbf\xef\xbb\xbfa\n", []string{"\xef\xbb\xbfa"}},
		"mark only at the start": {"a\n\xef\xbb\xbfb\n", []string{"a", "\xef\xbb\xbfb"}},
		// A final line the stream ended before its line ending is not a
		// line, so it cannot complete an event.
		"unended final line": {"a\nb", []string{"a"}},
		"empty stream":       {"", nil},
	} {
		got, err := lines(t, c.stream, 1<<10)
		if err != io.EOF || strings.Join(got, "|") != strings.Join(c.want, "|") || len(got) != len(c.want) {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
}

func TestACarriageReturnEndsALineAtOnce(t *testing.T) {
	source, sink := io.Pipe()
	defer sink.Close()
	l := NewLines(source)
	go sink.Write([]byte("a\r"))
	if line, _, err := l.Next(10); err != nil || string(line) != "a" {
		t.Fatalf("%q %v", line, err)
	}
	// The LF that completes the CRLF arrives later and starts no new line.
	go sink.Write([]byte("\nb\n"))
	if line, _, err := l.Next(10); err != nil || string(line) != "b" {
		t.Fatalf("%q %v", line, err)
	}
}

func TestLinesAreBounded(t *testing.T) {
	l := NewLines(strings.NewReader("abcdef"))
	if _, n, err := l.Next(4); !errors.Is(err, ErrTooLong) || n != 5 {
		t.Fatalf("%d %v", n, err)
	}
	// The count includes the line ending.
	l = NewLines(strings.NewReader("abc\r\nd\n"))
	if _, n, err := l.Next(4); err != nil || n != 4 {
		t.Fatalf("%d %v", n, err)
	}
	// The LF that completes the first CRLF counts toward neither line.
	if _, n, err := l.Next(4); err != nil || n != 2 {
		t.Fatalf("%d %v", n, err)
	}
}

func TestReadErrorsArePassedOn(t *testing.T) {
	l := NewLines(io.MultiReader(strings.NewReader("a"), errReader{}))
	if _, _, err := l.Next(10); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("%v", err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestFieldsSplitAtTheFirstColon(t *testing.T) {
	for line, want := range map[string][2]string{
		"data: x":    {"data", "x"},
		"data:x":     {"data", "x"},
		"data:  x":   {"data", " x"},
		"data":       {"data", ""},
		"data:":      {"data", ""},
		": comment":  {"", "comment"},
		"id: a:b":    {"id", "a:b"},
		"Data: x":    {"Data", "x"},
		"event:ping": {"event", "ping"},
	} {
		name, value := Field([]byte(line))
		if string(name) != want[0] || string(value) != want[1] {
			t.Errorf("%q: %q %q", line, name, value)
		}
	}
}
