// Package iisconf reads the IIS and ASP.NET configuration files that decide
// whether NemesIIS is reachable: applicationHost.config (sites, application
// pools, the ASP.NET ISAPI filter and modules), each site's web.config
// (httpRuntime targetFramework and the UseLegacyPathHandling switch in
// appSettings) and the machine's Aspnet.config (AppContextSwitchOverrides).
// What it reads is a fact for a finding, never a verdict.
//
// Input is untrusted: the decoder never expands entities beyond XML's own
// five, refuses a document that declares any, and stops at a token and depth
// limit.
package iisconf

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"unicode/utf16"
)

// Limits on one document.
const (
	MaxTokens = 400_000
	MaxDepth  = 64
)

// ErrUnparsable is returned for a document that is not well-formed XML,
// declares entities, or passes a limit.
var ErrUnparsable = errors.New("not well-formed XML, or past a limit")

// Element is one element, with its attributes (names lowercased) and
// children. Text is not kept.
type Element struct {
	Name     string // local name, lowercased
	Attrs    map[string]string
	Children []*Element
}

// Attr returns an attribute by its lowercase name.
func (e *Element) Attr(name string) (string, bool) {
	v, ok := e.Attrs[name]
	return v, ok
}

// Child returns the first child with the name.
func (e *Element) Child(name string) *Element {
	for _, c := range e.Children {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// Path follows child names from e; nil when one is missing.
func (e *Element) Path(names ...string) *Element {
	cur := e
	for _, n := range names {
		if cur == nil {
			return nil
		}
		cur = cur.Child(n)
	}
	return cur
}

// Parse reads a document into a tree. Element and attribute names are
// lowercased: IIS reads its configuration case-insensitively.
func Parse(data []byte) (*Element, error) {
	data = decodeText(data)
	if bytes.Contains(data, []byte("<!ENTITY")) {
		return nil, ErrUnparsable
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = true
	d.CharsetReader = func(label string, in io.Reader) (io.Reader, error) {
		switch strings.ToLower(label) {
		case "utf-8", "utf8", "us-ascii", "ascii", "utf-16", "unicode", "windows-1252", "iso-8859-1":
			return in, nil
		}
		return nil, ErrUnparsable
	}
	var root *Element
	var stack []*Element
	for n := 0; ; n++ {
		if n > MaxTokens {
			return nil, ErrUnparsable
		}
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, ErrUnparsable
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) >= MaxDepth {
				return nil, ErrUnparsable
			}
			el := &Element{Name: strings.ToLower(t.Name.Local), Attrs: map[string]string{}}
			for _, a := range t.Attr {
				el.Attrs[strings.ToLower(a.Name.Local)] = a.Value
			}
			if len(stack) == 0 {
				if root != nil {
					return nil, ErrUnparsable
				}
				root = el
			} else {
				p := stack[len(stack)-1]
				p.Children = append(p.Children, el)
			}
			stack = append(stack, el)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, ErrUnparsable
			}
			stack = stack[:len(stack)-1]
		case xml.Directive:
			// IIS configuration has no use for a DTD: any DOCTYPE or
			// entity declaration is refused, never expanded or fetched.
			if u := bytes.ToUpper(t); bytes.Contains(u, []byte("ENTITY")) || bytes.Contains(u, []byte("DOCTYPE")) {
				return nil, ErrUnparsable
			}
		}
	}
	if root == nil || len(stack) != 0 {
		return nil, ErrUnparsable
	}
	return root, nil
}

// decodeText turns a UTF-16 document (with a byte order mark) into UTF-8
// and drops a UTF-8 byte order mark; the declaration's encoding is then
// rewritten so the decoder does not refuse it.
func decodeText(b []byte) []byte {
	switch {
	case bytes.HasPrefix(b, []byte{0xef, 0xbb, 0xbf}):
		return b[3:]
	case len(b) >= 2 && (b[0] == 0xff && b[1] == 0xfe || b[0] == 0xfe && b[1] == 0xff):
		le := b[0] == 0xff
		b = b[2:]
		u := make([]uint16, 0, len(b)/2)
		for i := 0; i+1 < len(b); i += 2 {
			if le {
				u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
			} else {
				u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
			}
		}
		out := []byte(string(utf16.Decode(u)))
		return bytes.Replace(out, []byte(`encoding="utf-16"`), []byte(`encoding="utf-8"`), 1)
	}
	return b
}
