// Package pe reads the version resource (VS_VERSIONINFO) of a Windows PE
// file: the binary's own VS_FIXEDFILEINFO and the FileVersion string. It
// walks the PE headers and the resource directory instead of searching for
// the signature, so a version string elsewhere in the file (another
// assembly's name, a resource of a different type) is never taken for the
// file's own. Every offset is checked against the data; input is untrusted.
package pe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

// Version is a four-part Windows file version.
type Version [4]uint16

func (v Version) String() string { return fmt.Sprintf("%d.%d.%d.%d", v[0], v[1], v[2], v[3]) }

// Compare returns -1, 0 or 1.
func (v Version) Compare(o Version) int {
	for i := range v {
		if v[i] != o[i] {
			if v[i] < o[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// ParseVersion reads "a.b.c.d" (each part 0 to 65535). Anything else is
// refused, so "4.8.4813.0 built by: ..." must be cut first.
func ParseVersion(s string) (Version, bool) {
	var v Version
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return v, false
	}
	for i, p := range parts {
		if p == "" || len(p) > 5 {
			return v, false
		}
		n := 0
		for _, c := range p {
			if c < '0' || c > '9' {
				return v, false
			}
			n = n*10 + int(c-'0')
		}
		if n > 0xffff {
			return v, false
		}
		v[i] = uint16(n)
	}
	return v, true
}

// File flags (VS_FIXEDFILEINFO.dwFileFlags).
const (
	FlagDebug        = 0x01
	FlagPrerelease   = 0x02
	FlagPatched      = 0x04
	FlagPrivateBuild = 0x08
	FlagInfoInferred = 0x10
	FlagSpecialBuild = 0x20
)

// Info is what a version resource says.
type Info struct {
	File    Version // VS_FIXEDFILEINFO file version
	Product Version
	Flags   uint32 // dwFileFlags & dwFileFlagsMask
	// Strings holds the first StringTable's values (FileVersion,
	// OriginalFilename, CompanyName, ProductName...), capped.
	Strings map[string]string
	// Managed is true for a .NET assembly (a CLR runtime header).
	Managed bool
	// Machine is the COFF machine (0x14c x86, 0x8664 x64, 0xaa64 arm64).
	Machine uint16
}

// FileVersionString is the StringFileInfo FileVersion, "" when absent.
func (i Info) FileVersionString() string { return i.Strings["FileVersion"] }

// Errors.
var (
	ErrNotPE     = errors.New("not a PE file")
	ErrNoVersion = errors.New("no version resource")
	ErrDamaged   = errors.New("damaged PE headers or version resource")
)

const (
	rtVersion    = 16
	maxSections  = 96
	maxEntries   = 4096
	maxStrings   = 64
	maxStringLen = 512
)

type section struct{ va, vsize, raw, rawSize uint32 }

type image struct {
	b        []byte
	sections []section
}

// rva maps a relative virtual address and length to a slice of the file.
func (im *image) rva(rva, n uint32) ([]byte, bool) {
	for _, s := range im.sections {
		size := max(s.vsize, s.rawSize)
		if rva >= s.va && uint64(rva) < uint64(s.va)+uint64(size) {
			off := uint64(rva-s.va) + uint64(s.raw)
			if uint64(rva-s.va)+uint64(n) > uint64(s.rawSize) {
				return nil, false
			}
			if off+uint64(n) > uint64(len(im.b)) {
				return nil, false
			}
			return im.b[off : off+uint64(n)], true
		}
	}
	return nil, false
}

// Read parses data as a PE file and returns its version resource.
func Read(data []byte) (Info, error) {
	var info Info
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return info, ErrNotPE
	}
	peOff := binary.LittleEndian.Uint32(data[0x3c:])
	if uint64(peOff)+24 > uint64(len(data)) || string(data[peOff:peOff+4]) != "PE\x00\x00" {
		return info, ErrNotPE
	}
	coff := data[peOff+4:]
	info.Machine = binary.LittleEndian.Uint16(coff[0:])
	nsec := int(binary.LittleEndian.Uint16(coff[2:]))
	optSize := int(binary.LittleEndian.Uint16(coff[16:]))
	optOff := int(peOff) + 24
	if nsec > maxSections || optOff+optSize > len(data) || optSize < 2 {
		return info, ErrDamaged
	}
	opt := data[optOff : optOff+optSize]
	var ddOff int
	switch binary.LittleEndian.Uint16(opt) {
	case 0x10b:
		ddOff = 96
	case 0x20b:
		ddOff = 112
	default:
		return info, ErrDamaged
	}
	if len(opt) < ddOff {
		return info, ErrDamaged
	}
	ndd := int(binary.LittleEndian.Uint32(opt[ddOff-4:]))
	dir := func(i int) (uint32, uint32) {
		if i >= ndd || ddOff+8*i+8 > len(opt) {
			return 0, 0
		}
		return binary.LittleEndian.Uint32(opt[ddOff+8*i:]), binary.LittleEndian.Uint32(opt[ddOff+8*i+4:])
	}
	im := &image{b: data}
	secOff := optOff + optSize
	for i := 0; i < nsec; i++ {
		o := secOff + 40*i
		if o+40 > len(data) {
			return info, ErrDamaged
		}
		s := data[o : o+40]
		im.sections = append(im.sections, section{
			vsize: binary.LittleEndian.Uint32(s[8:]), va: binary.LittleEndian.Uint32(s[12:]),
			rawSize: binary.LittleEndian.Uint32(s[16:]), raw: binary.LittleEndian.Uint32(s[20:]),
		})
	}
	if clrVA, clrSize := dir(14); clrVA != 0 && clrSize != 0 {
		info.Managed = true
	}
	rsrcVA, rsrcSize := dir(2)
	if rsrcVA == 0 || rsrcSize == 0 {
		return info, ErrNoVersion
	}
	rsrc, ok := im.rva(rsrcVA, rsrcSize)
	if !ok {
		// The directory size can run past the section's raw data; take
		// what the section holds.
		for _, s := range im.sections {
			if rsrcVA >= s.va && rsrcVA < s.va+max(s.vsize, s.rawSize) && rsrcVA-s.va < s.rawSize {
				n := s.rawSize - (rsrcVA - s.va)
				rsrc, ok = im.rva(rsrcVA, n)
				break
			}
		}
		if !ok {
			return info, ErrDamaged
		}
	}
	dataEntry, err := versionEntry(rsrc)
	if err != nil {
		return info, err
	}
	if len(dataEntry) < 8 {
		return info, ErrDamaged
	}
	vi, ok := im.rva(binary.LittleEndian.Uint32(dataEntry), binary.LittleEndian.Uint32(dataEntry[4:]))
	if !ok {
		return info, ErrDamaged
	}
	if err := parseVersionInfo(vi, &info); err != nil {
		return info, err
	}
	return info, nil
}

// versionEntry walks type -> name -> language and returns the
// IMAGE_RESOURCE_DATA_ENTRY of the first RT_VERSION resource.
func versionEntry(rsrc []byte) ([]byte, error) {
	off := uint32(0)
	for level := 0; level < 3; level++ {
		entries, err := dirEntries(rsrc, off)
		if err != nil {
			return nil, err
		}
		var next uint32
		found := false
		for _, e := range entries {
			if level == 0 && (e[0]&0x80000000 != 0 || e[0] != rtVersion) {
				continue
			}
			next, found = e[1], true
			break
		}
		if !found {
			return nil, ErrNoVersion
		}
		sub := next&0x80000000 != 0
		next &^= 0x80000000
		if level < 2 && !sub {
			return nil, ErrDamaged
		}
		if level == 2 {
			if sub || uint64(next)+16 > uint64(len(rsrc)) {
				return nil, ErrDamaged
			}
			return rsrc[next : next+16], nil
		}
		if next <= off {
			// Directories point forward; a loop or a backward pointer is
			// damage (or an attempt at a loop).
			return nil, ErrDamaged
		}
		off = next
	}
	return nil, ErrDamaged
}

func dirEntries(rsrc []byte, off uint32) ([][2]uint32, error) {
	if uint64(off)+16 > uint64(len(rsrc)) {
		return nil, ErrDamaged
	}
	n := int(binary.LittleEndian.Uint16(rsrc[off+12:])) + int(binary.LittleEndian.Uint16(rsrc[off+14:]))
	if n > maxEntries || uint64(off)+16+uint64(n)*8 > uint64(len(rsrc)) {
		return nil, ErrDamaged
	}
	out := make([][2]uint32, n)
	for i := range out {
		e := rsrc[off+16+uint32(i)*8:]
		out[i] = [2]uint32{binary.LittleEndian.Uint32(e), binary.LittleEndian.Uint32(e[4:])}
	}
	return out, nil
}

// node is one VS_VERSIONINFO-style block: wLength, wValueLength, wType,
// szKey, padding, Value, padding, Children.
type node struct {
	key      string
	value    []byte
	text     bool
	children []byte
}

func align4(n int) int { return (n + 3) &^ 3 }

func readNode(b []byte) (node, int, bool) {
	var nd node
	if len(b) < 6 {
		return nd, 0, false
	}
	length := int(binary.LittleEndian.Uint16(b))
	valueLen := int(binary.LittleEndian.Uint16(b[2:]))
	nd.text = binary.LittleEndian.Uint16(b[4:]) == 1
	if length < 6 || length > len(b) {
		return nd, 0, false
	}
	b = b[:length]
	key, n, ok := utf16z(b[6:])
	if !ok {
		return nd, 0, false
	}
	nd.key = key
	p := align4(6 + n)
	vbytes := valueLen
	if nd.text {
		vbytes = valueLen * 2
	}
	if p > len(b) {
		return nd, length, true
	}
	if p+vbytes > len(b) {
		vbytes = len(b) - p
	}
	nd.value = b[p : p+vbytes]
	c := align4(p + vbytes)
	if c < len(b) {
		nd.children = b[c:]
	}
	return nd, length, true
}

func utf16z(b []byte) (string, int, bool) {
	var u []uint16
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			return string(utf16.Decode(u)), i + 2, true
		}
		if len(u) >= maxStringLen {
			return "", 0, false
		}
		u = append(u, c)
	}
	return "", 0, false
}

func eachChild(b []byte, fn func(node) bool) {
	for i := 0; i < maxEntries && len(b) >= 6; i++ {
		nd, n, ok := readNode(b)
		if !ok || n == 0 {
			return
		}
		if !fn(nd) {
			return
		}
		n = align4(n)
		if n >= len(b) {
			return
		}
		b = b[n:]
	}
}

func parseVersionInfo(b []byte, info *Info) error {
	root, _, ok := readNode(b)
	if !ok || root.key != "VS_VERSION_INFO" || len(root.value) < 52 {
		return ErrDamaged
	}
	v := root.value
	if binary.LittleEndian.Uint32(v) != 0xfeef04bd {
		return ErrDamaged
	}
	split := func(ms, ls uint32) Version {
		return Version{uint16(ms >> 16), uint16(ms), uint16(ls >> 16), uint16(ls)}
	}
	info.File = split(binary.LittleEndian.Uint32(v[8:]), binary.LittleEndian.Uint32(v[12:]))
	info.Product = split(binary.LittleEndian.Uint32(v[16:]), binary.LittleEndian.Uint32(v[20:]))
	info.Flags = binary.LittleEndian.Uint32(v[28:]) & binary.LittleEndian.Uint32(v[24:])
	info.Strings = map[string]string{}
	eachChild(root.children, func(sfi node) bool {
		if sfi.key != "StringFileInfo" {
			return true
		}
		eachChild(sfi.children, func(table node) bool {
			eachChild(table.children, func(s node) bool {
				if len(info.Strings) >= maxStrings {
					return false
				}
				val, _, ok := utf16z(append(append([]byte(nil), s.value...), 0, 0))
				if ok {
					if _, dup := info.Strings[s.key]; !dup {
						info.Strings[s.key] = strings.TrimSpace(val)
					}
				}
				return true
			})
			return false // the first table only
		})
		return false
	})
	return nil
}
