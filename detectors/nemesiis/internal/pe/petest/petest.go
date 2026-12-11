// Package petest builds small PE files with a version resource, for tests:
// no Microsoft binary is kept in the repository.
package petest

import (
	"encoding/binary"
	"unicode/utf16"
)

// Spec describes the file to build.
type Spec struct {
	File, Product [4]uint16
	Flags         uint32 // dwFileFlags (the mask is 0x3f)
	FileVersion   string // StringFileInfo FileVersion, "" for none
	Managed       bool   // a CLR runtime header (a .NET assembly)
	PE32Plus      bool
	NoVersion     bool // leave the resource directory empty
}

// Build returns the PE file.
func Build(s Spec) []byte {
	const (
		peOff   = 0x80
		secRaw  = 0x200
		secVA   = 0x1000
		optSize = 0xe0
	)
	optLen := optSize
	if s.PE32Plus {
		optLen = 0xf0
	}
	rsrc := resource(s, secVA)
	if s.NoVersion {
		rsrc = make([]byte, 16)
	}
	raw := align(len(rsrc), 0x200)
	b := make([]byte, secRaw+raw)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3c:], peOff)
	copy(b[peOff:], "PE\x00\x00")
	coff := b[peOff+4:]
	machine := uint16(0x14c)
	if s.PE32Plus {
		machine = 0x8664
	}
	binary.LittleEndian.PutUint16(coff[0:], machine)
	binary.LittleEndian.PutUint16(coff[2:], 1)
	binary.LittleEndian.PutUint16(coff[16:], uint16(optLen))
	opt := b[peOff+24:]
	ddOff := 96
	if s.PE32Plus {
		binary.LittleEndian.PutUint16(opt, 0x20b)
		ddOff = 112
	} else {
		binary.LittleEndian.PutUint16(opt, 0x10b)
	}
	binary.LittleEndian.PutUint32(opt[ddOff-4:], 16)
	binary.LittleEndian.PutUint32(opt[ddOff+8*2:], secVA)
	binary.LittleEndian.PutUint32(opt[ddOff+8*2+4:], uint32(len(rsrc)))
	if s.Managed {
		binary.LittleEndian.PutUint32(opt[ddOff+8*14:], secVA)
		binary.LittleEndian.PutUint32(opt[ddOff+8*14+4:], 72)
	}
	sec := b[peOff+24+optLen:]
	copy(sec, ".rsrc")
	binary.LittleEndian.PutUint32(sec[8:], uint32(raw))
	binary.LittleEndian.PutUint32(sec[12:], secVA)
	binary.LittleEndian.PutUint32(sec[16:], uint32(raw))
	binary.LittleEndian.PutUint32(sec[20:], secRaw)
	copy(b[secRaw:], rsrc)
	return b
}

func align(n, a int) int { return (n + a - 1) &^ (a - 1) }

// resource lays out type -> name -> language directories, one data
// entry and the VS_VERSIONINFO block.
func resource(s Spec, va uint32) []byte {
	vi := versionInfo(s)
	var b []byte
	dir := func(id, next uint32) {
		d := make([]byte, 24)
		binary.LittleEndian.PutUint16(d[14:], 1)
		binary.LittleEndian.PutUint32(d[16:], id)
		binary.LittleEndian.PutUint32(d[20:], next)
		b = append(b, d...)
	}
	dir(16, 0x80000000|24)
	dir(1, 0x80000000|48)
	dir(0x409, 72)
	entry := make([]byte, 16)
	binary.LittleEndian.PutUint32(entry, va+88)
	binary.LittleEndian.PutUint32(entry[4:], uint32(len(vi)))
	b = append(b, entry...)
	return append(b, vi...)
}

func wstr(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 2*len(u)+2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[2*i:], c)
	}
	return out
}

func pad4(b []byte) []byte {
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// block is wLength, wValueLength, wType, szKey, padding, Value, padding,
// children.
func block(key string, value []byte, text bool, valueLen int, children ...[]byte) []byte {
	b := make([]byte, 6)
	if text {
		binary.LittleEndian.PutUint16(b[4:], 1)
	}
	binary.LittleEndian.PutUint16(b[2:], uint16(valueLen))
	b = pad4(append(b, wstr(key)...))
	b = append(b, value...)
	for _, c := range children {
		b = append(pad4(b), c...)
	}
	binary.LittleEndian.PutUint16(b, uint16(len(b)))
	return b
}

func versionInfo(s Spec) []byte {
	ffi := make([]byte, 52)
	binary.LittleEndian.PutUint32(ffi, 0xfeef04bd)
	binary.LittleEndian.PutUint32(ffi[4:], 0x10000)
	put := func(off int, v [4]uint16) {
		binary.LittleEndian.PutUint32(ffi[off:], uint32(v[0])<<16|uint32(v[1]))
		binary.LittleEndian.PutUint32(ffi[off+4:], uint32(v[2])<<16|uint32(v[3]))
	}
	put(8, s.File)
	put(16, s.Product)
	binary.LittleEndian.PutUint32(ffi[24:], 0x3f)
	binary.LittleEndian.PutUint32(ffi[28:], s.Flags)
	binary.LittleEndian.PutUint32(ffi[32:], 0x40004)
	binary.LittleEndian.PutUint32(ffi[36:], 2)
	var kids [][]byte
	if s.FileVersion != "" {
		v := wstr(s.FileVersion)
		str := block("FileVersion", v, true, len(v)/2)
		table := block("040904b0", nil, true, 0, str)
		kids = append(kids, block("StringFileInfo", nil, true, 0, table))
	}
	return block("VS_VERSION_INFO", ffi, false, len(ffi), kids...)
}
