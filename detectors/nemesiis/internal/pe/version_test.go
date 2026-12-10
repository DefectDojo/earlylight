package pe_test

import (
	"testing"

	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/pe"
	"github.com/DefectDojo/earlylight/detectors/nemesiis/internal/pe/petest"
)

func TestReadBuilt(t *testing.T) {
	for _, plus := range []bool{false, true} {
		b := petest.Build(petest.Spec{File: [4]uint16{4, 8, 4813, 0}, Product: [4]uint16{4, 8, 4813, 0}, Flags: pe.FlagPrerelease, FileVersion: "4.8.4813.0 built by: NET48REL1LAST_C", Managed: true, PE32Plus: plus})
		info, err := pe.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		if info.File.String() != "4.8.4813.0" || !info.Managed || info.Flags != pe.FlagPrerelease || info.FileVersionString() != "4.8.4813.0 built by: NET48REL1LAST_C" {
			t.Fatalf("plus=%v: %+v", plus, info)
		}
	}
	if _, err := pe.Read(petest.Build(petest.Spec{NoVersion: true})); err == nil {
		t.Fatal("no version resource read as one")
	}
}

func TestReadNotPE(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("MZ"), make([]byte, 200), append([]byte("MZ"), make([]byte, 100)...)} {
		if _, err := pe.Read(b); err == nil {
			t.Fatalf("%q read as a PE", b)
		}
	}
}

func TestParseVersion(t *testing.T) {
	for s, ok := range map[string]bool{"4.8.4813.0": true, "2.0.50727.9192": true, "4.8": false, "4.8.4813.0.1": false, "4.8.x.0": false, "4.8.65536.0": false, "": false, " 4.8.1.0": false} {
		if _, got := pe.ParseVersion(s); got != ok {
			t.Errorf("%q: %v", s, got)
		}
	}
	a, _ := pe.ParseVersion("4.8.4813.0")
	b, _ := pe.ParseVersion("4.8.4805.0")
	if a.Compare(b) != 1 || b.Compare(a) != -1 || a.Compare(a) != 0 {
		t.Fatal("compare")
	}
}

func FuzzRead(f *testing.F) {
	f.Add(petest.Build(petest.Spec{File: [4]uint16{4, 8, 9366, 0}, FileVersion: "4.8.9366.0"}))
	f.Add(petest.Build(petest.Spec{File: [4]uint16{2, 0, 50727, 9192}, PE32Plus: true, Managed: true}))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = pe.Read(b)
	})
}
