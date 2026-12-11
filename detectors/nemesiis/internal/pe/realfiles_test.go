package pe

import (
	"os"
	"strings"
	"testing"
)

// TestRealFiles reads the files named in NEMESIIS_PE_FILES (colon
// separated), for checking the reader against binaries taken from images.
func TestRealFiles(t *testing.T) {
	list := os.Getenv("NEMESIIS_PE_FILES")
	if list == "" {
		t.Skip("NEMESIIS_PE_FILES not set")
	}
	for _, p := range strings.Split(list, ":") {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		info, err := Read(b)
		t.Logf("%s: %v %q managed=%v machine=%#x flags=%#x err=%v", p, info.File, info.FileVersionString(), info.Managed, info.Machine, info.Flags, err)
	}
}
