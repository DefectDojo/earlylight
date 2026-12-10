package image

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func tee(t *testing.T, dir string, data []byte, want string) *teeToCache {
	t.Helper()
	f, err := os.CreateTemp(dir, "x.*.part")
	if err != nil {
		t.Fatal(err)
	}
	return &teeToCache{rc: io.NopCloser(bytes.NewReader(data)), f: f, h: sha256.New(), want: want, final: filepath.Join(dir, want+".tar.gz")}
}

func TestLayerCacheKeepsOnlyWholeMatchingBlobs(t *testing.T) {
	data := bytes.Repeat([]byte("layer"), 1000)
	sum := sha256.Sum256(data)
	good := hex.EncodeToString(sum[:])
	dir := t.TempDir()

	// Read whole, digest matches: kept.
	c := tee(t, dir, data, good)
	if _, err := io.ReadAll(c); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if b, err := os.ReadFile(filepath.Join(dir, good+".tar.gz")); err != nil || !bytes.Equal(b, data) {
		t.Fatalf("not kept: %v", err)
	}

	// Digest differs: dropped.
	bad := hex.EncodeToString(make([]byte, 32))
	c = tee(t, dir, data, bad)
	io.ReadAll(c)
	c.Close()
	if _, err := os.Stat(filepath.Join(dir, bad+".tar.gz")); err == nil {
		t.Fatal("a blob whose digest differs was kept")
	}

	// Read in part: dropped.
	other := bytes.Repeat([]byte("other"), 1000)
	s2 := sha256.Sum256(other)
	h2 := hex.EncodeToString(s2[:])
	c = tee(t, dir, other, h2)
	c.Read(make([]byte, 10))
	c.Close()
	if _, err := os.Stat(filepath.Join(dir, h2+".tar.gz")); err == nil {
		t.Fatal("a blob read in part was kept")
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "*.part")); len(m) != 0 {
		t.Fatalf("temporary files left: %v", m)
	}
}
