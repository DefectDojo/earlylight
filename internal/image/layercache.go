package image

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"path/filepath"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// cachedImage serves an image's layers from a directory of compressed
// blobs named by digest (LayerCacheEnv), and adds each layer read whole
// from the registry whose digest matches.
type cachedImage struct {
	v1.Image
	dir string
}

func (c *cachedImage) Layers() ([]v1.Layer, error) {
	ls, err := c.Image.Layers()
	if err != nil {
		return nil, err
	}
	out := make([]v1.Layer, len(ls))
	for i, l := range ls {
		cl := &cachedLayer{inner: l, dir: c.dir}
		if out[i], err = partial.CompressedToLayer(cl); err != nil {
			return nil, err
		}
	}
	return out, nil
}

type cachedLayer struct {
	inner v1.Layer
	dir   string
}

func (l *cachedLayer) Digest() (v1.Hash, error)            { return l.inner.Digest() }
func (l *cachedLayer) Size() (int64, error)                { return l.inner.Size() }
func (l *cachedLayer) MediaType() (types.MediaType, error) { return l.inner.MediaType() }

func (l *cachedLayer) Compressed() (io.ReadCloser, error) {
	d, err := l.inner.Digest()
	if err != nil {
		return nil, err
	}
	if d.Algorithm != "sha256" || len(d.Hex) != 64 {
		return l.inner.Compressed()
	}
	final := filepath.Join(l.dir, d.Hex+".tar.gz")
	if f, err := os.Open(final); err == nil {
		return f, nil
	}
	rc, err := l.inner.Compressed()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		return rc, nil
	}
	tmp, err := os.CreateTemp(l.dir, d.Hex+".*.part")
	if err != nil {
		return rc, nil
	}
	return &teeToCache{rc: rc, f: tmp, h: sha256.New(), want: d.Hex, final: final}, nil
}

// teeToCache copies what is read into a temporary file and renames it into
// the cache only when the stream ended and its digest matched.
type teeToCache struct {
	rc          io.ReadCloser
	f           *os.File
	h           hash.Hash
	want, final string
	eof, broken bool
}

func (t *teeToCache) Read(b []byte) (int, error) {
	n, err := t.rc.Read(b)
	if n > 0 && !t.broken {
		t.h.Write(b[:n])
		if _, werr := t.f.Write(b[:n]); werr != nil {
			t.broken = true
		}
	}
	if errors.Is(err, io.EOF) {
		t.eof = true
	}
	return n, err
}

func (t *teeToCache) Close() error {
	err := t.rc.Close()
	name := t.f.Name()
	cerr := t.f.Close()
	if t.eof && !t.broken && cerr == nil && hex.EncodeToString(t.h.Sum(nil)) == t.want {
		if os.Rename(name, t.final) == nil {
			return err
		}
	}
	os.Remove(name)
	return err
}
