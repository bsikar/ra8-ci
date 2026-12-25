// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cache

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	// DefaultZstdLevel matches RFC 0002 section 5.2 (zstd level 3).
	defaultZstdEncoderLevel = zstd.SpeedDefault
	maxSingleDecompressSize = 1 << 30 // 1 GiB safety bound per single decompressed file
	maxZstdDecoderWindow    = 128 << 20
)

var (
	zstdMagic = []byte{0x28, 0xB5, 0x2F, 0xFD}
	gzipMagic = []byte{0x1F, 0x8B}
)

// isZstdCompressed reports whether header bytes start with the zstd frame magic.
func isZstdCompressed(hdr []byte) bool {
	return len(hdr) >= len(zstdMagic) && bytes.Equal(hdr[:len(zstdMagic)], zstdMagic)
}

// isGzipCompressed reports whether header bytes start with the gzip magic.
func isGzipCompressed(hdr []byte) bool {
	return len(hdr) >= len(gzipMagic) && bytes.Equal(hdr[:len(gzipMagic)], gzipMagic)
}

// compressBytesZstd compresses raw with zstd level 3.
func compressBytesZstd(raw []byte) ([]byte, error) {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(defaultZstdEncoderLevel), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer enc.Close()
	return enc.EncodeAll(raw, make([]byte, 0, len(raw)/2+64)), nil
}

// decompressBytesZstd decompresses a zstd frame with an upper byte bound.
func decompressBytesZstd(compressed []byte, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = maxSingleDecompressSize
	}
	dec, err := zstd.NewReader(bytes.NewReader(compressed), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(uint64(maxBytes)))
	if err != nil {
		return nil, err
	}
	defer dec.Close()
	out, err := io.ReadAll(io.LimitReader(dec, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: zstd decode failed: %v", errCorruptObject, err)
	}
	if int64(len(out)) > maxBytes {
		return nil, errTooLarge
	}
	return out, nil
}

// compressFileZstd streams srcPath into dstPath compressed with zstd level 3,
// returning the compressed SHA-256 hex digest, compressed size, raw SHA-256, and raw size.
func compressFileZstd(srcPath, dstPath string) (blobSHA string, compSize int64, rawSHA string, rawSize int64, err error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return "", 0, "", 0, err
	}
	defer src.Close()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, "", 0, err
	}
	cleanup := func() {
		_ = dst.Close()
		_ = os.Remove(dstPath)
	}

	compHasher := sha256.New()
	cw := &countingWriter{}
	enc, err := zstd.NewWriter(io.MultiWriter(dst, compHasher, cw),
		zstd.WithEncoderLevel(defaultZstdEncoderLevel),
		zstd.WithEncoderConcurrency(1),
	)
	if err != nil {
		cleanup()
		return "", 0, "", 0, err
	}
	rawHasher := sha256.New()
	rawN, err := io.Copy(io.MultiWriter(enc, rawHasher), src)
	if err != nil {
		_ = enc.Close()
		cleanup()
		return "", 0, "", 0, err
	}
	if err := enc.Close(); err != nil {
		cleanup()
		return "", 0, "", 0, err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(dstPath)
		return "", 0, "", 0, err
	}
	return hex.EncodeToString(compHasher.Sum(nil)), cw.n, hex.EncodeToString(rawHasher.Sum(nil)), rawN, nil
}

// decompressFileZstdVerified decompresses srcPath into dstPath atomically and
// verifies the decompressed SHA-256 equals expectedRawSHA (when non-empty).
func decompressFileZstdVerified(srcPath, dstPath, expectedRawSHA string, mode os.FileMode) (int64, error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return 0, err
	}
	defer src.Close()

	dec, err := zstd.NewReader(src, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(maxZstdDecoderWindow))
	if err != nil {
		return 0, fmt.Errorf("%w: invalid zstd stream: %v", errCorruptObject, err)
	}
	defer dec.Close()

	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dstPath), ".ra8-zstd-*")
	if err != nil {
		return 0, err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	rawHasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, rawHasher), io.LimitReader(dec, maxSingleDecompressSize+1))
	if err != nil {
		cleanup()
		return 0, fmt.Errorf("%w: zstd decompress failed: %v", errCorruptObject, err)
	}
	if n > maxSingleDecompressSize {
		cleanup()
		return 0, errTooLarge
	}
	if expectedRawSHA != "" {
		gotRaw := hex.EncodeToString(rawHasher.Sum(nil))
		if !strings.EqualFold(gotRaw, expectedRawSHA) {
			cleanup()
			return 0, fmt.Errorf("%w: decompressed sha256 %s != expected %s", errCorruptObject, gotRaw, expectedRawSHA)
		}
	}
	if mode == 0 {
		mode = 0o644
	}
	if err := tmp.Chmod(mode & 0o755); err != nil {
		cleanup()
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}
	return n, nil
}

// packDirectoryZstd creates a deterministic zstd-compressed (level 3) tar archive
// of srcDir and returns its SHA-256 hex digest, compressed byte size, and file count.
func packDirectoryZstd(srcDir, outPath string) (string, int64, int, error) {
	info, err := os.Stat(srcDir)
	if err != nil {
		return "", 0, 0, err
	}
	if !info.IsDir() {
		return "", 0, 0, fmt.Errorf("%w: source dir %s is not a directory", errInvalid, srcDir)
	}
	type fileItem struct {
		abs  string
		rel  string
		mode int64
		size int64
	}
	var items []fileItem
	err = filepath.WalkDir(srcDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		name := d.Name()
		if d.IsDir() {
			if name == "tmp" || name == ".tmp" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		if strings.HasSuffix(name, ".lock") || strings.HasPrefix(name, ".tmp") {
			return nil
		}
		st, statErr := d.Info()
		if statErr != nil {
			return nil
		}
		rel, relErr := filepath.Rel(srcDir, path)
		if relErr != nil {
			return relErr
		}
		items = append(items, fileItem{
			abs:  path,
			rel:  filepath.ToSlash(rel),
			mode: int64(st.Mode().Perm()),
			size: st.Size(),
		})
		return nil
	})
	if err != nil {
		return "", 0, 0, err
	}
	sort.Slice(items, func(i, j int) bool { return items[i].rel < items[j].rel })

	outFile, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, 0, err
	}
	cleanupOut := func() {
		_ = outFile.Close()
		_ = os.Remove(outPath)
	}
	hasher := sha256.New()
	cw := &countingWriter{}
	zw, err := zstd.NewWriter(io.MultiWriter(outFile, hasher, cw),
		zstd.WithEncoderLevel(defaultZstdEncoderLevel),
		zstd.WithEncoderConcurrency(1),
	)
	if err != nil {
		cleanupOut()
		return "", 0, 0, err
	}
	tw := tar.NewWriter(zw)
	for _, it := range items {
		hdr := &tar.Header{
			Name:    it.rel,
			Mode:    it.mode,
			Size:    it.size,
			ModTime: time.Unix(0, 0).UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = zw.Close()
			cleanupOut()
			return "", 0, 0, err
		}
		f, openErr := os.Open(it.abs)
		if openErr != nil {
			_ = tw.Close()
			_ = zw.Close()
			cleanupOut()
			return "", 0, 0, openErr
		}
		if _, cpErr := io.CopyN(tw, f, it.size); cpErr != nil {
			_ = f.Close()
			_ = tw.Close()
			_ = zw.Close()
			cleanupOut()
			return "", 0, 0, cpErr
		}
		_ = f.Close()
	}
	if err := tw.Close(); err != nil {
		_ = zw.Close()
		cleanupOut()
		return "", 0, 0, err
	}
	if err := zw.Close(); err != nil {
		cleanupOut()
		return "", 0, 0, err
	}
	if err := outFile.Close(); err != nil {
		_ = os.Remove(outPath)
		return "", 0, 0, err
	}
	return hex.EncodeToString(hasher.Sum(nil)), cw.n, len(items), nil
}

// openArchiveDecompressor auto-detects zstd or gzip framing on r.
func openArchiveDecompressor(r io.Reader) (io.Reader, func() error, error) {
	br := bufio.NewReader(r)
	peek, err := br.Peek(4)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, fmt.Errorf("%w: peek archive header: %v", errCorruptObject, err)
	}
	if isZstdCompressed(peek) {
		zr, err := zstd.NewReader(br, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(maxZstdDecoderWindow))
		if err != nil {
			return nil, nil, fmt.Errorf("%w: invalid zstd archive: %v", errCorruptObject, err)
		}
		return zr, func() error { zr.Close(); return nil }, nil
	}
	if isGzipCompressed(peek) {
		gr, err := gzip.NewReader(br)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: invalid gzip archive: %v", errCorruptObject, err)
		}
		return gr, gr.Close, nil
	}
	return nil, nil, fmt.Errorf("%w: unrecognized archive compression header", errCorruptObject)
}

// CompressFileZstd compresses srcPath into dstPath using zstd level 3 and
// returns (compressedSHA256, compressedBytes, rawSHA256, rawBytes, err).
func CompressFileZstd(srcPath, dstPath string) (string, int64, string, int64, error) {
	return compressFileZstd(srcPath, dstPath)
}

// DecompressFileZstd atomically zstd-decompresses srcPath into dstPath and
// optionally verifies the decompressed SHA-256 against expectedRawSHA.
func DecompressFileZstd(srcPath, dstPath, expectedRawSHA string, mode os.FileMode) (int64, error) {
	return decompressFileZstdVerified(srcPath, dstPath, expectedRawSHA, mode)
}
