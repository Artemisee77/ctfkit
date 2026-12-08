package stego

import (
	"archive/zip"
	"bytes"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildPNGWithLSBMessageAndEmbeddedZIP(t *testing.T, msg string) []byte {
	t.Helper()

	img := image.NewRGBA(image.Rect(0, 0, 64, 16))
	// Fill base pixels with even values so LSB starts at 0
	for y := 0; y < 16; y++ {
		for x := 0; x < 64; x++ {
			img.SetRGBA(x, y, color.RGBA{R: 120, G: 140, B: 160, A: 255})
		}
	}

	// Encode msg + null terminator into RGB LSB
	payload := append([]byte(msg), 0x00)
	bits := make([]uint8, 0, len(payload)*8)
	for _, b := range payload {
		for i := 7; i >= 0; i-- {
			bits = append(bits, (b>>uint(i))&1)
		}
	}

	bi := 0
	for y := 0; y < 16 && bi < len(bits); y++ {
		for x := 0; x < 64 && bi < len(bits); x++ {
			c := img.RGBAAt(x, y)
			if bi < len(bits) {
				c.R = (c.R & 0xFE) | bits[bi]
				bi++
			}
			if bi < len(bits) {
				c.G = (c.G & 0xFE) | bits[bi]
				bi++
			}
			if bi < len(bits) {
				c.B = (c.B & 0xFE) | bits[bi]
				bi++
			}
			img.SetRGBA(x, y, c)
		}
	}

	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, img); err != nil {
		t.Fatal(err)
	}

	// Create a real mini ZIP archive to append after IEND
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	fw, err := zw.Create("secret.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte("hidden inside carved zip"))
	_ = zw.Close()

	return append(pngBuf.Bytes(), zipBuf.Bytes()...)
}

func TestScanFileLSBAndEmbeddedZIPCarving(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "chall.png")
	data := buildPNGWithLSBMessageAndEmbeddedZIP(t, "CTF{lsb_pixel_secret_2026}")
	if err := os.WriteFile(inPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ScanFile("0.1.0", inPath, Options{Extract: true})
	if err != nil {
		t.Fatalf("ScanFile failed: %v", err)
	}
	if rep.TrailingBytes == 0 {
		t.Errorf("expected trailing bytes after IEND, got 0")
	}
	if rep.CarvedCount < 1 {
		t.Errorf("expected at least 1 carved ZIP file, got %d", rep.CarvedCount)
	}
	if rep.LSBHits < 1 {
		t.Errorf("expected LSB hit, got 0")
	}

	foundFlag := false
	for _, fm := range rep.FlagMatches {
		if fm.Match == "CTF{lsb_pixel_secret_2026}" {
			foundFlag = true
		}
	}
	if !foundFlag {
		t.Errorf("expected flag match CTF{lsb_pixel_secret_2026}, got %+v", rep.FlagMatches)
	}

	// Verify carved ZIP file exists on disk and is readable
	foundZip := false
	for _, f := range rep.Findings {
		if f.Technique == "file_carving" && f.Format == "ZIP" && strings.HasSuffix(f.ExtractedPath, ".zip") {
			if _, err := os.Stat(f.ExtractedPath); err == nil {
				foundZip = true
			}
		}
	}
	if !foundZip {
		t.Errorf("expected extracted carved .zip file on disk; findings=%+v", rep.Findings)
	}
}
