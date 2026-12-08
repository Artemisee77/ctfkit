package stego

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	pngSig             = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'}
	pngIEND            = []byte{0x00, 0x00, 0x00, 0x00, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82}
	defaultFlagPattern = regexp.MustCompile(`(?i)\b(?:CTF|FLAG|HTB|THM|PICOCTF)\{[^}\r\n]{2,128}\}`)
	printableRunRe     = regexp.MustCompile(`[ -~]{6,256}`)
)

// Options configures a stego-kit scan.
type Options struct {
	Extract     bool
	OutDir      string
	FlagPattern string
}

// ScanFile runs trailing-data detection, embedded file carving, and PNG/BMP LSB extraction.
func ScanFile(version, inputPath string, opts Options) (*StegoReport, error) {
	start := time.Now().UTC()
	data, err := os.ReadFile(inputPath)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", inputPath, err)
	}

	flagRe := defaultFlagPattern
	if strings.TrimSpace(opts.FlagPattern) != "" {
		compiled, err := regexp.Compile(opts.FlagPattern)
		if err != nil {
			return nil, fmt.Errorf("invalid flag regex %q: %w", opts.FlagPattern, err)
		}
		flagRe = compiled
	}

	sum := sha256.Sum256(data)
	fmtName := detectFormat(data, inputPath)

	rep := &StegoReport{
		Tool:      "stego-kit",
		Version:   version,
		StartedAt: start,
		InputPath: inputPath,
		Format:    fmtName,
		FileSize:  len(data),
		SHA256:    hex.EncodeToString(sum[:]),
		Findings:  []Finding{},
	}

	outDir := opts.OutDir
	if opts.Extract && strings.TrimSpace(outDir) == "" {
		dir := filepath.Dir(inputPath)
		base := filepath.Base(inputPath)
		stem := strings.TrimSuffix(base, filepath.Ext(base))
		outDir = filepath.Join(dir, stem+"_carved")
	}

	seenFlags := map[string]bool{}
	recordFlags := func(text, technique, loc string) {
		for _, m := range flagRe.FindAllString(text, -1) {
			key := m + "|" + technique + "|" + loc
			if !seenFlags[key] {
				seenFlags[key] = true
				rep.FlagMatches = append(rep.FlagMatches, FlagMatch{
					Match:     m,
					Technique: technique,
					Location:  loc,
				})
			}
		}
	}

	// 1. Trailing Data after PNG IEND or JPEG EOI
	if trailOff, trailBytes := detectTrailingData(data, fmtName); len(trailBytes) > 0 {
		rep.TrailingBytes = len(trailBytes)
		f := Finding{
			Technique: "trailing_eof",
			Location:  fmt.Sprintf("offset %d", trailOff),
			SizeBytes: len(trailBytes),
			Preview:   previewBytes(trailBytes, 120),
		}
		tSum := sha256.Sum256(trailBytes)
		f.SHA256 = hex.EncodeToString(tSum[:])
		if opts.Extract {
			if saved, err := writeCarved(outDir, fmt.Sprintf("trailing_offset_%d.bin", trailOff), trailBytes); err == nil {
				f.ExtractedPath = saved
			}
		}
		rep.Findings = append(rep.Findings, f)
		recordFlags(string(trailBytes), "trailing_eof", f.Location)
	}

	// 2. Embedded File Carving (offset > 0)
	carved := carveEmbeddedFiles(data, opts.Extract, outDir)
	rep.CarvedCount = len(carved)
	for _, cf := range carved {
		rep.Findings = append(rep.Findings, cf)
	}

	// 3. LSB Extraction for PNG and uncompressed 24/32-bit BMP
	if fmtName == "png" || fmtName == "bmp" {
		lsbFindings := extractLSB(data, fmtName, flagRe)
		rep.LSBHits = len(lsbFindings)
		for _, lf := range lsbFindings {
			rep.Findings = append(rep.Findings, lf)
			recordFlags(lf.Preview, "lsb_extract", lf.Location)
		}
	}

	rep.DurationMs = time.Since(start).Milliseconds()
	return rep, nil
}

func detectFormat(data []byte, path string) string {
	switch {
	case len(data) >= 8 && bytes.Equal(data[:8], pngSig):
		return "png"
	case len(data) >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF:
		return "jpeg"
	case len(data) >= 2 && data[0] == 'B' && data[1] == 'M':
		return "bmp"
	case len(data) >= 6 && (bytes.Equal(data[:6], []byte("GIF89a")) || bytes.Equal(data[:6], []byte("GIF87a"))):
		return "gif"
	case len(data) >= 5 && bytes.Equal(data[:5], []byte("%PDF-")):
		return "pdf"
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{'P', 'K', 0x03, 0x04}):
		return "zip"
	}
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(path)), ".")
	if ext != "" {
		return ext
	}
	return "binary"
}

func detectTrailingData(data []byte, fmtName string) (int, []byte) {
	switch fmtName {
	case "png":
		if idx := bytes.Index(data, pngIEND); idx >= 0 {
			end := idx + len(pngIEND)
			if end < len(data) {
				return end, data[end:]
			}
		}
	case "jpeg":
		if idx := bytes.LastIndex(data, []byte{0xFF, 0xD9}); idx >= 0 {
			end := idx + 2
			if end < len(data) {
				return end, data[end:]
			}
		}
	}
	return 0, nil
}

type carverSig struct {
	name string
	ext  string
	hdr  []byte
}

var embeddedSigs = []carverSig{
	{name: "ZIP", ext: "zip", hdr: []byte{'P', 'K', 0x03, 0x04}},
	{name: "PNG", ext: "png", hdr: pngSig},
	{name: "JPEG", ext: "jpg", hdr: []byte{0xFF, 0xD8, 0xFF}},
	{name: "PDF", ext: "pdf", hdr: []byte("%PDF-")},
	{name: "GIF", ext: "gif", hdr: []byte("GIF89a")},
	{name: "GZIP", ext: "gz", hdr: []byte{0x1F, 0x8B, 0x08}},
}

func carveEmbeddedFiles(data []byte, extract bool, outDir string) []Finding {
	if len(data) < 16 {
		return nil
	}

	var findings []Finding
	seenOffset := map[int]bool{}
	carveIdx := 0

	for _, sig := range embeddedSigs {
		searchFrom := 1 // skip offset 0 (the outer host file itself)
		for searchFrom < len(data) {
			rel := bytes.Index(data[searchFrom:], sig.hdr)
			if rel < 0 {
				break
			}
			off := searchFrom + rel
			searchFrom = off + len(sig.hdr)

			if seenOffset[off] {
				continue
			}

			slice := sliceEmbeddedPayload(data, off, sig.ext)
			if len(slice) < 16 {
				continue
			}
			seenOffset[off] = true
			carveIdx++

			sum := sha256.Sum256(slice)
			f := Finding{
				Technique: "file_carving",
				Location:  fmt.Sprintf("offset %d", off),
				Format:    sig.name,
				SizeBytes: len(slice),
				Preview:   fmt.Sprintf("Embedded %s (%d bytes)", sig.name, len(slice)),
				SHA256:    hex.EncodeToString(sum[:]),
			}
			if extract {
				name := fmt.Sprintf("carved_%02d_offset_%d.%s", carveIdx, off, sig.ext)
				if saved, err := writeCarved(outDir, name, slice); err == nil {
					f.ExtractedPath = saved
					f.Preview = fmt.Sprintf("Embedded %s (%d bytes) -> %s", sig.name, len(slice), saved)
				}
			}
			findings = append(findings, f)
			if carveIdx >= 20 {
				return findings
			}
		}
	}
	return findings
}

func sliceEmbeddedPayload(data []byte, off int, ext string) []byte {
	rest := data[off:]
	switch ext {
	case "png":
		if idx := bytes.Index(rest, pngIEND); idx >= 0 {
			return rest[:idx+len(pngIEND)]
		}
	case "jpg":
		if idx := bytes.Index(rest[3:], []byte{0xFF, 0xD9}); idx >= 0 {
			return rest[:3+idx+2]
		}
	case "pdf":
		if idx := bytes.Index(rest, []byte("%%EOF")); idx >= 0 {
			return rest[:idx+5]
		}
	case "zip":
		if eocd := bytes.Index(rest, []byte{'P', 'K', 0x05, 0x06}); eocd >= 0 && eocd+22 <= len(rest) {
			commentLen := int(binary.LittleEndian.Uint16(rest[eocd+20 : eocd+22]))
			end := eocd + 22 + commentLen
			if end <= len(rest) {
				return rest[:end]
			}
		}
		// Require EOCD for ZIP to avoid false positives on random compressed bytes
		return nil
	}
	return rest
}

// --- LSB Bit-Plane Extraction (PNG & 24/32-bit BMP) ---

func extractLSB(data []byte, fmtName string, flagRe *regexp.Regexp) []Finding {
	var pixels [][3]uint8

	if fmtName == "png" {
		img, _, err := image.Decode(bytes.NewReader(data))
		if err != nil {
			return nil
		}
		b := img.Bounds()
		maxPixels := 16384 // first 16k pixels => 48 KB RGB bits (6 KB payload)
		for y := b.Min.Y; y < b.Max.Y && len(pixels) < maxPixels; y++ {
			for x := b.Min.X; x < b.Max.X && len(pixels) < maxPixels; x++ {
				r, g, bl, _ := img.At(x, y).RGBA()
				pixels = append(pixels, [3]uint8{uint8(r >> 8), uint8(g >> 8), uint8(bl >> 8)})
			}
		}
	} else if fmtName == "bmp" {
		pixels = decodeUncompressedBMP(data, 16384)
	}

	if len(pixels) == 0 {
		return nil
	}

	channels := []struct {
		name string
		bits []byte
	}{
		{"RGB (LSB)", packBitsRGB(pixels)},
		{"R (LSB)", packBitsSingle(pixels, 0)},
		{"G (LSB)", packBitsSingle(pixels, 1)},
		{"B (LSB)", packBitsSingle(pixels, 2)},
	}

	var findings []Finding
	seenPreview := map[string]bool{}

	for _, ch := range channels {
		// Prefer null-terminated readable prefix if present, else scan printable runs
		candidate := extractReadablePrefix(ch.bits)
		if candidate == "" {
			if m := flagRe.FindString(string(ch.bits)); m != "" {
				candidate = m
			} else if runs := printableRunRe.FindAllString(string(ch.bits), 3); len(runs) > 0 {
				// Only report non-trivial printable runs (>= 10 chars) to reduce random noise
				for _, r := range runs {
					if len(r) >= 10 && looksLikeMeaningfulASCII(r) {
						candidate = r
						break
					}
				}
			}
		}

		if candidate != "" && !seenPreview[candidate] {
			seenPreview[candidate] = true
			findings = append(findings, Finding{
				Technique: "lsb_extract",
				Location:  ch.name,
				SizeBytes: len(candidate),
				Preview:   truncate(candidate, 140),
			})
		}
	}

	return findings
}

func packBitsRGB(pixels [][3]uint8) []byte {
	out := make([]byte, 0, (len(pixels)*3)/8+1)
	var cur byte
	bitIdx := 0
	for _, px := range pixels {
		for c := 0; c < 3; c++ {
			cur = (cur << 1) | (px[c] & 1)
			bitIdx++
			if bitIdx == 8 {
				out = append(out, cur)
				cur = 0
				bitIdx = 0
			}
		}
	}
	return out
}

func packBitsSingle(pixels [][3]uint8, ch int) []byte {
	out := make([]byte, 0, len(pixels)/8+1)
	var cur byte
	bitIdx := 0
	for _, px := range pixels {
		cur = (cur << 1) | (px[ch] & 1)
		bitIdx++
		if bitIdx == 8 {
			out = append(out, cur)
			cur = 0
			bitIdx = 0
		}
	}
	return out
}

func extractReadablePrefix(raw []byte) string {
	end := 0
	for end < len(raw) && end < 512 {
		b := raw[end]
		if b == 0 {
			break
		}
		if (b >= 32 && b <= 126) || b == '\n' || b == '\r' || b == '\t' {
			end++
		} else {
			return ""
		}
	}
	if end >= 6 {
		s := strings.TrimSpace(string(raw[:end]))
		if len(s) >= 6 && looksLikeMeaningfulASCII(s) {
			return s
		}
	}
	return ""
}

func looksLikeMeaningfulASCII(s string) bool {
	letters := 0
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			letters++
		}
	}
	return letters*2 >= len(s)
}

func decodeUncompressedBMP(data []byte, maxPixels int) [][3]uint8 {
	if len(data) < 54 {
		return nil
	}
	pixOff := int(binary.LittleEndian.Uint32(data[10:14]))
	width := int(int32(binary.LittleEndian.Uint32(data[18:22])))
	height := int(int32(binary.LittleEndian.Uint32(data[22:26])))
	bpp := int(binary.LittleEndian.Uint16(data[28:30]))
	comp := binary.LittleEndian.Uint32(data[30:34])
	if comp != 0 || (bpp != 24 && bpp != 32) || width <= 0 || height == 0 || pixOff >= len(data) {
		return nil
	}
	if height < 0 {
		height = -height
	}
	bytesPerPx := bpp / 8
	rowStride := ((width*bytesPerPx + 3) / 4) * 4
	var pixels [][3]uint8
	for y := 0; y < height && len(pixels) < maxPixels; y++ {
		rowStart := pixOff + y*rowStride
		if rowStart+width*bytesPerPx > len(data) {
			break
		}
		for x := 0; x < width && len(pixels) < maxPixels; x++ {
			off := rowStart + x*bytesPerPx
			// BMP stores BGR(A)
			pixels = append(pixels, [3]uint8{data[off+2], data[off+1], data[off]})
		}
	}
	return pixels
}

func writeCarved(outDir, filename string, payload []byte) (string, error) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", err
	}
	full := filepath.Join(outDir, filename)
	if err := os.WriteFile(full, payload, 0o644); err != nil {
		return "", err
	}
	return full, nil
}

func previewBytes(b []byte, maxLen int) string {
	var sb strings.Builder
	for _, c := range b {
		if sb.Len() >= maxLen {
			sb.WriteString("...")
			break
		}
		if c >= 32 && c <= 126 {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}
