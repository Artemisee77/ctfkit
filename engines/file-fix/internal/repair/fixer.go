package repair

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	pngSig  = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'}
	pngIEND = []byte{0x00, 0x00, 0x00, 0x00, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82}
	elfSig  = []byte{0x7F, 'E', 'L', 'F'}
	zipSig  = []byte{'P', 'K', 0x03, 0x04}
)

// ProcessFile inspects a binary/media file and optionally writes a repaired copy.
func ProcessFile(version, inputPath, outPath string, doRepair bool) (*FixReport, error) {
	start := time.Now().UTC()
	orig, err := os.ReadFile(inputPath)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", inputPath, err)
	}

	origSum := sha256.Sum256(orig)
	mode := "inspect"
	if doRepair {
		mode = "repair"
	}

	rep := &FixReport{
		Tool:           "file-fix",
		Version:        version,
		Mode:           mode,
		StartedAt:      start,
		InputPath:      inputPath,
		OriginalSize:   len(orig),
		OriginalSHA256: hex.EncodeToString(origSum[:]),
		Issues:         []string{},
		Actions:        []string{},
	}

	buf := make([]byte, len(orig))
	copy(buf, orig)

	format := detectTrueFormat(buf, inputPath)
	rep.DetectedFormat = format

	var fixed []byte
	switch format {
	case "png":
		fixed = repairPNG(buf, rep)
	case "jpeg":
		fixed = repairJPEG(buf, rep)
	case "zip":
		fixed = repairZIP(buf, rep)
	case "pdf":
		fixed = repairPDF(buf, rep)
	case "gif":
		fixed = repairGIF(buf, rep)
	case "elf":
		fixed = repairELF(buf, rep)
	default:
		rep.Status = StatusUnrecoverable
		rep.Issues = append(rep.Issues, "Could not recognize internal structure for PNG, JPEG, ZIP, PDF, GIF, or ELF")
		rep.DurationMs = time.Since(start).Milliseconds()
		return rep, nil
	}

	modified := !bytes.Equal(orig, fixed)
	if len(rep.Issues) == 0 && !modified {
		rep.Status = StatusHealthy
		rep.Notes = append(rep.Notes, "File header and structure appear valid")
		rep.DurationMs = time.Since(start).Milliseconds()
		return rep, nil
	}

	if !doRepair {
		rep.Status = StatusCorrupted
		rep.DurationMs = time.Since(start).Milliseconds()
		return rep, nil
	}

	if !modified {
		rep.Status = StatusUnrecoverable
		rep.DurationMs = time.Since(start).Milliseconds()
		return rep, nil
	}

	if strings.TrimSpace(outPath) == "" {
		outPath = defaultFixedPath(inputPath, format)
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return nil, fmt.Errorf("mkdir for %q: %w", outPath, err)
	}
	if err := os.WriteFile(outPath, fixed, 0o644); err != nil {
		return nil, fmt.Errorf("write %q: %w", outPath, err)
	}

	newSum := sha256.Sum256(fixed)
	rep.Status = StatusRepaired
	rep.OutputPath = outPath
	rep.RepairedSize = len(fixed)
	rep.RepairedSHA256 = hex.EncodeToString(newSum[:])
	rep.DurationMs = time.Since(start).Milliseconds()
	return rep, nil
}

func defaultFixedPath(inPath, format string) string {
	dir := filepath.Dir(inPath)
	base := filepath.Base(inPath)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if ext == "" && format != "unknown" {
		ext = "." + format
	}
	return filepath.Join(dir, stem+"_fixed"+ext)
}

func detectTrueFormat(data []byte, path string) string {
	// 1. PNG: valid signature OR "IHDR" at bytes [12:16] OR contains both IHDR and IDAT
	if len(data) >= 16 && (bytes.Equal(data[:8], pngSig) || bytes.Equal(data[12:16], []byte("IHDR"))) {
		return "png"
	}
	if bytes.Contains(data, []byte("IHDR")) && bytes.Contains(data, []byte("IDAT")) {
		return "png"
	}

	// 2. JPEG: valid FF D8 FF OR JFIF / Exif header at offset 6 OR quantization+huffman markers
	if len(data) >= 12 {
		if data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF {
			return "jpeg"
		}
		if bytes.Equal(data[6:10], []byte("JFIF")) || bytes.Equal(data[6:10], []byte("Exif")) {
			return "jpeg"
		}
		if bytes.Contains(data, []byte{0xFF, 0xDB}) && (bytes.Contains(data, []byte{0xFF, 0xC0}) || bytes.Contains(data, []byte{0xFF, 0xC2})) {
			return "jpeg"
		}
	}

	// 3. ZIP: valid PK\x03\x04 OR contains Central Directory PK\x01\x02 + EOCD PK\x05\x06
	if len(data) >= 22 {
		if bytes.Equal(data[:4], zipSig) {
			return "zip"
		}
		if bytes.Contains(data, []byte{'P', 'K', 0x01, 0x02}) && bytes.Contains(data, []byte{'P', 'K', 0x05, 0x06}) {
			return "zip"
		}
	}

	// 4. PDF: valid %PDF- OR contains /Root / endobj / %%EOF
	if len(data) >= 16 {
		if bytes.Equal(data[:5], []byte("%PDF-")) {
			return "pdf"
		}
		if bytes.Contains(data, []byte("endobj")) && (bytes.Contains(data, []byte("/Type")) || bytes.Contains(data, []byte("xref"))) {
			return "pdf"
		}
	}

	// 5. GIF: GIF87a / GIF89a OR partial "89a"/"87a" at [3:6]
	if len(data) >= 10 {
		if bytes.Equal(data[:6], []byte("GIF89a")) || bytes.Equal(data[:6], []byte("GIF87a")) {
			return "gif"
		}
		if bytes.Equal(data[3:6], []byte("89a")) || bytes.Equal(data[3:6], []byte("87a")) {
			return "gif"
		}
	}

	// 6. ELF: \x7FELF OR bytes[1:4] == "ELF" OR valid e_ident class/endian + ".shstrtab"
	if len(data) >= 64 {
		if bytes.Equal(data[:4], elfSig) {
			return "elf"
		}
		if bytes.Equal(data[1:4], []byte("ELF")) {
			return "elf"
		}
		if (data[4] == 1 || data[4] == 2) && (data[5] == 1 || data[5] == 2) && data[6] == 1 && bytes.Contains(data, []byte(".shstrtab")) {
			return "elf"
		}
	}

	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(path)), ".")
	switch ext {
	case "jpg":
		return "jpeg"
	case "png", "jpeg", "zip", "pdf", "gif", "elf":
		return ext
	}
	return "unknown"
}

// --- PNG Repair (Magic + IHDR Dimension CRC Recovery + Chunk CRCs + IEND) ---

func repairPNG(data []byte, rep *FixReport) []byte {
	// Align if IHDR is shifted (e.g. missing/shortened magic bytes)
	ihdrIdx := bytes.Index(data, []byte("IHDR"))
	if ihdrIdx >= 0 && ihdrIdx != 12 && ihdrIdx <= 32 && ihdrIdx >= 4 {
		// Standard PNG has 8-byte sig + 4-byte length (0x0000000D) before "IHDR"
		lenStart := ihdrIdx - 4
		rep.Issues = append(rep.Issues, fmt.Sprintf("PNG header misaligned (IHDR at offset %d instead of 12)", ihdrIdx))
		rebuilt := make([]byte, 0, len(data)+12)
		rebuilt = append(rebuilt, pngSig...)
		rebuilt = append(rebuilt, data[lenStart:]...)
		data = rebuilt
		rep.Actions = append(rep.Actions, "Realigned PNG 8-byte signature before IHDR chunk")
	} else if len(data) >= 8 && !bytes.Equal(data[:8], pngSig) {
		rep.Issues = append(rep.Issues, fmt.Sprintf("Corrupted 8-byte PNG signature (%x)", data[:8]))
		copy(data[:8], pngSig)
		rep.Actions = append(rep.Actions, "Restored standard 8-byte PNG signature (89 50 4E 47 0D 0A 1A 0A)")
	}

	// Walk chunks starting at offset 8
	pos := 8
	sawIEND := false
	for pos+12 <= len(data) {
		cLen := int(binary.BigEndian.Uint32(data[pos : pos+4]))
		cType := string(data[pos+4 : pos+8])
		dataStart := pos + 8
		dataEnd := dataStart + cLen
		if cLen < 0 || dataEnd+4 > len(data) {
			break
		}

		storedCRC := binary.BigEndian.Uint32(data[dataEnd : dataEnd+4])
		calcCRC := crc32.ChecksumIEEE(data[pos+4 : dataEnd])

		if cType == "IHDR" && cLen == 13 {
			origW := binary.BigEndian.Uint32(data[dataStart : dataStart+4])
			origH := binary.BigEndian.Uint32(data[dataStart+4 : dataStart+8])

			if origW == 0 || origH == 0 || storedCRC != calcCRC {
				if origW == 0 || origH == 0 {
					rep.Issues = append(rep.Issues, fmt.Sprintf("Invalid PNG IHDR dimensions (%dx%d)", origW, origH))
				} else {
					rep.Issues = append(rep.Issues, fmt.Sprintf("IHDR CRC32 mismatch (stored=0x%08x, computed=0x%08x) — checking tampered dimensions", storedCRC, calcCRC))
				}

				if w, h, ok := recoverPNGDimensionsByCRC(data[pos+4:dataEnd], storedCRC, origW, origH); ok {
					binary.BigEndian.PutUint32(data[dataStart:dataStart+4], w)
					binary.BigEndian.PutUint32(data[dataStart+4:dataStart+8], h)
					rep.Actions = append(rep.Actions, fmt.Sprintf("Recovered true PNG dimensions %dx%d via IHDR CRC32 match", w, h))
				} else if origW > 0 && origH > 0 {
					binary.BigEndian.PutUint32(data[dataEnd:dataEnd+4], calcCRC)
					rep.Actions = append(rep.Actions, fmt.Sprintf("Updated IHDR CRC32 to 0x%08x", calcCRC))
				}
			}
		} else if storedCRC != calcCRC {
			rep.Issues = append(rep.Issues, fmt.Sprintf("Chunk %s CRC32 mismatch (stored=0x%08x, computed=0x%08x)", cType, storedCRC, calcCRC))
			binary.BigEndian.PutUint32(data[dataEnd:dataEnd+4], calcCRC)
			rep.Actions = append(rep.Actions, fmt.Sprintf("Recomputed CRC32 for chunk %s -> 0x%08x", cType, calcCRC))
		}

		pos = dataEnd + 4
		if cType == "IEND" {
			sawIEND = true
			if pos < len(data) {
				rep.TrailingBytes = len(data) - pos
				rep.Notes = append(rep.Notes, fmt.Sprintf("Detected %d trailing bytes appended after IEND (possible hidden CTF data!)", rep.TrailingBytes))
			}
			break
		}
	}

	if !sawIEND {
		rep.Issues = append(rep.Issues, "Missing PNG IEND trailer chunk")
		data = append(data, pngIEND...)
		rep.Actions = append(rep.Actions, "Appended valid PNG IEND trailer chunk")
	}

	return data
}

// recoverPNGDimensionsByCRC finds (width, height) in 1..4096 that satisfies storedCRC for typeAndData (17 bytes: "IHDR" + 13-byte payload).
func recoverPNGDimensionsByCRC(typeAndData []byte, targetCRC, curW, curH uint32) (uint32, uint32, bool) {
	if len(typeAndData) != 17 {
		return 0, 0, false
	}
	suffix := typeAndData[12:17] // bitDepth, colorType, compression, filter, interlace
	baseCRC := crc32.Update(0, crc32.IEEETable, []byte("IHDR"))

	check := func(w, h uint32) bool {
		var dim [8]byte
		binary.BigEndian.PutUint32(dim[0:4], w)
		binary.BigEndian.PutUint32(dim[4:8], h)
		c := crc32.Update(baseCRC, crc32.IEEETable, dim[:])
		c = crc32.Update(c, crc32.IEEETable, suffix)
		return c == targetCRC
	}

	// Fast path 1: only height was tampered/zeroed (most common in cropped PNG CTFs!)
	if curW > 0 && curW <= 8192 {
		for h := uint32(1); h <= 8192; h++ {
			if check(curW, h) {
				return curW, h, true
			}
		}
	}
	// Fast path 2: only width was tampered/zeroed
	if curH > 0 && curH <= 8192 {
		for w := uint32(1); w <= 8192; w++ {
			if check(w, curH) {
				return w, curH, true
			}
		}
	}

	// Full 2D search (1..4096 x 1..4096) across CPU workers
	const maxDim = 4096
	workers := runtime.NumCPU()
	if workers < 2 {
		workers = 2
	}

	var found atomic.Bool
	var foundW, foundH uint32
	var wg sync.WaitGroup
	rows := make(chan uint32, workers*4)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var wBuf [4]byte
			var hBuf [4]byte
			for w := range rows {
				if found.Load() {
					return
				}
				binary.BigEndian.PutUint32(wBuf[:], w)
				wCRC := crc32.Update(baseCRC, crc32.IEEETable, wBuf[:])
				for h := uint32(1); h <= maxDim; h++ {
					binary.BigEndian.PutUint32(hBuf[:], h)
					c := crc32.Update(wCRC, crc32.IEEETable, hBuf[:])
					c = crc32.Update(c, crc32.IEEETable, suffix)
					if c == targetCRC {
						if found.CompareAndSwap(false, true) {
							atomic.StoreUint32(&foundW, w)
							atomic.StoreUint32(&foundH, h)
						}
						return
					}
				}
			}
		}()
	}

	for w := uint32(1); w <= maxDim; w++ {
		if found.Load() {
			break
		}
		rows <- w
	}
	close(rows)
	wg.Wait()

	if found.Load() {
		return foundW, foundH, true
	}
	return 0, 0, false
}

// --- JPEG Repair (SOI + APP0/APP1 Marker + EOI) ---

func repairJPEG(data []byte, rep *FixReport) []byte {
	if len(data) < 4 {
		rep.Issues = append(rep.Issues, "File too short to be a valid JPEG")
		return data
	}

	if !(data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) {
		rep.Issues = append(rep.Issues, fmt.Sprintf("Corrupted JPEG SOI header (%x)", data[:4]))
		if len(data) >= 10 && bytes.Equal(data[6:10], []byte("JFIF")) {
			copy(data[:4], []byte{0xFF, 0xD8, 0xFF, 0xE0})
			rep.Actions = append(rep.Actions, "Restored JPEG SOI + APP0 (FF D8 FF E0) before JFIF header")
		} else if len(data) >= 10 && bytes.Equal(data[6:10], []byte("Exif")) {
			copy(data[:4], []byte{0xFF, 0xD8, 0xFF, 0xE1})
			rep.Actions = append(rep.Actions, "Restored JPEG SOI + APP1 (FF D8 FF E1) before Exif header")
		} else if data[2] == 0xFF {
			data[0] = 0xFF
			data[1] = 0xD8
			rep.Actions = append(rep.Actions, "Restored JPEG SOI marker (FF D8)")
		} else {
			data[0] = 0xFF
			data[1] = 0xD8
			data[2] = 0xFF
			rep.Actions = append(rep.Actions, "Restored JPEG SOI prefix (FF D8 FF)")
		}
	}

	eoiIdx := bytes.LastIndex(data, []byte{0xFF, 0xD9})
	if eoiIdx < 0 {
		rep.Issues = append(rep.Issues, "Missing JPEG EOI trailer (FF D9)")
		data = append(data, 0xFF, 0xD9)
		rep.Actions = append(rep.Actions, "Appended JPEG EOI marker (FF D9)")
	} else if eoiIdx+2 < len(data) {
		rep.TrailingBytes = len(data) - (eoiIdx + 2)
		rep.Notes = append(rep.Notes, fmt.Sprintf("Detected %d trailing bytes after JPEG EOI (FF D9) — check for appended archive/flag", rep.TrailingBytes))
	}

	return data
}

// --- ZIP / PDF / GIF / ELF Header Repairs ---

func repairZIP(data []byte, rep *FixReport) []byte {
	if len(data) >= 4 && !bytes.Equal(data[:4], zipSig) {
		rep.Issues = append(rep.Issues, fmt.Sprintf("Corrupted ZIP local file header signature (%x)", data[:4]))
		copy(data[:4], zipSig)
		rep.Actions = append(rep.Actions, "Restored ZIP magic signature (50 4B 03 04)")
	}
	return data
}

func repairPDF(data []byte, rep *FixReport) []byte {
	if len(data) >= 8 && !bytes.Equal(data[:5], []byte("%PDF-")) {
		rep.Issues = append(rep.Issues, fmt.Sprintf("Corrupted PDF header (%x)", data[:5]))
		if data[5] == '1' && data[6] == '.' {
			copy(data[:5], []byte("%PDF-"))
			rep.Actions = append(rep.Actions, "Restored %PDF- magic prefix")
		} else {
			copy(data[:8], []byte("%PDF-1.7"))
			rep.Actions = append(rep.Actions, "Restored %PDF-1.7 magic header")
		}
	}
	if !bytes.Contains(data, []byte("%%EOF")) {
		rep.Issues = append(rep.Issues, "Missing PDF %%EOF trailer")
		data = append(data, []byte("\n%%EOF\n")...)
		rep.Actions = append(rep.Actions, "Appended PDF %%EOF trailer")
	}
	return data
}

func repairGIF(data []byte, rep *FixReport) []byte {
	if len(data) >= 6 && !bytes.Equal(data[:3], []byte("GIF")) {
		rep.Issues = append(rep.Issues, fmt.Sprintf("Corrupted GIF signature (%x)", data[:6]))
		copy(data[:3], []byte("GIF"))
		rep.Actions = append(rep.Actions, fmt.Sprintf("Restored GIF signature (%s)", string(data[:6])))
	}
	if len(data) > 0 && data[len(data)-1] != 0x3B {
		rep.Issues = append(rep.Issues, "Missing GIF trailer byte (0x3B)")
		data = append(data, 0x3B)
		rep.Actions = append(rep.Actions, "Appended GIF trailer byte (0x3B)")
	}
	return data
}

func repairELF(data []byte, rep *FixReport) []byte {
	if len(data) >= 4 && !bytes.Equal(data[:4], elfSig) {
		rep.Issues = append(rep.Issues, fmt.Sprintf("Corrupted ELF magic bytes (%x)", data[:4]))
		copy(data[:4], elfSig)
		rep.Actions = append(rep.Actions, "Restored ELF magic bytes (7F 45 4C 46)")
	}
	return data
}
