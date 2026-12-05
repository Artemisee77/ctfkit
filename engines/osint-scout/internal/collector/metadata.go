package collector

import (
	"bytes"
	"compress/zlib"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/Artemisee77/ctfkit/engines/osint-scout/internal/model"
)

var (
	pdfKeyRe = map[string]*regexp.Regexp{
		"title":         regexp.MustCompile(`/Title\s*(?:\(([^)]{1,512})\)|<([0-9a-fA-F]{2,1024})>)`),
		"author":        regexp.MustCompile(`/Author\s*(?:\(([^)]{1,512})\)|<([0-9a-fA-F]{2,1024})>)`),
		"creator":       regexp.MustCompile(`/Creator\s*(?:\(([^)]{1,512})\)|<([0-9a-fA-F]{2,1024})>)`),
		"producer":      regexp.MustCompile(`/Producer\s*(?:\(([^)]{1,512})\)|<([0-9a-fA-F]{2,1024})>)`),
		"subject":       regexp.MustCompile(`/Subject\s*(?:\(([^)]{1,512})\)|<([0-9a-fA-F]{2,1024})>)`),
		"creation_date": regexp.MustCompile(`/CreationDate\s*(?:\(([^)]{1,128})\)|<([0-9a-fA-F]{2,256})>)`),
		"mod_date":      regexp.MustCompile(`/ModDate\s*(?:\(([^)]{1,128})\)|<([0-9a-fA-F]{2,256})>)`),
	}
	xmpTagRe = map[string]*regexp.Regexp{
		"xmp_creator_tool": regexp.MustCompile(`(?s)<xmp:CreatorTool>([^<]{1,256})</xmp:CreatorTool>`),
		"xmp_producer":     regexp.MustCompile(`(?s)<pdf:Producer>([^<]{1,256})</pdf:Producer>`),
		"xmp_creator":      regexp.MustCompile(`(?s)<dc:creator>.*?<rdf:li[^>]*>([^<]{1,256})</rdf:li>.*?</dc:creator>`),
	}
)

// CollectMetadata inspects a single file or directory and extracts OSINT/forensic metadata.
func CollectMetadata(targetPath string, recursive bool) ([]model.Finding, []string) {
	info, err := os.Stat(targetPath)
	if err != nil {
		return nil, []string{fmt.Sprintf("stat %q: %v", targetPath, err)}
	}

	var files []string
	var errs []string

	if !info.IsDir() {
		files = append(files, targetPath)
	} else {
		walkErr := filepath.WalkDir(targetPath, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				errs = append(errs, fmt.Sprintf("walk %q: %v", p, err))
				return nil
			}
			if d.IsDir() {
				if p != targetPath && !recursive {
					return filepath.SkipDir
				}
				return nil
			}
			files = append(files, p)
			return nil
		})
		if walkErr != nil {
			errs = append(errs, walkErr.Error())
		}
	}

	findings := make([]model.Finding, 0, len(files))
	for _, f := range files {
		findings = append(findings, inspectFile(f))
	}
	return findings, errs
}

func inspectFile(path string) model.Finding {
	finding := model.Finding{
		Source:    filepath.Base(path),
		Category:  "file_metadata",
		URLOrPath: path,
		Status:    model.StatusFound,
		CheckedAt: time.Now().UTC(),
	}

	data, err := os.ReadFile(path)
	if err != nil {
		finding.Status = model.StatusError
		finding.Error = err.Error()
		return finding
	}

	md5Sum := md5.Sum(data)
	shaSum := sha256.Sum256(data)

	mimeType := "application/octet-stream"
	if len(data) > 0 {
		sniffLen := len(data)
		if sniffLen > 512 {
			sniffLen = 512
		}
		mimeType = http.DetectContentType(data[:sniffLen])
	}

	meta := map[string]any{
		"size_bytes": len(data),
		"mime_type":  mimeType,
		"md5":        hex.EncodeToString(md5Sum[:]),
		"sha256":     hex.EncodeToString(shaSum[:]),
	}

	extractedRich := false

	switch {
	case isJPEG(data):
		meta["format"] = "jpeg"
		exifMeta := parseJPEGExif(data)
		for k, v := range exifMeta {
			meta[k] = v
			extractedRich = true
		}
	case isPNG(data):
		meta["format"] = "png"
		pngMeta := parsePNGTextChunks(data)
		for k, v := range pngMeta {
			meta[k] = v
			extractedRich = true
		}
	case isPDF(data):
		meta["format"] = "pdf"
		pdfMeta := parsePDFMetadata(data)
		for k, v := range pdfMeta {
			meta[k] = v
			extractedRich = true
		}
	default:
		ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(path)), ".")
		if ext != "" {
			meta["format"] = ext
		}
	}

	if extractedRich {
		finding.Confidence = model.ConfidenceHigh
	} else {
		finding.Confidence = model.ConfidenceMedium
	}
	finding.Metadata = meta
	return finding
}

func isJPEG(b []byte) bool {
	return len(b) >= 3 && b[0] == 0xFF && b[1] == 0xD8 && b[2] == 0xFF
}

func isPNG(b []byte) bool {
	return len(b) >= 8 && bytes.Equal(b[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'})
}

func isPDF(b []byte) bool {
	return len(b) >= 5 && bytes.Equal(b[:5], []byte("%PDF-"))
}

// --- Pure-Go JPEG EXIF (TIFF IFD0 + ExifIFD + GPSInfoIFD) ---

func parseJPEGExif(data []byte) map[string]any {
	out := make(map[string]any)
	if len(data) < 4 {
		return out
	}

	pos := 2
	for pos+4 <= len(data) {
		if data[pos] != 0xFF {
			break
		}
		marker := data[pos+1]
		pos += 2
		// SOS or EOI terminates metadata headers
		if marker == 0xDA || marker == 0xD9 {
			break
		}
		if pos+2 > len(data) {
			break
		}
		segLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
		if segLen < 2 || pos+segLen > len(data) {
			break
		}
		segData := data[pos+2 : pos+segLen]
		if marker == 0xE1 && len(segData) > 6 && bytes.Equal(segData[:6], []byte("Exif\x00\x00")) {
			parseTIFF(segData[6:], out)
		} else if marker == 0xFE { // JPEG COM (comment) marker — frequent in CTF
			comment := strings.TrimSpace(string(bytes.TrimRight(segData, "\x00")))
			if comment != "" {
				out["jpeg_comment"] = comment
			}
		}
		pos += segLen
	}
	return out
}

func parseTIFF(tiff []byte, out map[string]any) {
	if len(tiff) < 8 {
		return
	}
	var bo binary.ByteOrder
	switch string(tiff[:2]) {
	case "II":
		bo = binary.LittleEndian
	case "MM":
		bo = binary.BigEndian
	default:
		return
	}
	if bo.Uint16(tiff[2:4]) != 42 {
		return
	}

	ifd0Offset := int(bo.Uint32(tiff[4:8]))
	var exifIFDOffset, gpsIFDOffset int

	readIFD(tiff, bo, ifd0Offset, func(tag, typ uint16, count uint32, valBytes []byte) {
		switch tag {
		case 0x010E:
			setNonEmpty(out, "image_description", readASCII(valBytes))
		case 0x010F:
			setNonEmpty(out, "camera_make", readASCII(valBytes))
		case 0x0110:
			setNonEmpty(out, "camera_model", readASCII(valBytes))
		case 0x0131:
			setNonEmpty(out, "software", readASCII(valBytes))
		case 0x0132:
			setNonEmpty(out, "datetime", readASCII(valBytes))
		case 0x013B:
			setNonEmpty(out, "artist", readASCII(valBytes))
		case 0x8298:
			setNonEmpty(out, "copyright", readASCII(valBytes))
		case 0x8769:
			if len(valBytes) >= 4 {
				exifIFDOffset = int(bo.Uint32(valBytes[:4]))
			}
		case 0x8825:
			if len(valBytes) >= 4 {
				gpsIFDOffset = int(bo.Uint32(valBytes[:4]))
			}
		}
	})

	if exifIFDOffset > 0 {
		readIFD(tiff, bo, exifIFDOffset, func(tag, typ uint16, count uint32, valBytes []byte) {
			switch tag {
			case 0x9003:
				setNonEmpty(out, "datetime_original", readASCII(valBytes))
			case 0x9286:
				// UserComment often starts with 8-byte charset prefix ("ASCII\0\0\0")
				s := valBytes
				if len(s) >= 8 && bytes.HasPrefix(s, []byte("ASCII\x00\x00\x00")) {
					s = s[8:]
				}
				setNonEmpty(out, "user_comment", readASCII(s))
			}
		})
	}

	if gpsIFDOffset > 0 {
		var latRef, lonRef string
		var latVals, lonVals []float64
		readIFD(tiff, bo, gpsIFDOffset, func(tag, typ uint16, count uint32, valBytes []byte) {
			switch tag {
			case 0x0001:
				latRef = readASCII(valBytes)
			case 0x0002:
				latVals = readRationals(valBytes, bo, int(count))
			case 0x0003:
				lonRef = readASCII(valBytes)
			case 0x0004:
				lonVals = readRationals(valBytes, bo, int(count))
			}
		})

		if len(latVals) == 3 && len(lonVals) == 3 {
			lat := dmsToDecimal(latVals[0], latVals[1], latVals[2], latRef)
			lon := dmsToDecimal(lonVals[0], lonVals[1], lonVals[2], lonRef)
			if !math.IsNaN(lat) && !math.IsNaN(lon) {
				out["gps_latitude"] = round6(lat)
				out["gps_longitude"] = round6(lon)
				out["gps_coords"] = fmt.Sprintf("%.6f, %.6f", lat, lon)
				out["gps_map_url"] = fmt.Sprintf("https://www.openstreetmap.org/?mlat=%.6f&mlon=%.6f#map=15/%.6f/%.6f", lat, lon, lat, lon)
			}
		}
	}
}

func readIFD(tiff []byte, bo binary.ByteOrder, offset int, fn func(tag, typ uint16, count uint32, valBytes []byte)) {
	if offset < 0 || offset+2 > len(tiff) {
		return
	}
	numEntries := int(bo.Uint16(tiff[offset : offset+2]))
	entryStart := offset + 2
	for i := 0; i < numEntries; i++ {
		ePos := entryStart + i*12
		if ePos+12 > len(tiff) {
			break
		}
		tag := bo.Uint16(tiff[ePos : ePos+2])
		typ := bo.Uint16(tiff[ePos+2 : ePos+4])
		count := bo.Uint32(tiff[ePos+4 : ePos+8])
		byteLen := int(count) * tiffTypeSize(typ)
		if byteLen <= 0 {
			continue
		}
		var valBytes []byte
		if byteLen <= 4 {
			valBytes = tiff[ePos+8 : ePos+8+byteLen]
		} else {
			valOffset := int(bo.Uint32(tiff[ePos+8 : ePos+12]))
			if valOffset < 0 || valOffset+byteLen > len(tiff) {
				continue
			}
			valBytes = tiff[valOffset : valOffset+byteLen]
		}
		fn(tag, typ, count, valBytes)
	}
}

func tiffTypeSize(typ uint16) int {
	switch typ {
	case 1, 2, 6, 7: // BYTE, ASCII, SBYTE, UNDEFINED
		return 1
	case 3, 8: // SHORT, SSHORT
		return 2
	case 4, 9, 11: // LONG, SLONG, FLOAT
		return 4
	case 5, 10, 12: // RATIONAL, SRATIONAL, DOUBLE
		return 8
	default:
		return 0
	}
}

func readASCII(b []byte) string {
	return strings.TrimSpace(string(bytes.TrimRight(b, "\x00")))
}

func readRationals(b []byte, bo binary.ByteOrder, count int) []float64 {
	var vals []float64
	for i := 0; i < count; i++ {
		off := i * 8
		if off+8 > len(b) {
			break
		}
		num := bo.Uint32(b[off : off+4])
		den := bo.Uint32(b[off+4 : off+8])
		if den == 0 {
			vals = append(vals, 0)
		} else {
			vals = append(vals, float64(num)/float64(den))
		}
	}
	return vals
}

func dmsToDecimal(d, m, s float64, ref string) float64 {
	val := d + m/60.0 + s/3600.0
	r := strings.ToUpper(strings.TrimSpace(ref))
	if r == "S" || r == "W" {
		val = -val
	}
	return val
}

func round6(v float64) float64 {
	return math.Round(v*1e6) / 1e6
}

// --- Pure-Go PNG tEXt / zTXt / iTXt Parser ---

func parsePNGTextChunks(data []byte) map[string]any {
	out := make(map[string]any)
	pos := 8 // skip PNG signature
	for pos+12 <= len(data) {
		chunkLen := int(binary.BigEndian.Uint32(data[pos : pos+4]))
		chunkType := string(data[pos+4 : pos+8])
		dataStart := pos + 8
		dataEnd := dataStart + chunkLen
		if chunkLen < 0 || dataEnd+4 > len(data) {
			break
		}
		chunkData := data[dataStart:dataEnd]

		switch chunkType {
		case "tEXt":
			if sep := bytes.IndexByte(chunkData, 0); sep > 0 {
				k := strings.ToLower(strings.TrimSpace(string(chunkData[:sep])))
				v := strings.TrimSpace(string(chunkData[sep+1:]))
				setNonEmpty(out, "png_"+k, v)
			}
		case "zTXt":
			if sep := bytes.IndexByte(chunkData, 0); sep > 0 && sep+2 < len(chunkData) {
				k := strings.ToLower(strings.TrimSpace(string(chunkData[:sep])))
				// byte at sep+1 is compression method (0 = deflate/zlib)
				if r, err := zlib.NewReader(bytes.NewReader(chunkData[sep+2:])); err == nil {
					if raw, err := io.ReadAll(io.LimitReader(r, 64*1024)); err == nil {
						setNonEmpty(out, "png_"+k, strings.TrimSpace(string(raw)))
					}
					_ = r.Close()
				}
			}
		case "iTXt":
			if sep := bytes.IndexByte(chunkData, 0); sep > 0 && sep+3 < len(chunkData) {
				k := strings.ToLower(strings.TrimSpace(string(chunkData[:sep])))
				compFlag := chunkData[sep+1]
				rest := chunkData[sep+3:] // skip compFlag + compMethod
				// skip language tag + NUL + translated keyword + NUL
				if n1 := bytes.IndexByte(rest, 0); n1 >= 0 {
					rest = rest[n1+1:]
					if n2 := bytes.IndexByte(rest, 0); n2 >= 0 {
						textBytes := rest[n2+1:]
						if compFlag == 1 {
							if r, err := zlib.NewReader(bytes.NewReader(textBytes)); err == nil {
								if raw, err := io.ReadAll(io.LimitReader(r, 64*1024)); err == nil {
									setNonEmpty(out, "png_"+k, strings.TrimSpace(string(raw)))
								}
								_ = r.Close()
							}
						} else {
							setNonEmpty(out, "png_"+k, strings.TrimSpace(string(textBytes)))
						}
					}
				}
			}
		case "IEND":
			return out
		}

		pos = dataEnd + 4 // skip CRC
	}
	return out
}

// --- Pure-Go PDF Info & XMP Metadata Parser ---

func parsePDFMetadata(data []byte) map[string]any {
	out := make(map[string]any)
	// Limit regex scanning to first/last 512KB for very large PDFs
	scanBuf := data
	if len(data) > 1024*1024 {
		scanBuf = append(append([]byte{}, data[:512*1024]...), data[len(data)-512*1024:]...)
	}

	for key, re := range pdfKeyRe {
		if m := re.FindSubmatch(scanBuf); m != nil {
			if len(m[1]) > 0 {
				setNonEmpty(out, key, strings.TrimSpace(string(m[1])))
			} else if len(m[2]) > 0 {
				setNonEmpty(out, key, decodePDFHexString(string(m[2])))
			}
		}
	}
	for key, re := range xmpTagRe {
		if m := re.FindSubmatch(scanBuf); m != nil && len(m[1]) > 0 {
			setNonEmpty(out, key, strings.TrimSpace(string(m[1])))
		}
	}
	return out
}

func decodePDFHexString(hexStr string) string {
	if len(hexStr)%2 != 0 {
		hexStr += "0"
	}
	raw, err := hex.DecodeString(hexStr)
	if err != nil {
		return ""
	}
	// Handle UTF-16BE BOM (FE FF)
	if len(raw) >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
		u16 := make([]uint16, 0, (len(raw)-2)/2)
		for i := 2; i+1 < len(raw); i += 2 {
			u16 = append(u16, binary.BigEndian.Uint16(raw[i:i+2]))
		}
		return strings.TrimSpace(string(utf16.Decode(u16)))
	}
	return strings.TrimSpace(string(raw))
}

func setNonEmpty(m map[string]any, key, val string) {
	if strings.TrimSpace(val) != "" {
		m[key] = val
	}
}
