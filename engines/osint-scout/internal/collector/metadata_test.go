package collector

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/Artemisee77/ctfkit/engines/osint-scout/internal/model"
)

func buildSyntheticJPEGWithExifAndGPS() []byte {
	// Little-endian TIFF with IFD0 (Make, Artist, GPSInfoIFD) + GPS IFD (6°12'0" S, 106°50'42" E)
	tiff := make([]byte, 0, 256)
	bo := binary.LittleEndian

	// Header: "II", 42, IFD0 offset = 8
	tiff = append(tiff, 'I', 'I')
	tiff = bo.AppendUint16(tiff, 42)
	tiff = bo.AppendUint32(tiff, 8)

	// IFD0 at offset 8: 3 entries => 2 + 3*12 + 4 = 42 bytes -> ends at offset 50
	makeStr := []byte("Canon\x00")
	artistStr := []byte("ctf-agent\x00")
	makeOff := uint32(50)
	artistOff := makeOff + uint32(len(makeStr))
	gpsIFDOff := artistOff + uint32(len(artistStr))

	tiff = bo.AppendUint16(tiff, 3)
	// Tag 0x010F Make (ASCII)
	tiff = bo.AppendUint16(tiff, 0x010F)
	tiff = bo.AppendUint16(tiff, 2)
	tiff = bo.AppendUint32(tiff, uint32(len(makeStr)))
	tiff = bo.AppendUint32(tiff, makeOff)
	// Tag 0x013B Artist (ASCII)
	tiff = bo.AppendUint16(tiff, 0x013B)
	tiff = bo.AppendUint16(tiff, 2)
	tiff = bo.AppendUint32(tiff, uint32(len(artistStr)))
	tiff = bo.AppendUint32(tiff, artistOff)
	// Tag 0x8825 GPSInfoIFD (LONG)
	tiff = bo.AppendUint16(tiff, 0x8825)
	tiff = bo.AppendUint16(tiff, 4)
	tiff = bo.AppendUint32(tiff, 1)
	tiff = bo.AppendUint32(tiff, gpsIFDOff)
	// Next IFD offset = 0
	tiff = bo.AppendUint32(tiff, 0)

	// Append Make and Artist strings
	tiff = append(tiff, makeStr...)
	tiff = append(tiff, artistStr...)

	// GPS IFD at gpsIFDOff: 4 entries => 2 + 4*12 + 4 = 54 bytes
	latOff := gpsIFDOff + 54
	lonOff := latOff + 24

	tiff = bo.AppendUint16(tiff, 4)
	// 0x0001 GPSLatitudeRef = "S\x00" (inline 2 bytes)
	tiff = bo.AppendUint16(tiff, 0x0001)
	tiff = bo.AppendUint16(tiff, 2)
	tiff = bo.AppendUint32(tiff, 2)
	tiff = append(tiff, 'S', 0, 0, 0)
	// 0x0002 GPSLatitude (3 rationals = 24 bytes)
	tiff = bo.AppendUint16(tiff, 0x0002)
	tiff = bo.AppendUint16(tiff, 5)
	tiff = bo.AppendUint32(tiff, 3)
	tiff = bo.AppendUint32(tiff, latOff)
	// 0x0003 GPSLongitudeRef = "E\x00"
	tiff = bo.AppendUint16(tiff, 0x0003)
	tiff = bo.AppendUint16(tiff, 2)
	tiff = bo.AppendUint32(tiff, 2)
	tiff = append(tiff, 'E', 0, 0, 0)
	// 0x0004 GPSLongitude (3 rationals = 24 bytes)
	tiff = bo.AppendUint16(tiff, 0x0004)
	tiff = bo.AppendUint16(tiff, 5)
	tiff = bo.AppendUint32(tiff, 3)
	tiff = bo.AppendUint32(tiff, lonOff)
	// Next IFD = 0
	tiff = bo.AppendUint32(tiff, 0)

	// Latitude: 6 deg, 12 min, 0 sec -> -6.200000
	for _, r := range [][2]uint32{{6, 1}, {12, 1}, {0, 1}} {
		tiff = bo.AppendUint32(tiff, r[0])
		tiff = bo.AppendUint32(tiff, r[1])
	}
	// Longitude: 106 deg, 50 min, 42 sec -> 106.845000
	for _, r := range [][2]uint32{{106, 1}, {50, 1}, {42, 1}} {
		tiff = bo.AppendUint32(tiff, r[0])
		tiff = bo.AppendUint32(tiff, r[1])
	}

	// Wrap in JPEG SOI + APP1(Exif) + COM + EOI
	var jpg bytes.Buffer
	jpg.Write([]byte{0xFF, 0xD8})
	app1 := append([]byte("Exif\x00\x00"), tiff...)
	jpg.Write([]byte{0xFF, 0xE1})
	_ = binary.Write(&jpg, binary.BigEndian, uint16(len(app1)+2))
	jpg.Write(app1)

	comment := []byte("clue: https://ctf.example.org")
	jpg.Write([]byte{0xFF, 0xFE})
	_ = binary.Write(&jpg, binary.BigEndian, uint16(len(comment)+2))
	jpg.Write(comment)

	jpg.Write([]byte{0xFF, 0xD9})
	return jpg.Bytes()
}

func buildSyntheticPNG() []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'})

	writeChunk := func(typ string, payload []byte) {
		_ = binary.Write(&buf, binary.BigEndian, uint32(len(payload)))
		buf.WriteString(typ)
		buf.Write(payload)
		buf.Write([]byte{0, 0, 0, 0}) // dummy CRC (not checked by parser)
	}

	writeChunk("tEXt", []byte("Author\x00artemisee"))

	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	_, _ = zw.Write([]byte("secret comment alice@ctf.local"))
	_ = zw.Close()
	zPayload := append([]byte("Comment\x00\x00"), z.Bytes()...)
	writeChunk("zTXt", zPayload)

	writeChunk("IEND", nil)
	return buf.Bytes()
}

func TestCollectMetadataJPEG_PNG_PDF(t *testing.T) {
	dir := t.TempDir()

	jpgPath := filepath.Join(dir, "photo.jpg")
	if err := os.WriteFile(jpgPath, buildSyntheticJPEGWithExifAndGPS(), 0o600); err != nil {
		t.Fatal(err)
	}

	pngPath := filepath.Join(dir, "clue.png")
	if err := os.WriteFile(pngPath, buildSyntheticPNG(), 0o600); err != nil {
		t.Fatal(err)
	}

	pdfPath := filepath.Join(dir, "doc.pdf")
	pdfBytes := []byte("%PDF-1.7\n1 0 obj\n<< /Author (Jane Doe) /Creator (LibreOffice) /Title (Report) >>\nendobj\n%%EOF")
	if err := os.WriteFile(pdfPath, pdfBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	findings, errs := CollectMetadata(dir, false)
	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings, got %d", len(findings))
	}

	byName := map[string]model.Finding{}
	for _, f := range findings {
		byName[f.Source] = f
	}

	jpg := byName["photo.jpg"]
	if jpg.Metadata["camera_make"] != "Canon" {
		t.Errorf("expected Canon, got %v", jpg.Metadata["camera_make"])
	}
	if jpg.Metadata["artist"] != "ctf-agent" {
		t.Errorf("expected ctf-agent, got %v", jpg.Metadata["artist"])
	}
	if jpg.Metadata["gps_coords"] != "-6.200000, 106.845000" {
		t.Errorf("unexpected gps_coords: %v", jpg.Metadata["gps_coords"])
	}
	if jpg.Metadata["jpeg_comment"] != "clue: https://ctf.example.org" {
		t.Errorf("unexpected jpeg_comment: %v", jpg.Metadata["jpeg_comment"])
	}

	png := byName["clue.png"]
	if png.Metadata["png_author"] != "artemisee" {
		t.Errorf("expected png_author=artemisee, got %v", png.Metadata["png_author"])
	}
	if png.Metadata["png_comment"] != "secret comment alice@ctf.local" {
		t.Errorf("unexpected png_comment: %v", png.Metadata["png_comment"])
	}

	pdf := byName["doc.pdf"]
	if pdf.Metadata["author"] != "Jane Doe" || pdf.Metadata["creator"] != "LibreOffice" {
		t.Errorf("unexpected pdf metadata: %+v", pdf.Metadata)
	}
}
