package repair

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"
)

func buildValidMinimalPNG(w, h uint32) []byte {
	var buf bytes.Buffer
	buf.Write(pngSig)

	writeChunk := func(typ string, payload []byte) {
		_ = binary.Write(&buf, binary.BigEndian, uint32(len(payload)))
		buf.WriteString(typ)
		buf.Write(payload)
		crcBuf := append([]byte(typ), payload...)
		_ = binary.Write(&buf, binary.BigEndian, crc32.ChecksumIEEE(crcBuf))
	}

	var ihdr [13]byte
	binary.BigEndian.PutUint32(ihdr[0:4], w)
	binary.BigEndian.PutUint32(ihdr[4:8], h)
	ihdr[8] = 8  // bit depth
	ihdr[9] = 2  // RGB
	ihdr[10] = 0 // compression
	ihdr[11] = 0 // filter
	ihdr[12] = 0 // interlace
	writeChunk("IHDR", ihdr[:])
	writeChunk("IDAT", []byte{0x78, 0x9C, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01})
	buf.Write(pngIEND)
	return buf.Bytes()
}

func TestRepairPNGCorruptedMagicAndTamperedHeight(t *testing.T) {
	dir := t.TempDir()
	valid := buildValidMinimalPNG(640, 480)

	// Corrupt 8-byte magic AND tamper height from 480 -> 100 while leaving original CRC32 intact!
	broken := make([]byte, len(valid))
	copy(broken, valid)
	copy(broken[:8], []byte("BADMAGIC"))
	binary.BigEndian.PutUint32(broken[20:24], 100)
	// Also drop IEND at the end
	broken = broken[:len(broken)-len(pngIEND)]

	inPath := filepath.Join(dir, "chall.png")
	if err := os.WriteFile(inPath, broken, 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err := ProcessFile("0.1.0", inPath, "", true)
	if err != nil {
		t.Fatalf("ProcessFile failed: %v", err)
	}
	if rep.Status != StatusRepaired {
		t.Fatalf("expected repaired status, got %s (issues=%v)", rep.Status, rep.Issues)
	}

	repairedBytes, err := os.ReadFile(rep.OutputPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(repairedBytes, valid) {
		t.Fatalf("repaired PNG did not match original valid PNG bytes!")
	}
}

func TestRepairJPEGAndELFAndZIP(t *testing.T) {
	dir := t.TempDir()

	// 1. Broken JPEG (corrupted SOI before JFIF + missing EOI)
	jpgBroken := []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0x01, 0xFF, 0xDB, 0x00, 0x04, 0x11, 0x22}
	jpgPath := filepath.Join(dir, "broken.jpg")
	_ = os.WriteFile(jpgPath, jpgBroken, 0o600)

	repJPG, err := ProcessFile("0.1.0", jpgPath, "", true)
	if err != nil || repJPG.Status != StatusRepaired {
		t.Fatalf("JPEG repair failed: err=%v rep=%+v", err, repJPG)
	}
	fixedJPG, _ := os.ReadFile(repJPG.OutputPath)
	if !bytes.HasPrefix(fixedJPG, []byte{0xFF, 0xD8, 0xFF, 0xE0}) || !bytes.HasSuffix(fixedJPG, []byte{0xFF, 0xD9}) {
		t.Errorf("unexpected fixed JPEG bytes: %x", fixedJPG)
	}

	// 2. Broken ELF (first byte zeroed out)
	elfBroken := make([]byte, 64)
	copy(elfBroken[:4], []byte{0x00, 'E', 'L', 'F'})
	elfPath := filepath.Join(dir, "bin.elf")
	_ = os.WriteFile(elfPath, elfBroken, 0o600)

	repELF, err := ProcessFile("0.1.0", elfPath, "", true)
	if err != nil || repELF.Status != StatusRepaired || repELF.DetectedFormat != "elf" {
		t.Fatalf("ELF repair failed: err=%v rep=%+v", err, repELF)
	}
	fixedELF, _ := os.ReadFile(repELF.OutputPath)
	if !bytes.Equal(fixedELF[:4], elfSig) {
		t.Errorf("ELF magic not restored: %x", fixedELF[:4])
	}

	// 3. Broken ZIP (corrupted first 4 bytes with intact PK\x01\x02 & PK\x05\x06)
	zipBroken := []byte("XXXXrest_of_local_file_PK\x01\x02central_dir_PK\x05\x06eocd")
	zipPath := filepath.Join(dir, "archive.zip")
	_ = os.WriteFile(zipPath, zipBroken, 0o600)

	repZIP, err := ProcessFile("0.1.0", zipPath, "", true)
	if err != nil || repZIP.Status != StatusRepaired || repZIP.DetectedFormat != "zip" {
		t.Fatalf("ZIP repair failed: err=%v rep=%+v", err, repZIP)
	}
	fixedZIP, _ := os.ReadFile(repZIP.OutputPath)
	if !bytes.Equal(fixedZIP[:4], zipSig) {
		t.Errorf("ZIP magic not restored: %x", fixedZIP[:4])
	}
}
