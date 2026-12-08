# ctfkit — Cybersecurity & CTF Automation Toolkit

[![CI](https://github.com/Artemisee77/ctfkit/actions/workflows/ci.yml/badge.svg)](https://github.com/Artemisee77/ctfkit/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.24+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**`ctfkit`** adalah toolkit automasi *cybersecurity* & *Capture The Flag (CTF)* berbasis arsitektur **Hybrid Go Engines + Python CLI** yang dirancang untuk kecepatan tinggi, output terstruktur (Terminal Rich, JSON, Markdown + Diagram Mermaid), serta pengalaman penggunaan yang praktis lewat **menu interaktif** maupun **perintah cepat global**.

> **Scope & Etika:** Seluruh modul `ctfkit` dirancang khusus untuk **latihan CTF, forensik digital, audit keamanan defensif, dan OSINT pasif berbasis data publik**. Tidak ada fitur eksploitasi aktif, bypass login/CAPTCHA, *hash cracking*, maupun pengumpulan data pribadi ilegal.

---

## Daftar Isi

1. [Ringkasan Modul & Command](#1-ringkasan-modul--command)
2. [Arsitektur Sistem](#2-arsitektur-sistem)
3. [Instalasi & Persiapan Awal](#3-instalasi--persiapan-awal)
4. [Cara Memulai: Menu Interaktif (`ctfkit`)](#4-cara-memulai-menu-interaktif-ctfkit)
5. [Panduan Modul 1 — OSINT (`osint`)](#5-panduan-modul-1--osint-osint)
6. [Panduan Modul 2 — Hash Audit (`hashaudit`)](#6-panduan-modul-2--hash-audit-hashaudit)
7. [Panduan Modul 3 — File & Header Repair (`filefix`)](#7-panduan-modul-3--file--header-repair-filefix)
8. [Panduan Modul 4 — Steganography & File Carving (`stegokit`)](#8-panduan-modul-4--steganography--file-carving-stegokit)
9. [Contoh Combo Workflow CTF Forensik](#9-contoh-combo-workflow-ctf-forensik)
10. [Format Output & Pelaporan](#10-format-output--pelaporan)
11. [Referensi Makefile & Pengujian](#11-referensi-makefile--pengujian)
12. [Struktur Proyek](#12-struktur-proyek)

---

## 1. Ringkasan Modul & Command

Setelah menjalankan `make install`, kamu langsung mendapatkan **5 perintah global** yang bisa dijalankan dari folder mana saja:

| Command | Engine (Go) | Fungsi Utama |
| :--- | :--- | :--- |
| **`ctfkit`** | *(Launcher)* | Membuka **banner pixel-art & menu interaktif** untuk memilih semua modul tanpa menghafal flag |
| **`osint`** | `engines/osint-scout/` | **Domain Recon pasif**, **Username Social Footprint** (21 platform publik + Auto-Pivot), & **Metadata EXIF/GPS/PNG/PDF** |
| **`hashaudit`** | `engines/hash-audit/` | Identifikasi format hash (`Argon2`, `bcrypt`, `PBKDF2`, `scrypt`, Unix crypt, Hex) & audit keamanan **OWASP** |
| **`filefix`** | `engines/file-fix/` | Diagnosis & perbaikan non-destruktif header rusak + pemulihan dimensi PNG via **CRC32** (`PNG`, `JPEG`, `ZIP`, `PDF`, `GIF`, `ELF`) |
| **`stegokit`** | `engines/stego-kit/` | Ekstraksi **trailing bytes** (`IEND`/`EOI`), **file carving** tertanam, **LSB piksel PNG/BMP**, & sorotan pola flag |

---

## 2. Arsitektur Sistem

```mermaid
flowchart LR
    User["User Terminal"] --> Menu["ctfkit (Interactive Menu)"]
    User --> Direct["Direct Commands:\nosint | hashaudit | filefix | stegokit"]

    Menu --> PyCLI["Python CLI Orchestrator (cli/)"]
    Direct --> PyCLI

    PyCLI --> E1["bin/osint-scout (Go)"]
    PyCLI --> E2["bin/hash-audit (Go)"]
    PyCLI --> E3["bin/file-fix (Go)"]
    PyCLI --> E4["bin/stego-kit (Go)"]

    E1 --> Rep["cli/core/reporter.py"]
    E2 --> Rep
    E3 --> Rep
    E4 --> Rep

    Rep --> Out1["Rich Terminal UI"]
    Rep --> Out2["JSON (--out-json)"]
    Rep --> Out3["Markdown + Mermaid (--out-md)"]
```

- **Kenapa Go untuk Engine?** Sangat kencang untuk konkurensi jaringan (goroutines), operasi biner/CRC32/piksel, menghasilkan *single binary* tanpa ketergantungan runtime berat.
- **Kenapa Python untuk CLI?** Fleksibel untuk orkestrasi, menu interaktif, tampilan tabel berwarna (`rich`), serta pembuatan laporan Markdown & diagram Mermaid.

---

## 3. Instalasi & Persiapan Awal

### Prasyarat
- **Go** `1.24+`
- **Python** `3.10+` dengan paket `rich` (tampilan terminal berwarna; otomatis fallback ke teks polos jika tidak terpasang)
- **Linux / macOS** dengan `~/.local/bin` sudah masuk di `$PATH`

### Build, Install, & Verifikasi
```bash
git clone https://github.com/Artemisee77/ctfkit.git
cd ctfkit

# 1. Compile seluruh 4 Go engine & pasang command global ke ~/.local/bin
make install

# 2. Jalankan seluruh unit test (Go + Python)
make test
```

> Untuk menghapus command global dari `~/.local/bin` kapan saja, jalankan `make uninstall`.

---

## 4. Cara Memulai: Menu Interaktif (`ctfkit`)

Cukup ketik **`ctfkit`** di terminal (tanpa argumen):

```bash
ctfkit
```

Tampilan yang muncul:
```text
╭─────────────────────────────────────────────────────────╮
│  ██████╗████████╗███████╗██╗  ██╗██╗████████╗           │
│ ██╔════╝╚══██╔══╝██╔════╝██║ ██╔╝██║╚══██╔══╝           │
│ ██║        ██║   █████╗  █████╔╝ ██║   ██║              │
│ ██║        ██║   ██╔══╝  ██╔═██╗ ██║   ██║              │
│ ╚██████╗   ██║   ██║     ██║  ██╗██║   ██║              │
│  ╚═════╝   ╚═╝   ╚═╝     ╚═╝  ╚═╝╚═╝   ╚═╝              │
│                                                         │
│ Modular Cybersecurity & CTF Automation Toolkit  v0.1.0  │
│ ● osint-scout   ● hash-audit   ● file-fix   ● stego-kit │
╰─────────────────────────────────────────────────────────╯
```

- Indikator `●` hijau menandakan binary Go engine sudah ter-build dan siap dipakai.
- Pilih angka **`1`–`7`** sesuai modul yang ingin dijalankan, isi target saat diminta, dan hasilnya langsung ditampilkan dengan rapi.

---

## 5. Panduan Modul 1 — OSINT (`osint`)

`osint` dilengkapi **Smart Auto-Detection**, artinya kamu tidak perlu menghafal subcommand:
- Jika input berupa **domain / URL** (`example.com`, `https://example.com`) → otomatis masuk mode **`domain`**.
- Jika input berupa **file / folder yang ada di komputermu** (`./foto.jpg`) → otomatis masuk mode **`meta`**.
- Selain itu (`Artemisee77`) → otomatis masuk mode **`username`**.

*(Kamu juga bisa selalu memanggil mode secara eksplisit: `osint domain ...`, `osint username ...`, `osint meta ...`, atau ketik `osint` untuk bantuan singkat.)*

### 5A. Domain & Web Passive Recon
Mengumpulkan data teknis domain secara paralel & pasif dalam satu perintah:

```bash
# Cukup ketik domain atau URL
osint example.com

# Simpan laporan lengkap JSON + Markdown (termasuk diagram relasi Mermaid)
osint https://example.com --out-json output/example.json --out-md output/example.md

# Lewati pencarian subdomain crt.sh jika ingin hasil lebih cepat
osint domain example.com --no-subdomains --timeout 8s

# Batch audit banyak domain sekaligus dari file (1 domain per baris) -> Security Scorecard
osint domain --file targets.txt --out-md output/batch_scorecard.md --out-json output/batch.json
```

**Output yang dihasilkan:**
1. **DNS & IP (`dns_records`):** IPv4 (`A`), IPv6 (`AAAA`), `NS`, `MX`, dan jumlah `TXT`.
2. **Audit Keamanan Email:** Status **`SPF`** dan **`DMARC`** (otomatis menandai risiko *email spoofing* jika hilang atau `p=none`).
3. **Sertifikat TLS/SSL (`tls_certificate`):** Penerbit (`issuer`), masa berlaku (`not_after`, `days_remaining`), dan **SAN** (*Subject Alternative Names*).
4. **HTTP & Security Headers (`http_security`):** Status HTTP, header server/teknologi, skor & daftar header keamanan yang kurang (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`).
5. **File Publik (`public_files`):** Path `Disallow` dari `robots.txt` dan kontak resmi dari `/.well-known/security.txt`.
6. **Subdomain Pasif (`crtsh_subdomains`):** Daftar subdomain dari Certificate Transparency `crt.sh`.
7. **RDAP (`rdap_whois`):** Registrar, tanggal registrasi, dan tanggal kedaluwarsa domain.

---

### 5B. Username Social Footprint
Mengecek keberadaan handle/username (tanpa `@` dan tanpa spasi) lintas platform publik:

```bash
# Scan semua 21 platform publik (Tier 1 & Tier 2)
osint Artemisee77

# Filter kategori tertentu agar lebih cepat
osint Artemisee77 --category developer

# Tampilkan semua hasil termasuk not_found/error + export laporan Markdown
osint Artemisee77 --show-all --workers 10 --out-md output/user.md

# Lihat seluruh daftar platform yang dikonfigurasi
osint sites
```

**Lingkup Platform (`templates/osint/sites.yaml`):**
- **Tier 1 (Public JSON API — akurasi tinggi):** GitHub, GitLab, Reddit, HackerNews, Dev.to, Keybase, Mastodon, Chess.com, Lichess, DockerHub, Gravatar.
- **Tier 2 (Public Profile / OpenGraph Meta):** Telegram (`t.me`), YouTube, Linktree, Medium, Twitch, Steam, PyPI, npm, SoundCloud, Pastebin.
- **Tier 3 (Login-Walled — Manual Pivot Links):** Instagram, X, LinkedIn, TikTok, Facebook tidak di-scrape otomatis, melainkan disajikan sebagai URL siap klik untuk pengecekan manual.
- **Auto-Pivot:** Otomatis mengekstrak email publik, domain/URL, dan `@handle` lain yang tercantum di bio profil ditemukan.
- **Extensible:** Tambah platform baru cukup dengan mengedit [templates/osint/sites.yaml](templates/osint/sites.yaml) tanpa perlu compile ulang Go.

---

### 5C. File & Media Metadata (EXIF / GPS / PNG / PDF)
Sangat berguna untuk soal **CTF OSINT & Forensics**:

```bash
# Cek 1 file (JPEG, PNG, PDF, dll.)
osint ./foto_target.jpg

# Cek seluruh isi folder secara rekursif + export laporan
osint ./folder_ctf --recursive --out-md output/meta.md
```

**Data yang diekstrak:**
- **JPEG:** EXIF (`camera_make`, `camera_model`, `software`, `artist`, `datetime_original`, `user_comment`), **JPEG COM comment**, dan **koordinat GPS** (otomatis dikonversi ke derajat desimal + link **OpenStreetMap**).
- **PNG:** Chunk teks `tEXt`, `zTXt` (otomatis di-decompress zlib), dan `iTXt`.
- **PDF:** Kamus `/Info` (`Author`, `Creator`, `Producer`, `Title`, `CreationDate`) & tag **XMP**.
- **Fingerprint:** Ukuran file, MIME type, `MD5`, dan `SHA-256`.

---

## 6. Panduan Modul 2 — Hash Audit (`hashaudit`)

Mendeteksi jenis algoritma *hash*, mengekstrak parameter tertanam (`cost`, `memory`, `iterations`, `salt`), dan menilai keamanannya berdasarkan **OWASP Password Storage Cheat Sheet** (`STRONG`, `ACCEPTABLE`, `WEAK`, `CRITICAL`).

> **Tips Linux Shell:** Selalu bungkus hash modern yang mengandung karakter `$` (seperti `$2b$...` atau `$argon2id$...`) dengan **tanda kutip tunggal (`'...'`)** agar shell tidak menganggapnya sebagai variabel kosong.

```bash
# Lihat bantuan singkat
hashaudit

# Audit 1 string raw hex hash
hashaudit 5d41402abc4b2a76b9719d911017c592

# Audit hash modern berprefiks '$' (pakai kutip tunggal)
hashaudit '$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy'
hashaudit '$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG'

# Batch audit banyak hash sekaligus dari file .txt + laporan Markdown
hashaudit ./daftar_hash.txt --out-md output/hash_audit.md --out-json output/hash_audit.json
```

**Format yang didukung:** `Argon2id` / `Argon2i` / `Argon2d`, `bcrypt` (`$2a$`/`$2b$`/`$2y$`), `scrypt`, `yescrypt`, `PBKDF2` (PHC & Django), Unix crypt (`$6$`, `$5$`, `$1$`, `$apr1$`), MySQL 4.1+, serta Raw Hex (`MD5`/`NTLM`, `SHA-1`, `SHA-224`, `SHA-256`, `SHA-384`, `SHA-512`).

---

## 7. Panduan Modul 3 — File & Header Repair (`filefix`)

Mendiagnosis dan memulihkan file biner atau gambar yang *magic bytes*, dimensi, checksum CRC, atau *trailer*-nya rusak (sangat umum pada soal **CTF Forensics**).

**Aman (Non-Destruktif):** File asli **tidak pernah ditimpa** — hasil perbaikan otomatis disimpan sebagai `<nama>_fixed.<ext>` lengkap dengan perbandingan checksum `SHA-256`.

```bash
# Lihat bantuan singkat
filefix

# Diagnosis & perbaiki otomatis ke ./broken_chall_fixed.png
filefix ./broken_chall.png

# Cek kerusakan saja tanpa membuat file baru
filefix ./mystery.bin --inspect

# Tentukan path hasil sendiri + export laporan forensik Markdown
filefix ./broken.jpg -o ./restored.jpg --out-md output/fix_report.md
```

**Kerusakan yang otomatis diperbaiki:**
- **PNG:** 8-byte signature rusak/bergeser, dimensi `width x height` di `IHDR` yang dibuat `0` atau dimodifikasi (dipulihkan otomatis via pencarian paralel **CRC32** di seluruh core CPU), CRC chunk lain yang salah, penutup `IEND` hilang, serta peringatan jika ada *trailing bytes* setelah `IEND`.
- **JPEG:** Header SOI + `APP0`/`APP1` (`FF D8 FF E0`/`E1`) sebelum `JFIF`/`Exif`, penutup `EOI` (`FF D9`) hilang, dan deteksi byte tersembunyi setelah `FF D9`.
- **ZIP / PDF / GIF / ELF:** Pemulihan *magic bytes* (`PK\x03\x04`, `%PDF-1.7` + `%%EOF`, `GIF89a` + `0x3B`, `\x7FELF`).

---

## 8. Panduan Modul 4 — Steganography & File Carving (`stegokit`)

Menganalisis gambar/file biner untuk menemukan pesan teks tersembunyi di piksel, data tambahan setelah EOF, dan file lain yang disisipkan di dalamnya.

```bash
# Lihat bantuan singkat
stegokit

# Analisis lengkap (trailing EOF, embedded file carving, LSB RGB/R/G/B, flag matcher)
stegokit ./chall.png

# Ekstrak file tertanam & trailing payload ke folder ./chall_carved/ + laporan Markdown
stegokit ./chall.png --extract --out-md output/stego.md

# Gunakan pola regex flag kustom (default: CTF{...}, FLAG{...}, HTB{...}, THM{...}, PICOCTF{...})
stegokit ./chall.bmp --pattern 'MYCTF\{[^}]+\}'
```

**4 Teknik yang dijalankan otomatis:**
1. **Trailing Data Scanner:** Mendeteksi & mengekstrak data tersembunyi di belakang `IEND` (PNG) atau `FF D9` (JPEG).
2. **Embedded File Carving:** Memindai offset internal untuk file tertanam (`ZIP`, `PNG`, `JPEG`, `PDF`, `GIF`, `GZIP`) dan menyimpannya utuh ke `<stem>_carved/` saat `--extract` dipakai.
3. **LSB Bit-Plane Analysis (PNG & 24/32-bit BMP):** Membaca *Least Significant Bit* dari kanal `RGB`, `R`, `G`, dan `B` untuk mengekstrak pesan teks ASCII yang disembunyikan di piksel.
4. **Flag Highlighter:** Menyorot otomatis pola flag yang muncul di hasil LSB maupun trailing bytes.

---

## 9. Contoh Combo Workflow CTF Forensik

Misalkan kamu mendapat 1 file soal CTF bernama `evidence.png` yang **tidak bisa dibuka** di image viewer:

```bash
# Langkah 1: Perbaiki header / dimensi PNG yang rusak -> menghasilkan evidence_fixed.png
filefix ./evidence.png
# Output contoh: "Restored 8-byte PNG signature", "Recovered 800x600 via IHDR CRC32",
#                "Detected 342 trailing bytes after IEND!"

# Langkah 2: Cek metadata & chunk teks tersembunyi (tEXt/zTXt/EXIF/GPS)
osint ./evidence_fixed.png

# Langkah 3: Ekstrak file tertanam (misal ZIP di belakang IEND) & cek pesan LSB di piksel
stegokit ./evidence_fixed.png --extract --out-md output/evidence_report.md
```

Dalam 3 baris singkat, gambar pulih, metadata terbaca, pesan LSB tertangkap, dan file ZIP tersembunyi langsung terekstrak ke `./evidence_fixed_carved/`!

---

## 10. Format Output & Pelaporan

Setiap modul mendukung 3 format output yang konsisten:
- **Terminal Rich (default):** Tabel berwarna, panel ringkasan, dan sorotan warna berdasarkan tingkat risiko/keyakinan.
- **JSON (`--out-json path/file.json`):** Data mentah terstruktur — cocok untuk diproses lagi oleh script lain atau `jq`.
- **Markdown (`--out-md path/file.md`):** Laporan dokumentasi siap pakai (untuk `osint`, otomatis menyertakan **Diagram Relasi Mermaid** yang langsung ter-render di GitHub & VS Code).

*(Folder `output/`, `loot/`, dan `results/` sudah masuk `.gitignore` sehingga hasil scan lokalmu tidak akan ikut ter-commit ke Git.)*

---

## 11. Referensi Makefile & Pengujian

| Perintah | Fungsi |
| :--- | :--- |
| `make build` | Compile seluruh 4 Go binary ke folder `bin/` |
| `make install` | Build + pasang command global (`ctfkit`, `osint`, `hashaudit`, `filefix`, `stegokit`) ke `~/.local/bin` |
| `make uninstall` | Hapus command global dari `~/.local/bin` |
| `make test` | Jalankan seluruh unit test Go (`test-go`) dan Python (`test-py`) |
| `make sites` | Tampilkan daftar platform OSINT yang dimuat dari `templates/osint/sites.yaml` |
| `make clean` | Bersihkan folder binary `bin/` |

---

## 12. Struktur Proyek

```text
ctfkit/
├── cli/
│   ├── main.py                  # Entry point & smart shorthand router
│   ├── core/
│   │   ├── menu.py              # Pixel-art banner & interactive menu launcher
│   │   ├── runner.py            # Safe subprocess runner for compiled Go engines
│   │   └── reporter.py          # Rich terminal, JSON, and Markdown+Mermaid reporters
│   ├── modules/
│   │   ├── osint.py             # `osint` (domain, username, meta, sites)
│   │   ├── hash_audit.py        # `hash` / `hashaudit`
│   │   ├── file_fix.py          # `fix` / `filefix`
│   │   └── stego_kit.py         # `stego` / `stegokit`
│   └── tests/                   # Python unit tests (20 tests)
├── engines/
│   ├── osint-scout/             # Go OSINT engine (domain + username + metadata + auto-pivot)
│   ├── hash-audit/              # Go Hash Identifier & OWASP Storage Policy Auditor
│   ├── file-fix/                # Go Corrupted Binary & Media Header Repair Engine
│   ├── stego-kit/               # Go Steganography (LSB) & Embedded File Carving Engine
│   ├── fastbrute/               # (planned)
│   └── flaghunt/                # (planned)
├── templates/
│   └── osint/sites.yaml         # Extensible YAML platform definitions
├── Makefile                     # Build, install, and test shortcuts
└── LICENSE                      # MIT License
```

---

## Keamanan, Kontribusi, & Lisensi

- **Kebijakan Keamanan & Etika:** lihat [SECURITY.md](SECURITY.md)
- **Panduan Kontribusi:** lihat [CONTRIBUTING.md](CONTRIBUTING.md)
- **Lisensi:** MIT — lihat [LICENSE](LICENSE)
