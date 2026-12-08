# ctfkit

Modular cybersecurity & CTF automation toolkit — hybrid **Go engines** + **Python CLI orchestrator**.

## Project Structure

```text
ctfkit/
├── cli/
│   ├── main.py                  # CLI entry point (argparse)
│   ├── core/
│   │   ├── runner.py            # Safe subprocess runner for compiled engines
│   │   └── reporter.py          # Rich terminal tables, JSON, Markdown + Mermaid reports
│   ├── modules/
│   │   ├── osint.py             # `osint` command group
│   │   ├── hash_audit.py        # `hash` / `hashaudit` command
│   │   ├── file_fix.py          # `fix` / `filefix` command
│   │   └── stego_kit.py         # `stego` / `stegokit` command
│   └── tests/                   # Python unit tests
├── engines/
│   ├── osint-scout/             # Go OSINT engine (domain + username + metadata + auto-pivot)
│   ├── hash-audit/              # Go Hash Identifier & OWASP Storage Policy Auditor
│   ├── file-fix/                # Go Corrupted Binary & Media Header Repair Engine
│   ├── stego-kit/               # Go Steganography (LSB) & Embedded File Carving Engine
│   ├── fastbrute/               # (planned)
│   └── flaghunt/                # (planned) Automated flag discovery & extraction engine
├── templates/
│   └── osint/sites.yaml         # Extensible YAML platform definitions
└── Makefile                     # Build, test, and run shortcuts
```

## Quick Start

### 1. Build & Install Short Commands (`osint`, `ctfkit`)

```bash
make install
make test
```

`make install` compiles Go binaries (`bin/osint-scout`, `bin/hash-audit`, `bin/file-fix`, `bin/stego-kit`) and installs `ctfkit` (interactive pixel-banner menu), `osint`, `hashaudit`, `filefix`, and `stegokit` wrappers to `~/.local/bin` so you can run them from any directory.

### 2. OSINT Usage (`osint`)

List configured public platforms:
```bash
osint sites
```

Passive domain & web security recon (automatically detects domains and `http(s)://` URLs):
```bash
osint example.com
osint https://example.com --out-json output/example.json --out-md output/example.md
```

Check public username footprint (shorthand — no need to type `username`):
```bash
osint Artemisee77
osint Artemisee77 --category developer --out-json output/report.json --out-md output/report.md
```

Extract forensic/OSINT metadata (automatically detects local files/folders, or use `osint meta`):
```bash
osint ./photo.jpg
osint ./challenge_dir --recursive --out-md output/meta_report.md
```

### 3. Hash Identifier & OWASP Storage Audit (`hashaudit`)

Identify hash algorithms, inspect embedded parameters (`cost`, `m/t/p`, `iterations`, `salt`), and evaluate against OWASP Password Storage guidelines:
```bash
# Single hash string (quote '...' if it contains '$')
hashaudit '$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG'
hashaudit '$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy'
hashaudit 5d41402abc4b2a76b9719d911017c592

# Batch-audit hashes from a file + export Markdown report
hashaudit ./sample_hashes.txt --out-md output/hash_audit.md
```

### 4. Binary & Image Header Repair (`filefix`)

Inspect and repair corrupted file headers/magic bytes, PNG `IHDR` dimensions (via CRC32 recovery), chunk CRCs, missing EOF trailers, and detect hidden trailing bytes across **PNG, JPEG, ZIP, PDF, GIF, and ELF**:
```bash
# Diagnose & repair into <name>_fixed.<ext> (never overwrites original)
filefix ./broken_chall.png

# Read-only forensic check without writing a repaired file
filefix ./mystery.bin --inspect

# Custom output path + Markdown forensics report
filefix ./broken.jpg -o ./restored.jpg --out-md output/fix_report.md
```

### 5. Steganography & File Carving (`stegokit`)

Scan PNG/JPEG/BMP files for trailing EOF/IEND payloads, embedded file carving (`ZIP`, `PNG`, `JPEG`, `PDF`, `GIF`, `GZIP`), and pixel LSB messages (`RGB`, `R`, `G`, `B`) with automatic flag pattern highlighting:
```bash
# Scan an image for hidden LSB text, trailing bytes, and embedded files
stegokit ./chall.png

# Extract carved files & trailing payloads into ./chall_carved/ + Markdown report
stegokit ./chall.png --extract --out-md output/stego.md
```

## OSINT Scope & Ethical Boundaries

`osint-scout` is built strictly for **CTF challenges, authorized security research, and public/passive reconnaissance**:
- **Tier 1 (Public JSON APIs):** GitHub, GitLab, Reddit, HackerNews, Dev.to, Keybase, Mastodon, Chess.com, Lichess, DockerHub, Gravatar.
- **Tier 2 (Public Profiles / OpenGraph Meta):** Telegram (`t.me`), YouTube, Linktree, Medium, Twitch, Steam, PyPI, npm, SoundCloud, Pastebin.
- **Tier 3 (Login-Walled / Anti-Bot):** Instagram, X, LinkedIn, TikTok, Facebook are **not** scraped automatically; they are provided as **Manual Pivot Links** in reports.
- **No intrusive scanning, no login/CAPTCHA bypass, no private PII/phone-number harvesting.**

## Adding New Platforms

Edit [templates/osint/sites.yaml](templates/osint/sites.yaml) to add new public platforms without recompiling Go code. Supported methods: `json_api`, `og_meta`, `body_contains`, and `status_code`.

## License

MIT — see [LICENSE](LICENSE).
