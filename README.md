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
│   │   └── osint.py             # `osint` command group
│   └── tests/                   # Python unit tests
├── engines/
│   ├── osint-scout/             # Go OSINT engine (username footprint + file metadata + auto-pivot)
│   ├── fastbrute/               # (planned) High-speed brute-force / fuzzing engine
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

`make install` compiles `bin/osint-scout` and installs `ctfkit` and `osint` wrappers to `~/.local/bin` so you can run them from any directory.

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
