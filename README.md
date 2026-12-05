# ctfkit

Modular cybersecurity & CTF automation toolkit.

## Project Structure

```text
ctfkit/
├── cli/
│   ├── main.py          # CLI entry point
│   ├── core/            # Shared utilities, config, runner
│   └── modules/         # Task & workflow modules
├── engines/
│   ├── fastbrute/       # High-speed brute-force / fuzzing engine
│   ├── flaghunt/        # Automated flag discovery & extraction engine
│   └── osint-scout/     # OSINT reconnaissance engine
├── templates/           # Reusable report & payload templates
└── Makefile             # Build, test, and run shortcuts
```

## Status

Work in progress — initial repository structure and tooling setup.

## License

MIT — see [LICENSE](LICENSE).
