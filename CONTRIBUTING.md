# Contributing to `ctfkit`

Contributions that improve CTF productivity, digital forensics, defensive auditing, and code quality are welcome!

## Quick Dev Setup

```bash
git clone https://github.com/Artemisee77/ctfkit.git
cd ctfkit
make install
make test
```

## Ways to Contribute

### 1. Add a New Public OSINT Platform (No Coding Required)
Edit [templates/osint/sites.yaml](templates/osint/sites.yaml) and add a new entry under `sites:` using one of the supported passive methods (`json_api`, `og_meta`, `body_contains`, `status_code`), then verify with:

```bash
make test-go
osint sites
```

### 2. Add a New Go Engine + Python CLI Module
1. Create a pure-Go engine under `engines/<engine-name>/` emitting structured JSON to `stdout`.
2. Add comprehensive offline unit tests (`*_test.go`).
3. Add a CLI module under `cli/modules/` and Rich/Markdown formatting in `cli/core/reporter.py`.
4. Wire build, install, and test targets in `Makefile`, plus add an entry to `cli/core/menu.py`.
5. Run `make install && make test` before opening a pull request.

## Commit Convention

Use [Conventional Commits](https://www.conventionalcommits.org/) for clean history:
- `feat(<scope>): ...` — new feature or engine
- `fix(<scope>): ...` — bug or false-positive fix
- `docs: ...` — documentation updates
- `ci:` / `chore:` — workflow, Makefile, or maintenance changes

## Guardrails

All contributions must remain **defensive, analytical, or CTF-focused** — PRs adding offensive exploitation, login/CAPTCHA bypasses, or private PII harvesting will not be accepted.
