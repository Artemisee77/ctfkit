"""Interactive pixel-art banner and menu launcher for ctfkit."""

from __future__ import annotations

from typing import Callable

from cli.core.runner import BIN_DIR

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.prompt import Confirm, Prompt
    from rich.table import Table
    HAS_RICH = True
except ImportError:  # pragma: no cover
    HAS_RICH = False

BANNER = r"""
 ██████╗████████╗███████╗██╗  ██╗██╗████████╗
██╔════╝╚══██╔══╝██╔════╝██║ ██╔╝██║╚══██╔══╝
██║        ██║   █████╗  █████╔╝ ██║   ██║   
██║        ██║   ██╔══╝  ██╔═██╗ ██║   ██║   
╚██████╗   ██║   ██║     ██║  ██╗██║   ██║   
 ╚═════╝   ╚═╝   ╚═╝     ╚═╝  ╚═╝╚═╝   ╚═╝   
""".strip("\n")

MENU_ITEMS = [
    ("1", "OSINT :: Domain Recon", "DNS, SPF/DMARC, TLS/SAN, HTTP headers, crt.sh, RDAP"),
    ("2", "OSINT :: Username Footprint", "Cek 21 platform publik + Auto-Pivot + Manual Links"),
    ("3", "OSINT :: File & Media Metadata", "Ekstrak EXIF/GPS (JPEG), PNG chunks, PDF Info/XMP"),
    ("4", "OSINT :: Configured Sites", "Lihat daftar platform publik yang tersedia"),
    ("5", "Hash Audit :: OWASP Policy", "Identifikasi format hash & audit keamanan OWASP"),
    ("6", "File Fix :: Header & CRC Repair", "Pulihkan header/dimensi PNG, JPEG, ZIP, PDF, GIF, ELF"),
    ("7", "Stego Kit :: LSB & File Carving", "Ekstrak data EOF/IEND, carving file tertanam, LSB PNG/BMP"),
    ("0", "Exit", "Keluar dari ctfkit"),
]


def get_engine_statuses() -> dict[str, bool]:
    """Check whether each Go engine binary is compiled under ./bin."""
    return {
        "osint-scout": (BIN_DIR / "osint-scout").is_file(),
        "hash-audit": (BIN_DIR / "hash-audit").is_file(),
        "file-fix": (BIN_DIR / "file-fix").is_file(),
        "stego-kit": (BIN_DIR / "stego-kit").is_file(),
    }


def render_banner_and_menu(console: Console | None = None) -> None:
    """Display the pixel-art banner, engine status bar, and interactive menu."""
    statuses = get_engine_statuses()

    if not HAS_RICH:
        print(BANNER)
        print("ctfkit v0.1.0 — Modular Cybersecurity & CTF Automation Toolkit\n")
        for key, title, desc in MENU_ITEMS:
            print(f"  [{key}] {title:<32} - {desc}")
        print()
        return

    con = console or Console()
    status_parts = []
    for name, ok in statuses.items():
        badge = f"[green]● {name}[/green]" if ok else f"[red]○ {name} (run make build)[/red]"
        status_parts.append(badge)

    subtitle = (
        "[bold white]Modular Cybersecurity & CTF Automation Toolkit[/bold white]  "
        "[dim]v0.1.0[/dim]\n"
        + "   ".join(status_parts)
    )
    con.print(
        Panel(
            f"[bold cyan]{BANNER}[/bold cyan]\n\n{subtitle}",
            border_style="bright_magenta",
            expand=False,
        )
    )

    table = Table(title="[bold]Select a Module[/bold]", show_header=True, header_style="bold magenta")
    table.add_column("#", style="bold cyan", justify="center", width=4)
    table.add_column("Module", style="bold white", no_wrap=True)
    table.add_column("Description", style="dim")

    for key, title, desc in MENU_ITEMS:
        table.add_row(key, title, desc)
    con.print(table)


def _ask(prompt_text: str, default: str = "") -> str:
    if HAS_RICH:
        return Prompt.ask(f"[bold cyan]{prompt_text}[/bold cyan]", default=default).strip()
    suffix = f" [{default}]" if default else ""
    val = input(f"{prompt_text}{suffix}: ").strip()
    return val or default


def _confirm(prompt_text: str, default: bool = False) -> bool:
    if HAS_RICH:
        return Confirm.ask(f"[bold cyan]{prompt_text}[/bold cyan]", default=default)
    yn = "Y/n" if default else "y/N"
    val = input(f"{prompt_text} ({yn}): ").strip().lower()
    if not val:
        return default
    return val in ("y", "yes")


def run_interactive_menu(dispatch: Callable[[list[str]], int]) -> int:
    """Run the interactive ctfkit menu loop until the user exits."""
    con = Console() if HAS_RICH else None

    while True:
        try:
            render_banner_and_menu(con)
            choice = _ask("Pilih menu", default="0")

            if choice in ("0", "q", "quit", "exit"):
                if con:
                    con.print("[dim]Bye! Happy hacking.[/dim]")
                else:
                    print("Bye! Happy hacking.")
                return 0

            argv = _build_argv_for_choice(choice)
            if argv is None:
                if con:
                    con.print("[yellow]Pilihan tidak dikenal. Masukkan angka 0-7.[/yellow]")
                else:
                    print("Pilihan tidak dikenal. Masukkan angka 0-7.")
                continue

            if argv:
                dispatch(argv)

            if not _confirm("\nKembali ke menu utama?", default=True):
                return 0
            if con:
                con.print()
        except (KeyboardInterrupt, EOFError):
            if con:
                con.print("\n[dim]Keluar dari ctfkit.[/dim]")
            else:
                print("\nKeluar dari ctfkit.")
            return 0


def _build_argv_for_choice(choice: str) -> list[str] | None:
    if choice == "1":
        target = _ask("Masukkan domain atau URL (contoh: example.com)")
        if not target:
            return []
        argv = ["osint", "domain", target]
        out_md = _ask("Simpan laporan Markdown? (kosongkan jika tidak)", default="")
        if out_md:
            argv.extend(["--out-md", out_md])
        return argv

    if choice == "2":
        handle = _ask("Masukkan username / handle (tanpa @ dan spasi)")
        if not handle:
            return []
        category = _ask("Kategori (all/developer/social/forum/media/gaming/package)", default="all")
        argv = ["osint", "username", handle, "--category", category]
        out_md = _ask("Simpan laporan Markdown? (kosongkan jika tidak)", default="")
        if out_md:
            argv.extend(["--out-md", out_md])
        return argv

    if choice == "3":
        path = _ask("Masukkan path file atau folder (contoh: ./foto.jpg)")
        if not path:
            return []
        argv = ["osint", "meta", path]
        if _confirm("Scan folder secara rekursif?", default=False):
            argv.append("--recursive")
        out_md = _ask("Simpan laporan Markdown? (kosongkan jika tidak)", default="")
        if out_md:
            argv.extend(["--out-md", out_md])
        return argv

    if choice == "4":
        category = _ask("Filter kategori (all/developer/social/forum/media/gaming/package)", default="all")
        return ["osint", "sites", "--category", category]

    if choice == "5":
        target = _ask("Masukkan string hash atau path file hash")
        if not target:
            return []
        argv = ["hash", target]
        out_md = _ask("Simpan laporan Markdown? (kosongkan jika tidak)", default="")
        if out_md:
            argv.extend(["--out-md", out_md])
        return argv

    if choice == "6":
        path = _ask("Masukkan path file yang rusak (PNG/JPEG/ZIP/PDF/GIF/ELF)")
        if not path:
            return []
        argv = ["fix", path]
        if _confirm("Hanya cek kerusakan (--inspect) tanpa menulis file baru?", default=False):
            argv.append("--inspect")
        else:
            out_file = _ask("Custom path file hasil (kosongkan untuk <nama>_fixed.<ext>)", default="")
            if out_file:
                argv.extend(["-o", out_file])
        return argv

    if choice == "7":
        path = _ask("Masukkan path gambar/file (PNG/JPEG/BMP)")
        if not path:
            return []
        argv = ["stego", path]
        if _confirm("Ekstrak file tertanam & trailing bytes (--extract)?", default=True):
            argv.append("--extract")
        out_md = _ask("Simpan laporan Markdown? (kosongkan jika tidak)", default="")
        if out_md:
            argv.extend(["--out-md", out_md])
        return argv

    return None
