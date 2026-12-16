#!/usr/bin/env python3
"""
SPECTRE Universal Studio Controller (`spectre_studio.py` v24.3.0)
=================================================================
Canonical cross-platform workstation entrypoint for SPECTRE Studio:
- Launches the native GTK3 + WebKit2 desktop workstation (`SpectreStudioWindow`)
  on Linux graphical X11/Wayland sessions when GTK3 bindings are installed.
- Automatically selects the zero-dependency loopback Browser Studio UI
  (`spectre_cli.py --ui`) on macOS, Windows, WSL, containers, or headless Linux.
- Supports `--browser` / `--ui`, `--gtk`, `--headless-check`, and full CLI passthrough.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

SPECTRE_STUDIO_VERSION = "24.3.0"
BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))


def can_use_native_gtk_studio() -> bool:
    """Returns True when an active display session and PyGObject GTK 3.0 bindings exist."""
    if sys.platform.startswith("linux") and not (
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    ):
        return False
    try:
        import gi

        gi.require_version("Gtk", "3.0")
        from gi.repository import Gtk  # noqa: F401

        return True
    except Exception:
        return False


_can_use_native_gtk_studio = can_use_native_gtk_studio


def get_spectre_studio_window_class() -> Any:
    """Lazily resolves `SpectreStudioWindow` without importing GTK on headless hosts."""
    import apex_gtk_app

    return apex_gtk_app.SpectreStudioWindow


def describe_studio_runtime() -> dict[str, Any]:
    """Returns diagnostic capabilities for `spectre_studio.py --headless-check`."""
    studio_html = BASE_DIR / "ui" / "studio_app.html"
    gtk_css = BASE_DIR / "ui" / "gtk_dark.css"
    gtk_ready = can_use_native_gtk_studio()
    return {
        "ok": studio_html.is_file() and gtk_css.is_file(),
        "product": "SPECTRE Recon & AppSec Studio",
        "version": SPECTRE_STUDIO_VERSION,
        "platform": sys.platform,
        "native_gtk_available": gtk_ready,
        "selected_surface": "gtk3-webkit2" if gtk_ready else "browser-studio-loopback",
        "studio_html_bytes": studio_html.stat().st_size if studio_html.is_file() else 0,
    }


def launch_native_gtk_studio() -> int:
    """Starts the native GTK3 + WebKit2 desktop Studio window."""
    from gi.repository import Gtk

    win_cls = get_spectre_studio_window_class()
    win = win_cls()
    win.connect("destroy", Gtk.main_quit)
    win.show_all()
    win.present()
    Gtk.main()
    return 0


def main(argv: list[str] | None = None) -> int:
    import json

    args = list(sys.argv[1:] if argv is None else argv)
    if "--headless-check" in args:
        rep = describe_studio_runtime()
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0 if rep["ok"] else 1

    if "--gtk" in args:
        if not can_use_native_gtk_studio():
            sys.stderr.write(
                "[SPECTRE-Studio] GTK3/X11/Wayland session unavailable; falling back to Browser Studio (--ui).\n"
            )
            cleaned = [a for a in args if a != "--gtk"]
            import spectre_cli

            sys.argv = [str(BASE_DIR / "spectre_cli.py"), "--ui", *cleaned]
            return int(spectre_cli.main() or 0)
        return launch_native_gtk_studio()

    if any(a in ("--ui", "--browser", "--browser-ui") for a in args):
        cleaned = [a for a in args if a not in ("--browser", "--browser-ui")]
        if "--ui" not in cleaned:
            cleaned.insert(0, "--ui")
        import spectre_cli

        sys.argv = [str(BASE_DIR / "spectre_cli.py"), *cleaned]
        return int(spectre_cli.main() or 0)

    if args and args[0].startswith("-"):
        import spectre_cli

        sys.argv = [str(BASE_DIR / "spectre_cli.py"), *args]
        return int(spectre_cli.main() or 0)

    if can_use_native_gtk_studio():
        return launch_native_gtk_studio()

    import spectre_cli

    sys.argv = [str(BASE_DIR / "spectre_cli.py"), "--ui", *args]
    return int(spectre_cli.main() or 0)


if __name__ == "__main__":
    raise SystemExit(main())
