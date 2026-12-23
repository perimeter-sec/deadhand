#!/usr/bin/env python3
"""
DEADHAND Universal Studio Controller (`deadhand_studio.py` v0.1.0)
=================================================================
Canonical cross-platform workstation entrypoint for DEADHAND Studio:
- Launches the native GTK3 + WebKit2 desktop workstation (`DeadHandStudioWindow`)
  on Linux graphical X11/Wayland sessions when GTK3 bindings are installed.
- Automatically selects the zero-dependency loopback Browser Studio UI
  (`deadhand_cli.py --ui`) on macOS, Windows, WSL, containers, or headless Linux.
- Supports `--browser` / `--ui`, `--gtk`, `--headless-check`, and full CLI passthrough.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

DEADHAND_STUDIO_VERSION = "0.1.0"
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


def get_deadhand_studio_window_class() -> Any:
    """Lazily resolves `DeadHandStudioWindow` without importing GTK on headless hosts."""
    import deadhand_gtk_app

    return deadhand_gtk_app.DeadHandStudioWindow


def describe_studio_runtime() -> dict[str, Any]:
    """Returns diagnostic capabilities for `deadhand_studio.py --headless-check`."""
    studio_html = BASE_DIR / "ui" / "studio_app.html"
    gtk_css = BASE_DIR / "ui" / "gtk_dark.css"
    gtk_ready = can_use_native_gtk_studio()
    return {
        "ok": studio_html.is_file() and gtk_css.is_file(),
        "product": "DEADHAND Recon & AppSec Studio",
        "version": DEADHAND_STUDIO_VERSION,
        "platform": sys.platform,
        "native_gtk_available": gtk_ready,
        "selected_surface": "gtk3-webkit2" if gtk_ready else "browser-studio-loopback",
        "studio_html_bytes": studio_html.stat().st_size if studio_html.is_file() else 0,
    }


def launch_native_gtk_studio() -> int:
    """Starts the native GTK3 + WebKit2 desktop Studio window."""
    from gi.repository import Gtk

    win_cls = get_deadhand_studio_window_class()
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
                "[DEADHAND-Studio] GTK3/X11/Wayland session unavailable; falling back to Browser Studio (--ui).\n"
            )
            cleaned = [a for a in args if a != "--gtk"]
            import deadhand_cli

            sys.argv = [str(BASE_DIR / "deadhand_cli.py"), "--ui", *cleaned]
            return int(deadhand_cli.main() or 0)
        return launch_native_gtk_studio()

    if any(a in ("--ui", "--browser", "--browser-ui") for a in args) or (args and args[0] == "ui"):
        cleaned = [a for a in args if a not in ("--browser", "--browser-ui")]
        if cleaned and cleaned[0] == "ui":
            cleaned = cleaned[1:]
        if "--ui" not in cleaned:
            cleaned.insert(0, "--ui")
        import deadhand_cli

        sys.argv = [str(BASE_DIR / "deadhand_cli.py"), *cleaned]
        return int(deadhand_cli.main() or 0)

    cli_subcmds = {"audit", "doctor", "version", "benchmark", "intel-status", "projects", "list-projects", "scan"}
    if args and (args[0].startswith("-") or args[0] in cli_subcmds):
        import deadhand_cli

        sys.argv = [str(BASE_DIR / "deadhand_cli.py"), *args]
        return int(deadhand_cli.main() or 0)

    if can_use_native_gtk_studio():
        return launch_native_gtk_studio()

    import deadhand_cli

    sys.argv = [str(BASE_DIR / "deadhand_cli.py"), "--ui", *args]
    return int(deadhand_cli.main() or 0)


if __name__ == "__main__":
    raise SystemExit(main())
