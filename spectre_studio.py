#!/usr/bin/env python3
"""
SPECTRE Universal Studio Entrypoint
===================================
Launches the native GTK3 + WebKit2 desktop workstation on Linux graphical
sessions when available, and automatically falls back to the cross-platform
loopback Browser Studio UI (`spectre_cli.py --ui`) on macOS, Windows, or
headless/minimal Linux systems without GTK3/WebKit2 bindings.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))


def _can_use_native_gtk_studio() -> bool:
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


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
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

    if _can_use_native_gtk_studio():
        import apex_gtk_app
        from gi.repository import Gtk

        win = apex_gtk_app.SpectreStudioWindow()
        win.connect("destroy", Gtk.main_quit)
        win.show_all()
        win.present()
        Gtk.main()
        return 0

    import spectre_cli

    sys.argv = [str(BASE_DIR / "spectre_cli.py"), "--ui", *args]
    return int(spectre_cli.main() or 0)


if __name__ == "__main__":
    raise SystemExit(main())
