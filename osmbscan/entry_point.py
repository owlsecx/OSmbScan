from __future__ import annotations

import atexit
import os
import signal
import sys
import threading
import traceback
from pathlib import Path

from .cli import cli_main
from .colours import C, color
from .config import CONFIG, _APP_DIR
from .menu import main_menu

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════

def single_interrupt() -> None:
    """Make one Ctrl+C count once.

    A packaged program receives it twice, and the second one would break off
    the clean-up that the first one started."""
    armed = True

    def rearm():
        nonlocal armed
        armed = True

    def handler(signum, frame):
        nonlocal armed
        if not armed:           # the second one arrives while the first is raised
            return
        armed = False
        timer = threading.Timer(0.7, rearm)
        timer.daemon = True
        timer.start()
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, handler)
    atexit.register(signal.signal, signal.SIGINT, signal.SIG_IGN)


def main() -> None:
    single_interrupt()
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
        except Exception as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            if os.environ.get("OSMBSCAN_DEBUG"):
                traceback.print_exc()
            sys.exit(1)
    else:
        try:
            # Ensure save dir exists quietly
            try:
                Path(CONFIG.get("save_dir", str(_APP_DIR))).expanduser().mkdir(
                    parents=True, exist_ok=True)
            except OSError:
                pass
            main_menu()
        except KeyboardInterrupt:
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)
