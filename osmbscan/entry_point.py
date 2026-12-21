from __future__ import annotations

import os
import sys
import traceback
from pathlib import Path

from .cli import cli_main
from .colours import C, color
from .config import CONFIG, _APP_DIR
from .menu import main_menu

# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════

def main() -> None:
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
