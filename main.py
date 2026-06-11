"""
WinScout - Windows Security Scanner
Entry point
"""

import sys
import argparse
from core.engine import ScanEngine
from core.display import Display


def parse_args():
    parser = argparse.ArgumentParser(
        description="WinScout - Windows Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py                    # Full scan
  python main.py --scan users       # Scan only users & privileges
  python main.py --scan firewall    # Scan only firewall & ports
  python main.py --scan processes   # Scan only services & processes
  python main.py --verbose          # Verbose output
        """
    )
    parser.add_argument(
        "--scan",
        choices=["users", "firewall", "processes", "all"],
        default="all",
        help="Which scan module to run (default: all)"
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Show detailed output for each check"
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output"
    )
    return parser.parse_args()


def main():
    args = parse_args()

    display = Display(use_color=not args.no_color, verbose=args.verbose)
    display.banner()

    engine = ScanEngine(display=display, verbose=args.verbose)

    modules = {
        "users":     engine.run_users_scan,
        "firewall":  engine.run_firewall_scan,
        "processes": engine.run_processes_scan,
    }

    if args.scan == "all":
        results = engine.run_all()
    else:
        results = modules[args.scan]()

    display.final_report(results)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Scan interrupted by user.")
        sys.exit(0)
