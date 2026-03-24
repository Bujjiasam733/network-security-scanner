import argparse
import sys
from scanner import scan_target, get_local_ip
from report import print_banner, print_results, save_report

def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Network Security Scanner",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Target IP or hostname"
    )
    parser.add_argument(
        "-t", "--type",
        choices=["quick", "basic", "full"],
        default="basic",
        help="quick  = top 100 ports\nbasic  = ports 1-1024 + service detection\nfull   = ports 1-1024 + OS detection"
    )
    parser.add_argument(
        "-s", "--save",
        action="store_true",
        help="Save report as JSON to reports/"
    )
    parser.add_argument(
        "--myip",
        action="store_true",
        help="Show local IP address"
    )
    return parser.parse_args()

def main():
    print_banner()
    args = parse_arguments()

    if args.myip:
        print(f"  Local IP: {get_local_ip()}")
        sys.exit(0)

    if not args.target:
        print("  No target given. Scanning localhost.")
        args.target = "127.0.0.1"

    results = scan_target(args.target, scan_type=args.type)
    print_results(results)

    if args.save:
        save_report(results)

    print("\n  Done.\n")

if __name__ == "__main__":
    main()
