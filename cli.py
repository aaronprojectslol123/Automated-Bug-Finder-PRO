import argparse
import sys
from history import compare, get_scan, list_scans
from reporting import save_html, save_json, save_pdf
from scanner import scan_target

BANNER = "=== AUTOMATED BUG FINDER 2.0 ===  authorized testing only"


def main(argv=None):
    parser = argparse.ArgumentParser(description=BANNER)
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="passive scan")
    scan.add_argument("--url", required=True)
    scan.add_argument("--mode", choices=["passive"], default="passive")
    scan.add_argument("--max-pages", type=int, default=10)
    scan.add_argument("--timeout", type=float, default=8)
    scan.add_argument("--delay", type=float, default=0.2, help="seconds between requests (min 0.1)")
    sub.add_parser("history", help="list past scans")
    report = sub.add_parser("report", help="export a saved scan")
    report.add_argument("--format", choices=["json", "html", "pdf"], default="html")
    report.add_argument("--id", type=int)
    diff = sub.add_parser("compare", help="compare two scans")
    diff.add_argument("old", type=int)
    diff.add_argument("new", type=int)
    args = parser.parse_args(argv)

    try:
        if args.command == "scan":
            print(BANNER)
            result = scan_target(args.url, args.max_pages, args.timeout, args.delay,
                                 lambda n, total, url: print(f"[{n}/{total}] {url}"))
            for f in result["findings"]:
                print(f"[{f['severity']:<6}] {f['title']} ({len(f['affected_urls'])} URL)")
            print(f"Scan #{result['scan_id']}: {len(result['findings'])} findings. JSON: reports/scan_report.json")
        elif args.command == "history":
            for scan_id, created, target, count in list_scans():
                print(f"#{scan_id}  {created[:19]}  {count} findings  {target}")
        elif args.command == "compare":
            for group, items in compare(args.old, args.new).items():
                print(f"{group.upper()} ({len(items)})")
                for title, detail in items:
                    print(f"  {title}: {detail}")
        else:
            saved = get_scan(args.id)
            if not saved:
                raise ValueError("No such scan. Run a scan first.")
            save = {"json": save_json, "html": save_html, "pdf": save_pdf}[args.format]
            print(f"Report saved: {save(saved)}")
    except KeyboardInterrupt:
        print("Cancelled.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
