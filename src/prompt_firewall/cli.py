from __future__ import annotations

import argparse
import json
from pathlib import Path
from .core import sanitize_text, scan_text, to_sarif

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="prompt-firewall", description="Offline prompt-injection & smuggling analyzer.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="Scan a text file for prompt-injection risks")
    sc.add_argument("path", help="Path to prompt/RAG text file")
    sc.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    sc.add_argument("--fail-score", type=int, default=50, help="Exit 1 if risk score >= threshold")

    sn = sub.add_parser("sanitize", help="Strip invisible Unicode and neutralize delimiter tags")
    sn.add_argument("path", help="Path to input text file")

    args = p.parse_args(argv)
    text = Path(args.path).read_text(encoding="utf-8")
    if args.cmd == "sanitize":
        print(sanitize_text(text), end="")
        return 0
    res = scan_text(text)
    if args.format == "json":
        print(json.dumps(res, indent=2))
    elif args.format == "sarif":
        print(json.dumps(to_sarif(res, uri=args.path), indent=2))
    else:
        print(f"Risk Score: {res['score']}/100 ({res['verdict']}) | Findings: {res['count']}")
        for f in res["findings"]:
            print(f"  [{f['severity']}] {f['rule_id']} L{f['line']}:C{f['col']} — {f['message']}")
    return 1 if res["score"] >= args.fail_score else 0
