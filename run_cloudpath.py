#!/usr/bin/env python3
import argparse
import os
import sys

from cloudpath.analyzer import CloudPathAnalyzer
from cloudpath.reporter import CloudPathReporter
from cloudpath.soar_bridge import CloudPathSOARBridge

def main():
    parser = argparse.ArgumentParser(description="CloudPath: IAM Attack-Path & Privilege Escalation Auditor")
    parser.add_argument(
        "--input",
        type=str,
        default=os.path.join(os.path.dirname(__file__), "fixtures", "cloudgoat_iam_privesc.json"),
        help="Path to aws iam get-account-authorization-details JSON output"
    )
    parser.add_argument(
        "--credential-report",
        help="CSV from aws iam get-credential-report; supplies MFA status and access-key age",
    )
    parser.add_argument("--live", action="store_true",
                        help="Collect from AWS with the current credentials (read-only; SecurityAudit is enough)")
    parser.add_argument("--profile", help="AWS profile for --live")
    parser.add_argument("--region", help="Region for --live's Lambda and EC2 inventory")
    parser.add_argument("--save", help="With --live, write the collected data to this JSON file for later runs")
    parser.add_argument("--json", metavar="PATH", help="Write the full results as JSON (what nist-csf-assessment --evidence reads)")
    parser.add_argument("--report", action="store_true", help="Generate Markdown audit report in reports/ directory")
    parser.add_argument("--soar", action="store_true", help="Forward critical escalation paths to Aegis-SOAR webhook")
    parser.add_argument("--serve", action="store_true", help="Launch CloudPath API server")
    parser.add_argument("--port", type=int, default=8083, help="Port for API server (default: 8083)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1; use 0.0.0.0 to expose it)")
    args = parser.parse_args()

    if args.live:
        try:
            from cloudpath.live import collect
            data, report, notes = collect(profile=args.profile, region=args.region)
        except ImportError:
            sys.exit("--live needs boto3: pip install boto3")
        except Exception as e:  # botocore raises many types; none should print a traceback with request details
            sys.exit(f"Error: could not read IAM from AWS: {type(e).__name__}: {e}")
        for note in notes:
            print(f"[!] {note}")
        if args.save:
            import json
            with open(args.save, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, default=str)
            if report:
                with open(os.path.splitext(args.save)[0] + "-credential-report.csv", "w", encoding="utf-8") as f:
                    f.write(report)
            print(f"[*] Collected data saved to {args.save}")
        analyzer = CloudPathAnalyzer(data, credential_report=report)
    else:
        if not os.path.exists(args.input):
            print(f"Error: input file {args.input} does not exist.")
            sys.exit(1)
        analyzer = CloudPathAnalyzer.from_file(args.input, credential_report_path=args.credential_report)
    results = analyzer.analyze()

    reporter = CloudPathReporter(results)
    reporter.print_cli_summary()

    if args.json:
        import json
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, default=str)
        print(f"[*] Results written to: {args.json}")

    if args.report:
        report_path = reporter.generate_markdown_report()
        print(f"[*] Audit report written to: {report_path}")

    if args.soar:
        bridge = CloudPathSOARBridge()
        dispatched = bridge.dispatch_critical_escalations(results["escalation_paths"])
        print(f"[*] Forwarded {len(dispatched)} critical escalation findings to Aegis-SOAR.")
        for d in dispatched:
            print(f"    - {d['rule_id']}: {d['status']}")

    if args.serve:
        import uvicorn
        from fastapi import FastAPI
        api_app = FastAPI(title="CloudPath IAM Attack-Path Auditor API", version="1.0.0")
        
        @api_app.get("/api/analysis")
        def get_analysis():
            return results

        @api_app.get("/api/paths")
        def get_paths():
            return results["escalation_paths"]

        @api_app.get("/api/hygiene")
        def get_hygiene():
            return results["hygiene_findings"]

        print(f"[*] Starting CloudPath API on http://{args.host}:{args.port}...")
        uvicorn.run(api_app, host=args.host, port=args.port, log_level="warning")

if __name__ == "__main__":
    main()
