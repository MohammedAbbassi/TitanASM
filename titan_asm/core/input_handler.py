import argparse
import ipaddress
import csv
import os

class InputHandler:
    def __init__(self):
        self.parser = self._setup_parser()

    def _setup_parser(self):
        parser = argparse.ArgumentParser(description="TitanASM - Attack Surface Mapper")
        group = parser.add_mutually_exclusive_group(required=True)
        group.add_argument("-d", "--domain", help="Target Domain (e.g., example.com)")
        group.add_argument("-i", "--ip-range", help="Target IP Range (e.g., 192.168.1.0/24)")
        group.add_argument("-l", "--list", help="Path to CSV list of assets")
        
        parser.add_argument("-o", "--output", help="Output directory", default="reports")
        parser.add_argument("--format", help="Output format (json, html, md, all)", default="all")
        return parser

    def parse_args(self):
        return self.parser.parse_args()

    def validate_target(self, args):
        targets = []
        if args.domain:
            targets.append({"type": "domain", "value": args.domain})
        elif args.ip_range:
            try:
                ipaddress.ip_network(args.ip_range, strict=False)
                targets.append({"type": "ip_range", "value": args.ip_range})
            except ValueError:
                raise ValueError("Invalid IP range format.")
        elif args.list:
            if not os.path.exists(args.list):
                raise FileNotFoundError(f"File not found: {args.list}")
            # simple CSV parsing
            with open(args.list, 'r') as f:
                reader = csv.reader(f)
                for row in reader:
                    if row:
                        # simple heuristic to detect type
                        val = row[0].strip()
                        try:
                            ipaddress.ip_address(val)
                            targets.append({"type": "ip", "value": val})
                        except ValueError:
                            targets.append({"type": "domain", "value": val})
        return targets
