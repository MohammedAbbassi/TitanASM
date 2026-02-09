from titan_asm.modules.dns_recon import DNSRecon
from titan_asm.modules.port_scan import PortScanner
from titan_asm.modules.web_recon import WebRecon
from titan_asm.analysis.risk_engine import RiskEngine
from titan_asm.reporting.report_generator import ReportGenerator
import socket

class Orchestrator:
    def __init__(self, targets=None, output_dir="reports", format="all"):
        self.targets = targets or []
        self.output_dir = output_dir
        self.format = format
        self.results = []
        self.risk_engine = RiskEngine()
        self.reporter = ReportGenerator(output_dir)
        
        # Known CDNs / Cloud Providers
        self.known_major_providers = [
            "cloudflare", "cloudfront", "akamai", "fastly", "azure", "aws", "google", "cdn"
        ]

    def run(self, new_targets=None):
        targets_to_scan = new_targets if new_targets else self.targets
        print(f"[*] Starting Scan on {len(targets_to_scan)} targets")
        
        current_run_results = []

        for target in targets_to_scan:
            asset_result = {
                "target": target["value"],
                "type": target["type"],
                "ip": None,
                "context": None, # For Shared Infrastructure / CDN
                "dns": {},
                "ports": [],
                "web": [],
                "risk": {}
            }
            
            # 1. DNS / IP Resolution
            if target["type"] == "domain":
                try:
                    asset_result["ip"] = socket.gethostbyname(target["value"])
                    dns_recon = DNSRecon(target["value"])
                    asset_result["dns"] = dns_recon.enumerate()
                    
                    # CDN / Shared Infrastructure Heuristic
                    # Check CNAMEs or other DNS records for known provider keywords
                    for record_type, records in asset_result["dns"].items():
                        for record in records:
                            if any(provider in record.lower() for provider in self.known_major_providers):
                                asset_result["context"] = "Shared Infrastructure"
                                break
                        if asset_result["context"]:
                            break

                except Exception as e:
                    print(f"[-] Could not resolve {target['value']}: {e}")
                    pass
            elif target["type"] == "ip" or target["type"] == "ip_range":
                asset_result["ip"] = target["value"]
                
            target_ip = asset_result["ip"]
            if target_ip:
                # 2. Port Scan
                scanner = PortScanner(target_ip)
                scan_results = scanner.scan()
                asset_result["ports"] = scan_results
                
                # 3. Web Recon
                for port_info in scan_results:
                    port = port_info["port"]
                    if port in [80, 443, 8080, 8443]:
                        web_recon = WebRecon(target["value"] if target["type"] == "domain" else target_ip, port)
                        web_data = web_recon.analyze()
                        
                        # If Web Recon succeeds (status code present), upgrade port state to Confirmed
                        if web_data.get("status_code"):
                            port_info["state"] = "Confirmed"
                            port_info["service"] = "HTTP/S"
                            port_info["banner"] = f"Status: {web_data['status_code']} Server: {web_data['headers'].get('Server', 'Unknown')}"
                            
                        asset_result["web"].append(web_data)
                        
            # 4. Risk Analysis
            risk_assessment = self.risk_engine.assess_asset(asset_result)
            asset_result["risk"] = risk_assessment
            
            self.results.append(asset_result)
            current_run_results.append(asset_result)
            
        # 5. Reporting (Pass only current run results to reporter, reporter handles merging)
        self.generate_reports(current_run_results)

    def generate_reports(self, current_results):
        self.reporter.generate_terminal_report(current_results, self.risk_engine.risk_summary)
        
        merged_results = current_results
        if self.format in ["json", "all"]:
            # generate_json_report now returns the merged full list
            merged_results = self.reporter.generate_json_report(current_results)
        
        if self.format in ["html", "all"]:
            # generate_html_report now expects the full list
            self.reporter.generate_html_report(merged_results)
