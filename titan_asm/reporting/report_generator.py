import json
import os
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

class ReportGenerator:
    def __init__(self, output_dir="reports"):
        self.output_dir = output_dir
        if not os.path.exists(output_dir):
            os.makedirs(output_dir)
        self.console = Console()

    def generate_terminal_report(self, results, risk_summary):
        self.console.print(Panel.fit("TitanASM - Attack Surface Report", style="bold blue"))
        
        # Executive Summary
        self.console.print(f"[bold]Total Assets Discovered:[/bold] {len(results)}")
        self.console.print(f"[bold red]High Risk:[/bold red] {risk_summary['high']} | [bold yellow]Medium Risk:[/bold yellow] {risk_summary['medium']} | [bold green]Low Risk:[/bold green] {risk_summary['low']}")
        
        # Disclaimer
        self.console.print("\n[dim]Note: Unconfirmed ports indicate network reachability only and do not represent validated service exposure.[/dim]")
        
        # Asset Table
        table = Table(title="Asset Risk Breakdown")
        table.add_column("Asset", style="cyan")
        table.add_column("IP", style="magenta")
        table.add_column("Context", style="yellow")
        table.add_column("Risk Level", style="bold")
        table.add_column("Confirmed Ports")
        table.add_column("Unconfirmed Ports (FPs?)", style="dim")
        
        for asset in results:
            risk_color = "green"
            if asset['risk']['level'] == 'High':
                risk_color = "red"
            elif asset['risk']['level'] == 'Medium':
                risk_color = "yellow"
            
            ports_list = asset.get('ports', [])
            confirmed_ports = [str(p['port']) for p in ports_list if p.get('state') == 'Confirmed']
            # Changed from 'Reachable' to 'Unvalidated' to match new state
            unconfirmed_ports = [str(p['port']) for p in ports_list if p.get('state') == 'Unvalidated']
            
            context = asset.get('context') or ""
            
            table.add_row(
                asset['target'], 
                asset.get('ip', 'N/A'),
                context,
                f"[{risk_color}]{asset['risk']['level']}[/{risk_color}]", 
                ", ".join(confirmed_ports),
                ", ".join(unconfirmed_ports)
            )
            
        self.console.print(table)
        
        # Recommendations
        self.console.print("\n[bold]Defensive Recommendations:[/bold]")
        recommendations = set()
        for asset in results:
            # Add general recommendation if shared infrastructure
            if asset.get("context") == "Shared Infrastructure":
                recommendations.add("Target uses shared CDN/Cloud infrastructure; non-web ports may be artifacts/ghosts.")
                
            for reason in asset['risk']['reasons']:
                if "High Risk Port" in reason:
                    recommendations.add("Close or firewall high-risk management ports (RDP, SSH, SMB) from public access.")
                if "Unencrypted" in reason:
                    recommendations.add("Enforce TLS/SSL for all web services; redirect HTTP to HTTPS.")
                if "Missing" in reason and "Headers" in reason:
                    recommendations.add("Implement security headers (HSTS, CSP, X-Frame-Options) to mitigate web attacks.")
                if "SSL Error" in reason:
                    recommendations.add("Fix SSL configuration errors.")

        for rec in recommendations:
            self.console.print(f"- {rec}")

    def generate_json_report(self, new_results):
        filepath = os.path.join(self.output_dir, "titan_asm_report.json")
        existing_data = []
        
        # Load existing data
        if os.path.exists(filepath):
            try:
                with open(filepath, "r") as f:
                    existing_data = json.load(f)
            except json.JSONDecodeError:
                pass
        
        # Merge results: Update existing targets, append new ones
        # Using a dictionary map for easy update
        data_map = {item['target']: item for item in existing_data}
        
        for result in new_results:
            data_map[result['target']] = result
            
        merged_results = list(data_map.values())
        
        with open(filepath, "w") as f:
            json.dump(merged_results, f, indent=4)
            
        print(f"[*] JSON Report updated at {filepath}")
        return merged_results

    def generate_html_report(self, results):
        # NOTE: results passed here should be the merged results from generate_json_report
        
        # Basic HTML template
        html_content = """
        <html>
        <head>
            <title>TitanASM Report</title>
            <style>
                body { font-family: Arial, sans-serif; margin: 20px; }
                table { border-collapse: collapse; width: 100%; }
                th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
                th { background-color: #f2f2f2; }
                .high { color: red; font-weight: bold; }
                .medium { color: orange; font-weight: bold; }
                .low { color: green; font-weight: bold; }
                .dim { color: #888; }
                .note { font-style: italic; color: #666; margin-bottom: 20px; }
            </style>
        </head>
        <body>
            <h1>TitanASM - Attack Surface Report</h1>
            <h2>Executive Summary</h2>
            <p>Total Assets: """ + str(len(results)) + """</p>
            <p class="note">Unconfirmed ports indicate network reachability only and do not represent validated service exposure.</p>
            
            <h2>Asset Details</h2>
            <table>
                <tr>
                    <th>Target</th>
                    <th>IP</th>
                    <th>Context</th>
                    <th>Risk Level</th>
                    <th>Confirmed Ports</th>
                    <th>Unconfirmed Ports (Potential FPs)</th>
                    <th>Issues</th>
                </tr>
        """
        
        for asset in results:
            risk_class = asset['risk']['level'].lower()
            
            ports_list = asset.get('ports', [])
            confirmed_ports = [str(p['port']) for p in ports_list if p.get('state') == 'Confirmed']
            # Changed from 'Reachable' to 'Unvalidated'
            unconfirmed_ports = [str(p['port']) for p in ports_list if p.get('state') == 'Unvalidated']
            
            context = asset.get('context') or ""
            
            html_content += f"""
                <tr>
                    <td>{asset['target']}</td>
                    <td>{asset.get('ip', 'N/A')}</td>
                    <td>{context}</td>
                    <td class="{risk_class}">{asset['risk']['level']}</td>
                    <td>{", ".join(confirmed_ports)}</td>
                    <td class="dim">{", ".join(unconfirmed_ports)}</td>
                    <td>{", ".join(asset['risk']['reasons'])}</td>
                </tr>
            """
            
        html_content += """
            </table>
        </body>
        </html>
        """
        
        filepath = os.path.join(self.output_dir, "titan_asm_report.html")
        with open(filepath, "w") as f:
            f.write(html_content)
        print(f"[*] HTML Report updated at {filepath}")
