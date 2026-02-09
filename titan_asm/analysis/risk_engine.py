class RiskEngine:
    def __init__(self):
        self.risk_summary = {
            "high": 0,
            "medium": 0,
            "low": 0
        }

    def assess_asset(self, asset_data):
        score = 0
        risk_level = "Low"
        reasons = []

        # Check Open Ports
        high_risk_ports = [21, 23, 3389, 445, 1433, 3306, 5432, 6379] # FTP, Telnet, RDP, SMB, MSSQL, MySQL, Postgres, Redis
        ports_list = asset_data.get("ports", [])
        
        # Build a set of confirmed port numbers for quick lookup
        confirmed_ports = {p['port'] for p in ports_list if p.get('state') == 'Confirmed'}
        
        for port_info in ports_list:
            port = port_info['port']
            state = port_info.get('state', 'Unknown')
            
            # Only Confirmed services contribute full risk weight
            if state == 'Confirmed':
                if port in high_risk_ports:
                    score += 30
                    reasons.append(f"High Risk Port Confirmed: {port}")
                else:
                    score += 5
            elif state == 'Unvalidated': # Was 'Reachable' before, now 'Unvalidated' from PortScanner
                # Unconfirmed findings should affect confidence, not risk
                # Score impact: 0
                reasons.append(f"Unvalidated Reachable Port: {port} (Potential FP)")
                # score += 0 # Explicitly 0

        # Check Web Data
        web_data_list = asset_data.get("web", [])
        for web_data in web_data_list:
            # We trust web data if we got a response (status_code is present)
            if not web_data.get("status_code"):
                continue

            # Unencrypted HTTP
            # Logic: If port 80 is confirmed open and we didn't find 443 confirmed open?
            # Or if this specific web service is http.
            if web_data.get("scheme") == "http":
                # Check if we also have https on 443 for this asset
                # Use simple check: is there any https result with status code?
                has_https = any(w.get("scheme") == "https" and w.get("status_code") for w in web_data_list)
                if not has_https:
                    score += 20
                    reasons.append("Unencrypted HTTP Service")
            
            missing_headers = web_data.get("missing_headers", [])
            if missing_headers:
                score += len(missing_headers) * 2
                reasons.append(f"Missing {len(missing_headers)} Security Headers ({web_data['url']})")

            ssl_info = web_data.get("ssl_info")
            if ssl_info and isinstance(ssl_info, str) and "Error" in ssl_info:
                 score += 10
                 reasons.append(f"SSL Error: {ssl_info}")

        # Determine Level
        if score >= 50:
            risk_level = "High"
            self.risk_summary["high"] += 1
        elif score >= 20:
            risk_level = "Medium"
            self.risk_summary["medium"] += 1
        else:
            risk_level = "Low"
            self.risk_summary["low"] += 1
            
        return {
            "score": score,
            "level": risk_level,
            "reasons": reasons
        }
