import socket
import concurrent.futures

class PortScanner:
    def __init__(self, target, ports=None):
        self.target = target
        # Top common ports
        self.ports = ports if ports else [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443]
        self.results = []

    def scan_port(self, port):
        result = {
            "port": port,
            "state": "Closed",
            "service": "Unknown",
            "banner": None
        }
        try:
            # 1. TCP connect
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1.5)
                conn_result = s.connect_ex((self.target, port))
                
                if conn_result == 0:
                    # 2. Mark port as Candidate (initially Unvalidated)
                    result["state"] = "Unvalidated"
                    
                    # 3. If validator exists for this port:
                    # For non-HTTP ports, we try a simple banner grab validator here.
                    # HTTP ports (80, 443, 8080, 8443) are validated by WebRecon later.
                    
                    if port in [80, 443, 8080, 8443]:
                         # Validator exists externally (WebRecon)
                         # Leave as Unvalidated for now, Orchestrator will upgrade if WebRecon succeeds
                         pass
                    else:
                        # Internal Validator: Banner Grab
                        try:
                            # Try receiving first (Service initiated)
                            try:
                                banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
                                if banner:
                                    result["banner"] = banner
                                    result["state"] = "Confirmed"
                            except socket.timeout:
                                pass # Proceed to probe

                            # If still unconfirmed, try sending a probe (Client initiated)
                            if result["state"] != "Confirmed":
                                # For SSH specifically, or generic
                                probe = b"\n" 
                                s.send(probe)
                                try:
                                    banner = s.recv(1024).decode('utf-8', errors='ignore').strip()
                                    if banner:
                                        result["banner"] = banner
                                        result["state"] = "Confirmed"
                                except socket.timeout:
                                    pass
                                    
                        except Exception:
                            # Validator failed -> remains Unvalidated
                            pass
                        
                    return result
        except:
            pass
        return None

    def scan(self):
        print(f"[*] Scanning ports on {self.target}")
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            future_to_port = {executor.submit(self.scan_port, port): port for port in self.ports}
            for future in concurrent.futures.as_completed(future_to_port):
                res = future.result()
                if res:
                    self.results.append(res)
        
        # Sort by port
        self.results.sort(key=lambda x: x["port"])
        return self.results
