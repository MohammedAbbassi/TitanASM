import requests
import ssl
import socket
import warnings
from urllib.parse import urlparse

# Suppress InsecureRequestWarning
warnings.filterwarnings("ignore")

class WebRecon:
    def __init__(self, target, port=80):
        self.target = target
        self.port = port
        self.scheme = "https" if port in [443, 8443] else "http"
        self.url = f"{self.scheme}://{self.target}:{self.port}"
        self.results = {
            "url": self.url,
            "scheme": self.scheme,
            "headers": {},
            "missing_headers": [],
            "ssl_info": None,
            "status_code": None,
            "redirect_history": []
        }

    def analyze(self):
        print(f"[*] Analyzing Web {self.url}")
        try:
            # Treat successful HTTP response (including redirects) as confirmation
            # allow_redirects=True is default, but explicit for clarity
            # verify=False to ignore self-signed certs (common in internal/dev)
            response = requests.get(self.url, timeout=5, verify=False, allow_redirects=True)
            
            self.results["status_code"] = response.status_code
            self.results["headers"] = dict(response.headers)
            self.results["redirect_history"] = [r.status_code for r in response.history]
            
            self.check_security_headers(response.headers)
            
            if self.scheme == "https":
                self.check_ssl()
                
        except requests.exceptions.RequestException as e:
            # print(f"[-] Web recon failed for {self.url}: {e}")
            pass
        except Exception as e:
            # print(f"[-] Error: {e}")
            pass
            
        return self.results

    def check_security_headers(self, headers):
        security_headers = [
            "Strict-Transport-Security",
            "Content-Security-Policy",
            "X-Frame-Options",
            "X-Content-Type-Options",
            "X-XSS-Protection"
        ]
        # Case insensitive check
        headers_lower = {k.lower(): v for k, v in headers.items()}
        for header in security_headers:
            if header.lower() not in headers_lower:
                self.results["missing_headers"].append(header)

    def check_ssl(self):
        try:
            context = ssl.create_default_context()
            # SNI support is enabled by default in create_default_context
            # check_hostname=False allows connecting to IP but validating hostname in cert manually if needed
            # For recon, we just want to know if SSL handshake works
            context.check_hostname = False 
            context.verify_mode = ssl.CERT_NONE 
            
            with socket.create_connection((self.target, self.port), timeout=5) as sock:
                # server_hostname argument enables SNI
                with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                    self.results["ssl_info"] = {
                        "version": ssock.version(),
                        "cipher": ssock.cipher()
                    }
        except Exception as e:
             self.results["ssl_info"] = f"Error: {e}"
