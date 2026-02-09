import dns.resolver
import dns.zone
import dns.query
import socket

class DNSRecon:
    def __init__(self, domain):
        self.domain = domain
        self.records = {}

    def enumerate(self):
        print(f"[*] Starting DNS Recon for {self.domain}")
        record_types = ['A', 'AAAA', 'MX', 'NS', 'TXT']
        
        for r_type in record_types:
            try:
                answers = dns.resolver.resolve(self.domain, r_type)
                self.records[r_type] = [r.to_text() for r in answers]
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.LifetimeTimeout):
                continue
            except Exception as e:
                print(f"[-] Error querying {r_type}: {e}")

        # Attempt Zone Transfer
        self.check_zone_transfer()
        return self.records

    def check_zone_transfer(self):
        if 'NS' in self.records:
            for ns in self.records['NS']:
                # ns string often has a trailing dot
                ns_target = ns.rstrip('.')
                try:
                    ns_ip = socket.gethostbyname(ns_target)
                    # Set a short timeout for zone transfer
                    z = dns.zone.from_xfr(dns.query.xfr(ns_ip, self.domain, lifetime=5))
                    if z:
                        print(f"[!] Zone Transfer Successful on {ns_target}")
                        self.records['AXFR'] = [str(n) for n in z.nodes.keys()]
                except Exception:
                    # Likely failed, which is good security
                    pass
