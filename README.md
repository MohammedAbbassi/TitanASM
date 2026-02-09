# TitanASM - Attack Surface Mapper

TitanASM is a Python-based reconnaissance and attack-surface mapping tool designed for red teams to identify and prioritize exposed assets during the pre-engagement phase. It emphasizes evidence-based risk assessment, distinguishing between merely reachable ports and confirmed services.

## 🚀 Key Features

*   **Flexible Input:** Supports single domains, IP ranges (CIDR), or CSV asset lists.
*   **Modular Reconnaissance:**
    *   **DNS Recon:** Enumerates records (A, MX, NS, TXT) and checks for zone transfers.
    *   **Port Scanning:** fast, concurrent TCP scanning with service state validation.
    *   **Web Recon:** Analyzes HTTP/S services for security headers, SSL/TLS configuration, and redirects.
*   **Intelligent Risk Scoring:**
    *   **Evidence-Based:** Only *Confirmed* services (banner grabbed or HTTP response) contribute to the risk score.
    *   **State Validation:** Distinguishes between `Confirmed` (validated protocol) and `Unvalidated` (reachable but no response) ports.
    *   **False Positive Reduction:** Unvalidated ports are flagged as potential false positives and do not inflate risk scores.
    *   **Context Awareness:** Detects shared infrastructure (CDNs/Cloud) to reduce noise.
*   **Multi-Format Reporting:**
    *   **Terminal:** Rich, colored summary with risk breakdown.
    *   **JSON:** Structured output for SIEM or automation integration.
    *   **HTML:** Easy-to-read report for stakeholders.

## 🛠️ Installation

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/yourusername/TitanASM.git
    cd TitanASM
    ```

2.  **Install dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

## 💻 Usage

TitanASM is a CLI tool. Run it using `python main.py`.

### Basic Command
```bash
python main.py -d example.com
```

### Options
*   `-d`, `--domain`: Target domain (e.g., `example.com`).
*   `-i`, `--ip`: Target IP or CIDR range (e.g., `192.168.1.1` or `192.168.1.0/24`).
*   `-l`, `--list`: Path to a CSV file containing a list of assets.
*   `-o`, `--output`: Output directory for reports (default: `reports`).
*   `-f`, `--format`: Report format (`json`, `html`, or `all`). Default is `all`.

### Examples

**Scan a single domain:**
```bash
python main.py -d scanme.nmap.org
```

**Scan an IP range:**
```bash
python main.py -i 45.33.32.0/24
```

**Scan from a CSV list:**
```bash
python main.py -l assets.csv
```

## 📊 Risk Methodology

TitanASM calculates a risk score for each asset based on *Confirmed* findings only:

*   **High Risk (+30):** Confirmed high-risk management services (RDP, SSH, SMB, Telnet).
*   **Medium Risk (+10):** Validated services with missing security headers, weak SSL, or known vulnerabilities.
*   **Low Risk (+1/5):** Standard exposed services (HTTP/S) with proper configuration.
*   **Unvalidated (+0):** Ports that are open/reachable but return no data are logged but add **zero** risk score.

## 📂 Project Structure

```
TitanASM/
├── main.py                 # Entry point
├── requirements.txt        # Dependencies
├── titan_asm/
│   ├── analysis/           # Risk calculation logic
│   │   └── risk_engine.py
│   ├── core/               # Core logic
│   │   ├── input_handler.py
│   │   └── orchestrator.py
│   ├── modules/            # Reconnaissance modules
│   │   ├── dns_recon.py
│   │   ├── port_scan.py
│   │   └── web_recon.py
│   └── reporting/          # Report generation
│       └── report_generator.py
└── reports/                # Generated reports
```

## ⚠️ Disclaimer

This tool is intended for legal security assessments and educational purposes only. The user is responsible for ensuring they have permission to scan the target networks. The authors assume no liability for misuse.
