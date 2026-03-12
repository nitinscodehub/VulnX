🔍 VulnX – Web Vulnerability Scanner
Professional GUI Tool for Security Testing

<img width="1920" height="975" alt="Screenshot From 2026-03-12 16-01-46" src="https://github.com/user-attachments/assets/8c78c9ad-ba0b-4db4-8586-586d734975aa" />


📌 Overview

VulnX is a lightweight and user-friendly web vulnerability scanner with a graphical interface.
It helps security students, developers, and ethical hackers detect common web vulnerabilities in websites during security testing.

The tool scans a target URL and checks for multiple vulnerability patterns while displaying results in a clean GUI dashboard.

This project is created as a cybersecurity learning and research project.

🎯 Features

🔎 Web Vulnerability Detection

Cross-Site Scripting (XSS)

SQL Injection

Authentication flaws

Security header misconfigurations

🖥 GUI Interface

Built with CustomTkinter

Real-time console output

Simple scan controls

📊 Scan Reports

Vulnerability summary

Severity categorization

Exportable scan results

⚡ Fast Scanning

Lightweight Python modules

Quick vulnerability checks

Easy configuration

🖥 GUI Preview
┌─────────────────────────────────────────┐
│ 🔍 VulnX - Web Vulnerability Scanner   │
├─────────────────────────────────────────┤
│ Target: http://example.com             │
│                                         │
│ [ START SCAN ]  [ STOP SCAN ]           │
│                                         │
│ Console Output:                         │
│ [INFO] Scan started                     │
│ [TEST] Checking XSS...                  │
│ [WARN] Possible vulnerability detected  │
└─────────────────────────────────────────┘
🛠 Tech Stack

Language

Python

GUI Framework

CustomTkinter

Libraries

requests

beautifulsoup4

colorama

pillow

CTkMessagebox

⚙️ Installation

Clone the repository:

git clone https://github.com/nitinscodehub/VulnX.git
cd VulnX

Create virtual environment (recommended):

python3 -m venv venv
source venv/bin/activate

Install dependencies:

pip install -r requirements.txt
🚀 Usage

Run the GUI scanner:

python vulnx_gui.py

CLI version:

python vulnx.py https://example.com
📂 Project Structure
VulnX/
│
├── vulnx_gui.py        # GUI scanner interface
├── vulnx.py            # CLI scanner
├── core/
│   ├── scanner.py      # Core scanning engine
│   └── reporter.py     # Report generation
│
├── modules/
│   ├── xss.py          # XSS detection
│   ├── sqli.py         # SQL injection detection
│   ├── headers.py      # Security header checks
│   └── discovery.py    # Hidden paths scanning
│
├── reports/            # Generated reports
└── requirements.txt
🧪 Example Scan
SCAN SUMMARY
------------------------
Critical : 1
High     : 2
Medium   : 3
Low      : 1
Total    : 7

Findings:
[CRITICAL] SQL Injection detected
[HIGH] Reflected XSS vulnerability
[MEDIUM] Missing X-Frame-Options
⚠️ Disclaimer

This tool is created only for educational purposes and authorized security testing.

Do not use this tool on systems you do not own or have permission to test.

The author is not responsible for misuse of this software.

👨‍💻 Author

Nitin Dhurve
Cybersecurity Student
Central University of Jammu

GitHub
https://github.com/nitinscodehub

📄 License

MIT License

⭐ Support

If you like this project, consider giving it a ⭐ on GitHub.

🛡️ Related Projects

Other tools by the author:

PhishGuard-AI

ShadowRecon-Toolkit

Made with ❤️ for cybersecurity learning
