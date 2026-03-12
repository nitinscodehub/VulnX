#!/usr/bin/env python3
"""
VulnX - Advanced Web Vulnerability Scanner
Author: Nitin Dhurve (Central University of Jammu)
"""

import sys
import argparse
import asyncio
from pathlib import Path
import yaml
from colorama import init, Fore, Style
from datetime import datetime

# Add to path
sys.path.insert(0, str(Path(__file__).parent))

from core.scanner import Scanner
from core.reporter import Reporter
from utils.logger import Logger
from modules.xss import XSScanner
from modules.sqli import SQLiScanner
from modules.auth import AuthScanner
from modules.headers import HeaderScanner
from modules.discovery import DiscoveryScanner

init(autoreset=True)

class VulnX:
    """Main VulnX Application"""
    
    def __init__(self, target=None, config_path="config/settings.yaml"):
        self.target = target
        self.logger = Logger("vulnx")
        self.results = []
        self.scan_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        # Load config
        try:
            with open(config_path, 'r') as f:
                self.config = yaml.safe_load(f)
        except:
            self.config = {}
        
        print(Fore.CYAN + "="*50)
        print(Fore.CYAN + "🚀 VulnX - Advanced Web Vulnerability Scanner")
        print(Fore.CYAN + "👤 Author: Nitin Dhurve (CU Jammu)")
        print(Fore.CYAN + "="*50 + Style.RESET_ALL)
        print()
    
    async def scan(self, target=None, modules=None):
        """Run vulnerability scan"""
        target = target or self.target
        if not target:
            self.logger.error("No target specified")
            return
        
        print(Fore.YELLOW + f"🎯 Target: {target}" + Style.RESET_ALL)
        print(Fore.YELLOW + "🔍 Starting vulnerability scan..." + Style.RESET_ALL)
        print()
        
        # Initialize modules
        scanners = {
            'discovery': DiscoveryScanner(target, self.config),
            'xss': XSScanner(target, self.config),
            'sqli': SQLiScanner(target, self.config),
            'auth': AuthScanner(target, self.config),
            'headers': HeaderScanner(target, self.config)
        }
        
        # Run selected modules
        if modules and 'all' not in modules:
            scanners = {k: v for k, v in scanners.items() if k in modules}
        
        total = len(scanners)
        for i, (name, scanner) in enumerate(scanners.items(), 1):
            print(Fore.CYAN + f"[{i}/{total}] Scanning for {name.upper()} vulnerabilities..." + Style.RESET_ALL)
            try:
                results = await scanner.scan()
                if results:
                    self.results.extend(results)
                    for r in results:
                        severity_color = Fore.RED if r.get('severity') == 'critical' else \
                                       Fore.YELLOW if r.get('severity') == 'high' else \
                                       Fore.CYAN if r.get('severity') == 'medium' else \
                                       Fore.GREEN
                        print(f"  {severity_color}⚠️  Found: {r.get('description', 'Issue found')}{Style.RESET_ALL}")
                print(Fore.GREEN + f"  ✅ Found {len(results)} {name} issues" + Style.RESET_ALL if results else Fore.GREEN + f"  ✅ No {name} issues found" + Style.RESET_ALL)
            except Exception as e:
                print(Fore.RED + f"  ❌ {name} scan failed: {e}" + Style.RESET_ALL)
            print()
        
        # Generate report
        self.generate_report()
        self.print_summary()
        
        return self.results
    
    def generate_report(self, format="html"):
        """Generate scan report"""
        reporter = Reporter(self.target, self.results, self.scan_id)
        
        if format == "html":
            report_path = reporter.generate_html()
        elif format == "json":
            report_path = reporter.generate_json()
        elif format == "txt":
            report_path = reporter.generate_txt()
        else:
            report_path = reporter.generate_html()
        
        print(Fore.GREEN + f"📊 Report saved: {report_path}" + Style.RESET_ALL)
        return report_path
    
    def print_summary(self):
        """Print scan summary"""
        print(Fore.CYAN + "\n" + "="*50)
        print(Fore.CYAN + "📊 SCAN SUMMARY" + Style.RESET_ALL)
        print(Fore.CYAN + "="*50 + Style.RESET_ALL)
        
        if not self.results:
            print(Fore.GREEN + "✅ No vulnerabilities found" + Style.RESET_ALL)
            return
        
        # Group by severity
        critical = [r for r in self.results if r.get('severity') == 'critical']
        high = [r for r in self.results if r.get('severity') == 'high']
        medium = [r for r in self.results if r.get('severity') == 'medium']
        low = [r for r in self.results if r.get('severity') == 'low']
        
        print(f"{Fore.RED}🔴 Critical: {len(critical)}{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}🟡 High: {len(high)}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}🔵 Medium: {len(medium)}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}🟢 Low: {len(low)}{Style.RESET_ALL}")
        print(f"Total: {len(self.results)}")
        
        print(Fore.CYAN + "="*50 + Style.RESET_ALL)

def main():
    parser = argparse.ArgumentParser(
        description="VulnX - Advanced Web Vulnerability Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument("target", help="Target URL (e.g., https://example.com)")
    parser.add_argument("-m", "--modules", nargs="+", 
                        choices=['xss', 'sqli', 'auth', 'headers', 'discovery', 'all'],
                        default=['all'], help="Modules to run")
    parser.add_argument("-o", "--output", choices=['html', 'json', 'txt'], 
                        default='html', help="Output format")
    parser.add_argument("-t", "--threads", type=int, default=10, help="Thread count")
    parser.add_argument("--deep", action="store_true", help="Deep scan (slower)")
    parser.add_argument("--crawl", action="store_true", help="Crawl website")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    
    args = parser.parse_args()
    
    # Run scan
    vulnx = VulnX(args.target)
    
    modules = None if 'all' in args.modules else args.modules
    
    asyncio.run(vulnx.scan(args.target, modules))

if __name__ == "__main__":
    main()
