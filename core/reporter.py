#!/usr/bin/env python3
"""
Report Generator for VulnX
Author: Nitin Dhurve
"""

import json
from datetime import datetime
from pathlib import Path

class Reporter:
    """Generate scan reports in various formats"""
    
    def __init__(self, target, results, scan_id):
        self.target = target
        self.results = results
        self.scan_id = scan_id
        self.report_dir = Path("reports")
        self.report_dir.mkdir(exist_ok=True)
    
    def generate_html(self):
        """Generate HTML report"""
        filename = self.report_dir / f"vulnx_report_{self.scan_id}.html"
        
        # Count by severity
        critical = sum(1 for r in self.results if r.get('severity') == 'critical')
        high = sum(1 for r in self.results if r.get('severity') == 'high')
        medium = sum(1 for r in self.results if r.get('severity') == 'medium')
        low = sum(1 for r in self.results if r.get('severity') == 'low')
        
        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>VulnX Security Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        h1 {{ color: #333; }}
        .summary {{ background: #f5f5f5; padding: 15px; border-radius: 5px; }}
        .critical {{ color: red; }}
        .high {{ color: orange; }}
        .medium {{ color: blue; }}
        .low {{ color: green; }}
        .vuln {{ border-left: 4px solid; margin: 10px 0; padding: 10px; }}
        .vuln.critical {{ border-color: red; background: #ffeeee; }}
        .vuln.high {{ border-color: orange; background: #fff5e6; }}
        .vuln.medium {{ border-color: blue; background: #f0f0ff; }}
        .vuln.low {{ border-color: green; background: #f0fff0; }}
    </style>
</head>
<body>
    <h1>🔍 VulnX Security Scan Report</h1>
    <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    <p>Target: {self.target}</p>
    <p>Scan ID: {self.scan_id}</p>
    
    <div class="summary">
        <h2>Summary</h2>
        <p class="critical">🔴 Critical: {critical}</p>
        <p class="high">🟡 High: {high}</p>
        <p class="medium">🔵 Medium: {medium}</p>
        <p class="low">🟢 Low: {low}</p>
        <p>Total: {len(self.results)}</p>
    </div>
    
    <h2>Findings</h2>
    {''.join([f'''
    <div class="vuln {r.get('severity', 'low')}">
        <h3>{r.get('type', 'Unknown')}</h3>
        <p><strong>URL:</strong> {r.get('url', 'N/A')}</p>
        <p><strong>Severity:</strong> {r.get('severity', 'unknown').upper()}</p>
        <p><strong>Description:</strong> {r.get('description', 'No description')}</p>
        {f'<p><strong>Payload:</strong> <code>{r.get("payload", "")}</code></p>' if r.get('payload') else ''}
    </div>
    ''' for r in self.results])}
</body>
</html>"""
        
        with open(filename, 'w') as f:
            f.write(html)
        
        return str(filename)
    
    def generate_json(self):
        """Generate JSON report"""
        filename = self.report_dir / f"vulnx_report_{self.scan_id}.json"
        
        report = {
            'scan_id': self.scan_id,
            'timestamp': datetime.now().isoformat(),
            'target': self.target,
            'results': self.results,
            'summary': {
                'total': len(self.results),
                'critical': sum(1 for r in self.results if r.get('severity') == 'critical'),
                'high': sum(1 for r in self.results if r.get('severity') == 'high'),
                'medium': sum(1 for r in self.results if r.get('severity') == 'medium'),
                'low': sum(1 for r in self.results if r.get('severity') == 'low')
            }
        }
        
        with open(filename, 'w') as f:
            json.dump(report, f, indent=2)
        
        return str(filename)
    
    def generate_txt(self):
        """Generate text report"""
        filename = self.report_dir / f"vulnx_report_{self.scan_id}.txt"
        
        with open(filename, 'w') as f:
            f.write("="*50 + "\n")
            f.write("VULNX SECURITY REPORT\n")
            f.write("="*50 + "\n\n")
            f.write(f"Target: {self.target}\n")
            f.write(f"Scan ID: {self.scan_id}\n")
            f.write(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
            
            f.write("FINDINGS:\n")
            f.write("-"*30 + "\n")
            for r in self.results:
                f.write(f"\n[{r.get('severity', 'unknown').upper()}] {r.get('type', 'Unknown')}\n")
                f.write(f"URL: {r.get('url', 'N/A')}\n")
                f.write(f"Description: {r.get('description', 'No description')}\n")
                if r.get('payload'):
                    f.write(f"Payload: {r['payload']}\n")
            
            f.write("\n" + "="*50 + "\n")
        
        return str(filename)
