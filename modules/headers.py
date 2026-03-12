#!/usr/bin/env python3
"""
Security Headers Scanner
Author: Nitin Dhurve
"""

from core.scanner import Scanner

class HeaderScanner(Scanner):
    """Security Headers Scanner"""
    
    def __init__(self, target, config=None):
        super().__init__(target, config)
    
    async def scan(self):
        """Scan for missing security headers"""
        print(f"[*] Scanning {self.target} for security headers...")
        
        response = await self.request(self.target)
        
        if 'headers' not in response:
            return self.results
        
        headers = response['headers']
        
        # List of important security headers
        security_headers = {
            'strict-transport-security': 'HSTS (HTTP Strict Transport Security)',
            'content-security-policy': 'CSP (Content Security Policy)',
            'x-frame-options': 'Clickjacking protection',
            'x-content-type-options': 'MIME type sniffing protection',
            'x-xss-protection': 'Cross-site scripting protection',
            'referrer-policy': 'Referrer information leakage protection',
            'permissions-policy': 'Feature permissions policy',
            'feature-policy': 'Feature policy (deprecated)',
            'access-control-allow-origin': 'CORS policy'
        }
        
        # Check each header
        for header, description in security_headers.items():
            if header not in {k.lower() for k in headers.keys()}:
                self.add_result(
                    vuln_type='Missing Security Header',
                    severity='medium',
                    url=self.target,
                    description=f"Missing {description} ({header})"
                )
        
        # Check server information disclosure
        if 'server' in headers:
            server = headers['server']
            if any(x in server.lower() for x in ['apache', 'nginx', 'iis', 'tomcat']):
                self.add_result(
                    vuln_type='Information Disclosure',
                    severity='low',
                    url=self.target,
                    description=f"Server version disclosed: {server}"
                )
        
        # Check for powered-by header
        if 'x-powered-by' in headers:
            self.add_result(
                vuln_type='Information Disclosure',
                severity='low',
                url=self.target,
                description=f"X-Powered-By header reveals: {headers['x-powered-by']}"
            )
        
        return self.results
