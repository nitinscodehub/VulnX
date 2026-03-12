#!/usr/bin/env python3
"""
Authentication Scanner
Author: Nitin Dhurve
"""

import asyncio
from urllib.parse import urljoin
from bs4 import BeautifulSoup

from core.scanner import Scanner

class AuthScanner(Scanner):
    """Authentication Scanner"""
    
    def __init__(self, target, config=None):
        super().__init__(target, config)
        self.common_creds = [
            ('admin', 'admin'), ('admin', 'password'), ('admin', '123456'),
            ('administrator', 'administrator'), ('root', 'root'), ('root', 'toor'),
            ('user', 'user'), ('user', 'password'), ('test', 'test'),
            ('guest', 'guest'), ('admin', 'admin123'), ('admin', 'passw0rd'),
            ('admin', 'admin@123'), ('admin', 'Admin@123')
        ]
    
    async def scan(self):
        """Scan for authentication vulnerabilities"""
        print(f"[*] Scanning {self.target} for authentication issues...")
        
        # Find login pages
        login_pages = await self.find_login_pages()
        
        for page in login_pages:
            # Test for default credentials
            await self.test_default_creds(page)
            
            # Check for insecure transmission
            await self.check_insecure_transmission(page)
        
        # Check for basic auth
        await self.check_basic_auth()
        
        return self.results
    
    async def find_login_pages(self):
        """Find login pages on the site"""
        login_pages = []
        common_paths = ['/login', '/admin', '/wp-login.php', '/user/login', 
                       '/signin', '/auth', '/account/login']
        
        for path in common_paths:
            url = urljoin(self.target, path)
            response = await self.request(url)
            
            if response.get('status') == 200 and 'text' in response:
                soup = BeautifulSoup(response['text'], 'html.parser')
                
                # Check for password field
                if soup.find('input', {'type': 'password'}):
                    login_pages.append({
                        'url': url,
                        'soup': soup
                    })
        
        return login_pages
    
    async def test_default_creds(self, page):
        """Test for default credentials"""
        soup = page['soup']
        
        # Find login form
        form = soup.find('form')
        if not form:
            return
        
        # Find username and password fields
        username_field = None
        password_field = None
        
        for input_tag in form.find_all('input'):
            input_type = input_tag.get('type', '')
            input_name = input_tag.get('name', '')
            
            if input_type == 'password':
                password_field = input_name
            elif 'user' in input_name.lower() or 'email' in input_name.lower() or 'login' in input_name.lower():
                username_field = input_name
        
        if not username_field or not password_field:
            return
        
        # Get form action
        action = form.get('action', '')
        if action.startswith('http'):
            form_url = action
        else:
            form_url = urljoin(self.target, action)
        
        # Test common credentials
        for username, password in self.common_creds[:5]:
            data = {
                username_field: username,
                password_field: password
            }
            
            response = await self.request(form_url, method='POST', data=data)
            
            if 'text' in response:
                # Check for successful login indicators
                text = response['text'].lower()
                if any(x in text for x in ['welcome', 'dashboard', 'logout', 'profile']):
                    self.add_result(
                        vuln_type='Default Credentials',
                        severity='high',
                        url=form_url,
                        description=f"Default credentials work: {username}:{password}"
                    )
                    break
    
    async def check_insecure_transmission(self, page):
        """Check if login is sent over HTTP"""
        if page['url'].startswith('http://') and not page['url'].startswith('https://'):
            self.add_result(
                vuln_type='Insecure Transmission',
                severity='high',
                url=page['url'],
                description="Login page transmitted over unencrypted HTTP"
            )
    
    async def check_basic_auth(self):
        """Check for basic authentication"""
        response = await self.request(self.target)
        
        if response.get('status') == 401:
            self.add_result(
                vuln_type='Basic Authentication',
                severity='medium',
                url=self.target,
                description="Basic authentication detected - ensure strong credentials"
            )
