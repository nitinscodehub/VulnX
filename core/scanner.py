#!/usr/bin/env python3
"""
Base Scanner Class for VulnX
Author: Nitin Dhurve
"""

import aiohttp
import asyncio
from urllib.parse import urlparse, urljoin
from typing import List, Dict, Optional
import re
from bs4 import BeautifulSoup

class Scanner:
    """Base scanner class"""
    
    def __init__(self, target, config=None):
        self.target = target if target.startswith(('http://', 'https://')) else f'http://{target}'
        self.config = config or {}
        self.session = None
        self.results = []
        self.parsed = urlparse(self.target)
        self.base_url = f"{self.parsed.scheme}://{self.parsed.netloc}"
        
    async def __aenter__(self):
        self.session = aiohttp.ClientSession()
        return self
    
    async def __aexit__(self, *args):
        await self.session.close()
    
    async def request(self, url, method='GET', **kwargs):
        """Make HTTP request"""
        try:
            async with self.session.request(method, url, **kwargs) as resp:
                return {
                    'status': resp.status,
                    'headers': dict(resp.headers),
                    'text': await resp.text(),
                    'url': str(resp.url)
                }
        except Exception as e:
            return {'error': str(e)}
    
    def add_result(self, vuln_type, severity, url, payload=None, description=None):
        """Add vulnerability result"""
        self.results.append({
            'type': vuln_type,
            'severity': severity,
            'url': url,
            'payload': payload,
            'description': description,
            'timestamp': asyncio.get_event_loop().time()
        })
    
    async def scan(self):
        """Override in child classes"""
        raise NotImplementedError