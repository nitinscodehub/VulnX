#!/usr/bin/env python3
"""
Discovery Scanner - Finds pages, directories, and files
Author: Nitin Dhurve
"""

import asyncio
from urllib.parse import urljoin
from bs4 import BeautifulSoup

from core.scanner import Scanner

class DiscoveryScanner(Scanner):
    """Website Discovery Scanner"""
    
    def __init__(self, target, config=None):
        super().__init__(target, config)
        self.visited = set()
        self.to_visit = [target]
        self.max_pages = 50
        self.common_paths = [
            '/admin', '/login', '/wp-admin', '/administrator', '/backup',
            '/backups', '/database', '/db', '/sql', '/phpmyadmin', '/api',
            '/v1', '/v2', '/docs', '/documentation', '/.git', '/.env',
            '/config', '/robots.txt', '/sitemap.xml', '/crossdomain.xml',
            '/README', '/LICENSE', '/CHANGELOG', '/composer.json',
            '/package.json', '/Dockerfile', '/docker-compose.yml'
        ]
    
    async def scan(self):
        """Discover website pages and structure"""
        print(f"[*] Crawling {self.target} for pages and resources...")
        
        # Check robots.txt first
        await self.check_robots()
        
        # Crawl pages
        pages_found = await self.crawl()
        
        # Check common directories
        dirs_found = await self.check_common_paths()
        
        print(f"  📄 Found {len(pages_found)} pages")
        print(f"  📁 Found {len(dirs_found)} directories/files")
        
        return self.results
    
    async def crawl(self):
        """Basic crawling to discover pages"""
        pages = []
        
        while self.to_visit and len(self.visited) < self.max_pages:
            url = self.to_visit.pop(0)
            if url in self.visited:
                continue
            
            self.visited.add(url)
            response = await self.request(url)
            
            if 'text' not in response:
                continue
            
            pages.append(url)
            
            # Parse HTML and find links
            soup = BeautifulSoup(response['text'], 'html.parser')
            
            for link in soup.find_all('a', href=True):
                href = link['href']
                if href.startswith('http'):
                    full_url = href
                else:
                    full_url = urljoin(self.target, href)
                
                if self.target in full_url and full_url not in self.visited:
                    self.to_visit.append(full_url)
        
        return pages
    
    async def check_robots(self):
        """Check robots.txt for disallowed paths"""
        robots_url = urljoin(self.target, '/robots.txt')
        response = await self.request(robots_url)
        
        if 'text' in response and response['status'] == 200:
            self.add_result(
                vuln_type='Information Disclosure',
                severity='low',
                url=robots_url,
                description="robots.txt file accessible - may reveal hidden paths"
            )
            
            # Parse robots.txt for interesting paths
            for line in response['text'].split('\n'):
                if line.lower().startswith('disallow:'):
                    path = line[9:].strip()
                    if path:
                        self.to_visit.append(urljoin(self.target, path))
    
    async def check_common_paths(self):
        """Check for common directories and files"""
        found = []
        
        for path in self.common_paths:
            test_url = urljoin(self.target, path)
            response = await self.request(test_url)
            
            if response.get('status') in [200, 201, 202, 203, 204, 205, 206, 301, 302, 303, 307, 308]:
                found.append(test_url)
                
                # Add result based on path
                if any(x in path for x in ['backup', 'db', 'sql', 'database', '.git', '.env']):
                    severity = 'high'
                elif any(x in path for x in ['admin', 'login', 'api', 'config']):
                    severity = 'medium'
                else:
                    severity = 'low'
                
                self.add_result(
                    vuln_type='Sensitive File/Directory',
                    severity=severity,
                    url=test_url,
                    description=f"Accessible path found: {path}"
                )
        
        return found
