#!/usr/bin/env python3
"""
Logger for VulnX
Author: Nitin Dhurve
"""

class Logger:
    def __init__(self, name):
        self.name = name
    
    def info(self, msg):
        print(f"[INFO] {msg}")
    
    def error(self, msg):
        print(f"[ERROR] {msg}")
    
    def debug(self, msg):
        print(f"[DEBUG] {msg}")
    
    def success(self, msg):
        print(f"[SUCCESS] {msg}")
