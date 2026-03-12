#!/usr/bin/env python3
"""
VulnX GUI - User Friendly Web Vulnerability Scanner
Author: Nitin Dhurve (Central University of Jammu)
"""

import customtkinter as ctk
from tkinter import filedialog, messagebox
import asyncio
import threading
import os
import webbrowser
from datetime import datetime
from pathlib import Path
import queue
import sys

# Add to path
sys.path.insert(0, str(Path(__file__).parent))

from vulnx import VulnX

# Configure appearance
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

class VulnXGUI:
    def __init__(self):
        self.window = ctk.CTk()
        self.window.title("VulnX - Web Vulnerability Scanner")
        self.window.geometry("1200x700")
        self.window.minsize(1000, 600)
        
        # Queue for thread communication
        self.queue = queue.Queue()
        self.scanning = False
        self.results = []
        
        # Initialize scanner
        self.scanner = None
        
        # Setup UI
        self.setup_ui()
        
        # Start queue checker
        self.check_queue()
        
    def setup_ui(self):
        """Setup the user interface"""
        
        # Header
        self.header_frame = ctk.CTkFrame(self.window, height=80, corner_radius=0)
        self.header_frame.pack(fill="x", padx=0, pady=0)
        
        self.title_label = ctk.CTkLabel(
            self.header_frame,
            text="🔍 VulnX - Web Vulnerability Scanner",
            font=ctk.CTkFont(size=28, weight="bold")
        )
        self.title_label.pack(side="left", padx=20, pady=20)
        
        self.author_label = ctk.CTkLabel(
            self.header_frame,
            text="by Nitin Dhurve (CU Jammu)",
            font=ctk.CTkFont(size=14)
        )
        self.author_label.pack(side="right", padx=20, pady=20)
        
        # Main content area (split into left and right)
        self.content_frame = ctk.CTkFrame(self.window)
        self.content_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Left panel - Input and controls
        self.left_panel = ctk.CTkFrame(self.content_frame, width=400)
        self.left_panel.pack(side="left", fill="y", padx=(0, 10), pady=0)
        self.left_panel.pack_propagate(False)
        
        self.setup_left_panel()
        
        # Right panel - Results
        self.right_panel = ctk.CTkFrame(self.content_frame)
        self.right_panel.pack(side="right", fill="both", expand=True, pady=0)
        
        self.setup_right_panel()
        
        # Status bar
        self.status_bar = ctk.CTkFrame(self.window, height=30, corner_radius=0)
        self.status_bar.pack(fill="x", padx=0, pady=(0,0))
        
        self.status_label = ctk.CTkLabel(
            self.status_bar,
            text="✅ Ready to scan",
            font=ctk.CTkFont(size=12)
        )
        self.status_label.pack(side="left", padx=10, pady=5)
        
        self.progress_bar = ctk.CTkProgressBar(self.status_bar, width=200)
        self.progress_bar.pack(side="right", padx=10, pady=5)
        self.progress_bar.set(0)
        
    def setup_left_panel(self):
        """Setup left panel with input controls"""
        
        # Target input
        self.target_frame = ctk.CTkFrame(self.left_panel)
        self.target_frame.pack(fill="x", padx=10, pady=10)
        
        self.target_label = ctk.CTkLabel(
            self.target_frame,
            text="🎯 Target URL:",
            font=ctk.CTkFont(size=14, weight="bold")
        )
        self.target_label.pack(anchor="w", padx=10, pady=(10,5))
        
        self.target_entry = ctk.CTkEntry(
            self.target_frame,
            placeholder_text="https://example.com",
            height=40,
            font=ctk.CTkFont(size=14)
        )
        self.target_entry.pack(fill="x", padx=10, pady=5)
        
        # Quick test buttons
        self.quick_frame = ctk.CTkFrame(self.left_panel)
        self.quick_frame.pack(fill="x", padx=10, pady=10)
        
        self.quick_label = ctk.CTkLabel(
            self.quick_frame,
            text="⚡ Quick Test URLs:",
            font=ctk.CTkFont(size=14, weight="bold")
        )
        self.quick_label.pack(anchor="w", padx=10, pady=(10,5))
        
        self.test_site_btn = ctk.CTkButton(
            self.quick_frame,
            text="Test Vulnerable Site",
            command=lambda: self.target_entry.insert(0, "http://testphp.vulnweb.com"),
            fg_color="#e67e22",
            hover_color="#d35400"
        )
        self.test_site_btn.pack(fill="x", padx=10, pady=5)
        
        self.google_btn = ctk.CTkButton(
            self.quick_frame,
            text="Test Google (Safe)",
            command=lambda: self.target_entry.insert(0, "https://google.com"),
            fg_color="#27ae60",
            hover_color="#229954"
        )
        self.google_btn.pack(fill="x", padx=10, pady=5)
        
        # Module selection
        self.module_frame = ctk.CTkFrame(self.left_panel)
        self.module_frame.pack(fill="x", padx=10, pady=10)
        
        self.module_label = ctk.CTkLabel(
            self.module_frame,
            text="🔧 Select Modules:",
            font=ctk.CTkFont(size=14, weight="bold")
        )
        self.module_label.pack(anchor="w", padx=10, pady=(10,5))
        
        self.modules = {}
        modules_list = [
            ("discovery", "🌐 Discovery", True),
            ("xss", "⚠️ XSS Scanner", True),
            ("sqli", "💾 SQL Injection", True),
            ("auth", "🔐 Authentication", True),
            ("headers", "📋 Security Headers", True)
        ]
        
        for module_id, module_name, default in modules_list:
            var = ctk.BooleanVar(value=default)
            self.modules[module_id] = var
            cb = ctk.CTkCheckBox(
                self.module_frame,
                text=module_name,
                variable=var,
                font=ctk.CTkFont(size=13)
            )
            cb.pack(anchor="w", padx=20, pady=2)
        
        # Options
        self.options_frame = ctk.CTkFrame(self.left_panel)
        self.options_frame.pack(fill="x", padx=10, pady=10)
        
        self.options_label = ctk.CTkLabel(
            self.options_frame,
            text="⚙️ Scan Options:",
            font=ctk.CTkFont(size=14, weight="bold")
        )
        self.options_label.pack(anchor="w", padx=10, pady=(10,5))
        
        self.deep_scan_var = ctk.BooleanVar(value=False)
        self.deep_scan = ctk.CTkCheckBox(
            self.options_frame,
            text="Deep Scan (Slower but thorough)",
            variable=self.deep_scan_var,
            font=ctk.CTkFont(size=13)
        )
        self.deep_scan.pack(anchor="w", padx=20, pady=2)
        
        self.crawl_var = ctk.BooleanVar(value=False)
        self.crawl = ctk.CTkCheckBox(
            self.options_frame,
            text="Crawl Website",
            variable=self.crawl_var,
            font=ctk.CTkFont(size=13)
        )
        self.crawl.pack(anchor="w", padx=20, pady=2)
        
        # Output format
        self.format_frame = ctk.CTkFrame(self.left_panel)
        self.format_frame.pack(fill="x", padx=10, pady=10)
        
        self.format_label = ctk.CTkLabel(
            self.format_frame,
            text="📊 Report Format:",
            font=ctk.CTkFont(size=14, weight="bold")
        )
        self.format_label.pack(anchor="w", padx=10, pady=(10,5))
        
        self.format_var = ctk.StringVar(value="html")
        formats = ["html", "json", "txt"]
        for fmt in formats:
            rb = ctk.CTkRadioButton(
                self.format_frame,
                text=fmt.upper(),
                value=fmt,
                variable=self.format_var,
                font=ctk.CTkFont(size=13)
            )
            rb.pack(side="left", padx=20, pady=5)
        
        # Scan button
        self.scan_btn = ctk.CTkButton(
            self.left_panel,
            text="🚀 START SCAN",
            height=50,
            font=ctk.CTkFont(size=18, weight="bold"),
            fg_color="#27ae60",
            hover_color="#229954",
            command=self.start_scan
        )
        self.scan_btn.pack(fill="x", padx=10, pady=20)
        
        # Stop button
        self.stop_btn = ctk.CTkButton(
            self.left_panel,
            text="⏹️ STOP SCAN",
            height=40,
            font=ctk.CTkFont(size=14),
            fg_color="#e74c3c",
            hover_color="#c0392b",
            command=self.stop_scan,
            state="disabled"
        )
        self.stop_btn.pack(fill="x", padx=10, pady=(0,20))
        
    def setup_right_panel(self):
        """Setup right panel with results display"""
        
        # Results tabs
        self.tabview = ctk.CTkTabview(self.right_panel)
        self.tabview.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Console tab
        self.console_tab = self.tabview.add("📟 Console Output")
        self.setup_console_tab()
        
        # Results tab
        self.results_tab = self.tabview.add("📋 Vulnerabilities")
        self.setup_results_tab()
        
        # Summary tab
        self.summary_tab = self.tabview.add("📊 Summary")
        self.setup_summary_tab()
        
        # Report tab
        self.report_tab = self.tabview.add("📄 Report")
        self.setup_report_tab()
        
    def setup_console_tab(self):
        """Setup console output tab"""
        
        self.console_text = ctk.CTkTextbox(
            self.console_tab,
            font=ctk.CTkFont(family="Courier", size=12)
        )
        self.console_text.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Configure tags for colors
        self.console_text.tag_config("error", foreground="#e74c3c")
        self.console_text.tag_config("success", foreground="#27ae60")
        self.console_text.tag_config("warning", foreground="#f39c12")
        self.console_text.tag_config("info", foreground="#3498db")
        
        # Clear button
        self.clear_console_btn = ctk.CTkButton(
            self.console_tab,
            text="Clear Console",
            command=self.clear_console,
            width=120
        )
        self.clear_console_btn.place(relx=1.0, y=10, anchor="ne")
        
    def setup_results_tab(self):
        """Setup vulnerabilities results tab"""
        
        # Results text
        self.results_text = ctk.CTkTextbox(
            self.results_tab,
            font=ctk.CTkFont(family="Courier", size=12)
        )
        self.results_text.pack(fill="both", expand=True, padx=10, pady=10)
        
    def setup_summary_tab(self):
        """Setup summary tab with statistics"""
        
        self.summary_frame = ctk.CTkFrame(self.summary_tab)
        self.summary_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Stats grid
        self.stats_frame = ctk.CTkFrame(self.summary_frame)
        self.stats_frame.pack(fill="x", padx=20, pady=20)
        
        # Severity counters
        self.critical_label = ctk.CTkLabel(
            self.stats_frame,
            text="🔴 Critical: 0",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#e74c3c"
        )
        self.critical_label.grid(row=0, column=0, padx=20, pady=10)
        
        self.high_label = ctk.CTkLabel(
            self.stats_frame,
            text="🟡 High: 0",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#f39c12"
        )
        self.high_label.grid(row=0, column=1, padx=20, pady=10)
        
        self.medium_label = ctk.CTkLabel(
            self.stats_frame,
            text="🔵 Medium: 0",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#3498db"
        )
        self.medium_label.grid(row=1, column=0, padx=20, pady=10)
        
        self.low_label = ctk.CTkLabel(
            self.stats_frame,
            text="🟢 Low: 0",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#27ae60"
        )
        self.low_label.grid(row=1, column=1, padx=20, pady=10)
        
        self.total_label = ctk.CTkLabel(
            self.stats_frame,
            text="📊 Total: 0",
            font=ctk.CTkFont(size=16, weight="bold")
        )
        self.total_label.grid(row=2, column=0, columnspan=2, pady=20)
        
        # Scan info
        self.info_frame = ctk.CTkFrame(self.summary_frame)
        self.info_frame.pack(fill="x", padx=20, pady=20)
        
        self.target_info = ctk.CTkLabel(
            self.info_frame,
            text="Target: -",
            font=ctk.CTkFont(size=14)
        )
        self.target_info.pack(anchor="w", padx=20, pady=5)
        
        self.time_info = ctk.CTkLabel(
            self.info_frame,
            text="Scan Time: -",
            font=ctk.CTkFont(size=14)
        )
        self.time_info.pack(anchor="w", padx=20, pady=5)
        
        self.duration_info = ctk.CTkLabel(
            self.info_frame,
            text="Duration: -",
            font=ctk.CTkFont(size=14)
        )
        self.duration_info.pack(anchor="w", padx=20, pady=5)
        
    def setup_report_tab(self):
        """Setup report preview tab"""
        
        self.report_text = ctk.CTkTextbox(
            self.report_tab,
            font=ctk.CTkFont(family="Courier", size=11)
        )
        self.report_text.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Report buttons
        self.report_btn_frame = ctk.CTkFrame(self.report_tab, height=50)
        self.report_btn_frame.pack(fill="x", padx=10, pady=10)
        
        self.save_report_btn = ctk.CTkButton(
            self.report_btn_frame,
            text="💾 Save Report",
            command=self.save_report,
            width=120
        )
        self.save_report_btn.pack(side="left", padx=5)
        
        self.open_report_btn = ctk.CTkButton(
            self.report_btn_frame,
            text="📂 Open Report Folder",
            command=self.open_report_folder,
            width=150
        )
        self.open_report_btn.pack(side="left", padx=5)
        
    def log(self, message, level="info"):
        """Log message to console"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        
        if level == "error":
            tag = "error"
            prefix = "❌"
        elif level == "success":
            tag = "success"
            prefix = "✅"
        elif level == "warning":
            tag = "warning"
            prefix = "⚠️"
        else:
            tag = "info"
            prefix = "ℹ️"
        
        log_line = f"[{timestamp}] {prefix} {message}\n"
        
        self.console_text.insert("end", log_line, tag)
        self.console_text.see("end")
        self.window.update()
        
    def clear_console(self):
        """Clear console output"""
        self.console_text.delete("1.0", "end")
        
    def update_stats(self):
        """Update statistics display"""
        if not self.results:
            return
        
        critical = sum(1 for r in self.results if r.get('severity') == 'critical')
        high = sum(1 for r in self.results if r.get('severity') == 'high')
        medium = sum(1 for r in self.results if r.get('severity') == 'medium')
        low = sum(1 for r in self.results if r.get('severity') == 'low')
        
        self.critical_label.configure(text=f"🔴 Critical: {critical}")
        self.high_label.configure(text=f"🟡 High: {high}")
        self.medium_label.configure(text=f"🔵 Medium: {medium}")
        self.low_label.configure(text=f"🟢 Low: {low}")
        self.total_label.configure(text=f"📊 Total: {len(self.results)}")
        
        # Update results text
        self.results_text.delete("1.0", "end")
        for r in self.results:
            severity = r.get('severity', 'unknown').upper()
            vuln_type = r.get('type', 'Unknown')
            url = r.get('url', 'N/A')
            desc = r.get('description', '')
            
            color = {
                'critical': '#e74c3c',
                'high': '#f39c12',
                'medium': '#3498db',
                'low': '#27ae60'
            }.get(r.get('severity'), '#95a5a6')
            
            self.results_text.insert("end", f"[{severity}] ", f"severity_{r.get('severity')}")
            self.results_text.insert("end", f"{vuln_type}\n")
            self.results_text.insert("end", f"  URL: {url}\n")
            self.results_text.insert("end", f"  {desc}\n\n")
        
    def update_report_preview(self):
        """Update report preview"""
        if not self.results:
            return
        
        report = f"""
{'='*60}
VULNX SECURITY SCAN REPORT
{'='*60}

Target: {self.target_entry.get()}
Scan ID: {datetime.now().strftime('%Y%m%d_%H%M%S')}
Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

{'='*60}
SUMMARY
{'='*60}
Critical: {sum(1 for r in self.results if r.get('severity') == 'critical')}
High: {sum(1 for r in self.results if r.get('severity') == 'high')}
Medium: {sum(1 for r in self.results if r.get('severity') == 'medium')}
Low: {sum(1 for r in self.results if r.get('severity') == 'low')}
Total: {len(self.results)}

{'='*60}
FINDINGS
{'='*60}
"""
        
        for r in self.results:
            report += f"""
[{r.get('severity', 'unknown').upper()}] {r.get('type', 'Unknown')}
  URL: {r.get('url', 'N/A')}
  Description: {r.get('description', 'No description')}
  {f"Payload: {r['payload']}" if r.get('payload') else ''}
"""
        
        self.report_text.delete("1.0", "end")
        self.report_text.insert("1.0", report)
        
    def save_report(self):
        """Save report to file"""
        filename = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")]
        )
        if filename:
            with open(filename, 'w') as f:
                f.write(self.report_text.get("1.0", "end-1c"))
            self.log(f"Report saved to {filename}", "success")
            
    def open_report_folder(self):
        """Open reports folder"""
        reports_dir = Path("reports")
        reports_dir.mkdir(exist_ok=True)
        webbrowser.open(str(reports_dir.absolute()))
        
    def run_scan_thread(self):
        """Run scan in separate thread"""
        target = self.target_entry.get()
        if not target:
            self.queue.put(("error", "Please enter a target URL"))
            return
        
        # Get selected modules
        selected_modules = [m for m, var in self.modules.items() if var.get()]
        if not selected_modules:
            self.queue.put(("error", "Please select at least one module"))
            return
        
        self.queue.put(("log", f"Starting scan on {target}", "info"))
        self.queue.put(("log", f"Selected modules: {', '.join(selected_modules)}", "info"))
        
        try:
            # Initialize scanner
            self.scanner = VulnX(target)
            self.start_time = datetime.now()
            
            # Run scan
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            results = loop.run_until_complete(
                self.scanner.scan(target, selected_modules)
            )
            loop.close()
            
            self.results = results
            self.queue.put(("results", results))
            self.queue.put(("log", f"Scan completed! Found {len(results)} vulnerabilities", "success"))
            
        except Exception as e:
            self.queue.put(("error", str(e)))
        finally:
            self.queue.put(("scan_done", None))
            
    def start_scan(self):
        """Start the scan"""
        if self.scanning:
            return
        
        self.scanning = True
        self.scan_btn.configure(state="disabled", text="⏳ SCANNING...")
        self.stop_btn.configure(state="normal")
        self.target_entry.configure(state="disabled")
        
        # Clear previous results
        self.results = []
        self.update_stats()
        self.console_text.delete("1.0", "end")
        
        # Start scan thread
        thread = threading.Thread(target=self.run_scan_thread)
        thread.daemon = True
        thread.start()
        
    def stop_scan(self):
        """Stop the scan"""
        if self.scanner:
            # Can't easily stop asyncio thread, but we can set flag
            pass
        self.scanning = False
        self.scan_btn.configure(state="normal", text="🚀 START SCAN")
        self.stop_btn.configure(state="disabled")
        self.target_entry.configure(state="normal")
        self.log("Scan stopped by user", "warning")
        
    def check_queue(self):
        """Check queue for messages from scan thread"""
        try:
            while True:
                msg = self.queue.get_nowait()
                
                if msg[0] == "log":
                    self.log(msg[1], msg[2])
                elif msg[0] == "error":
                    messagebox.showerror("Error", msg[1])
                    self.log(msg[1], "error")
                elif msg[0] == "results":
                    self.results = msg[1]
                    self.update_stats()
                    self.update_report_preview()
                    
                    # Update summary info
                    self.target_info.configure(text=f"Target: {self.target_entry.get()}")
                    self.time_info.configure(text=f"Scan Time: {self.start_time.strftime('%Y-%m-%d %H:%M:%S')}")
                    duration = datetime.now() - self.start_time
                    self.duration_info.configure(text=f"Duration: {str(duration).split('.')[0]}")
                    
                elif msg[0] == "scan_done":
                    self.scanning = False
                    self.scan_btn.configure(state="normal", text="🚀 START SCAN")
                    self.stop_btn.configure(state="disabled")
                    self.target_entry.configure(state="normal")
                    self.progress_bar.set(1.0)
                    
        except queue.Empty:
            pass
        finally:
            self.window.after(100, self.check_queue)
            
    def run(self):
        """Run the GUI"""
        self.window.mainloop()

if __name__ == "__main__":
    app = VulnXGUI()
    app.run()
