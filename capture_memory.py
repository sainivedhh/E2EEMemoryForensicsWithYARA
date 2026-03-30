#!/usr/bin/env python3
"""
Memory Acquisition Script for Live Forensics
Captures process memory of target messaging applications
"""

import os
import sys
import subprocess
import psutil
import time
from datetime import datetime

class MemoryCapturer:
    def __init__(self, target_app_name):
        self.target_app = target_app_name
        self.pid = None
        self.dump_path = None
    
    def find_process(self):
        """Locate the target process by name"""
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            try:
                if self.target_app.lower() in proc.info['name'].lower():
                    self.pid = proc.info['pid']
                    print(f"[+] Found {self.target_app} with PID: {self.pid}")
                    return True
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        print(f"[-] Process {self.target_app} not found")
        return False
    
    def capture_memory_linux(self):
        """Capture process memory on Linux systems"""
        maps_file = f"/proc/{self.pid}/maps"
        mem_file = f"/proc/{self.pid}/mem"
        
        dump_filename = f"{self.target_app}_pid_{self.pid}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.dump"
        
        with open(maps_file, 'r') as maps:
            with open(mem_file, 'rb') as mem:
                with open(dump_filename, 'wb') as dump:
                    for line in maps:
                        parts = line.split()
                        if len(parts) >= 1 and 'rw' in parts[1]:  # Only readable/writable regions
                            addr_range = parts[0].split('-')
                            start = int(addr_range[0], 16)
                            end = int(addr_range[1], 16)
                            
                            mem.seek(start)
                            data = mem.read(end - start)
                            dump.write(data)
                            
        print(f"[+] Memory dumped to: {dump_filename}")
        return dump_filename
    
    def capture_memory_windows(self):
        """Capture process memory on Windows systems"""
        # Requires pywin32 or use dumpit.exe
        import ctypes
        from ctypes import wintypes
        
        # Alternative: use win32api
        dump_filename = f"{self.target_app}_pid_{self.pid}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.dump"
        
        # For Windows, recommend using DumpIt.exe or WinPmem
        print("[!] On Windows, use external tools like DumpIt.exe or WinPmem")
        print(f"[!] Or run: procdump -ma {self.pid} {dump_filename}")
        
        return None
    
    def run(self):
        """Execute memory capture"""
        if not self.find_process():
            return None
        
        if sys.platform.startswith('linux'):
            return self.capture_memory_linux()
        elif sys.platform.startswith('win'):
            return self.capture_memory_windows()
        else:
            print(f"[-] Unsupported platform: {sys.platform}")
            return None

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python capture_memory.py <app_name>")
        print("Example: python capture_memory.py qtox")
        sys.exit(1)
    
    capturer = MemoryCapturer(sys.argv[1])
    capturer.run()