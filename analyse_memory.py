#!/usr/bin/env python3
"""
Memory Analysis with Volatility 3
Extracts process information and strings from memory dumps
"""

import subprocess
import os
import sys
import json
import re

class VolatilityAnalyzer:
    def __init__(self, memory_dump_path):
        self.memory_dump = memory_dump_path
        self.vol_path = "vol.py"  # or "python3 vol.py"
        self.results = {}
    
    def run_plugin(self, plugin, **kwargs):
        """Execute Volatility plugin and return output"""
        cmd = [self.vol_path, "-f", self.memory_dump, plugin]
        
        # Add additional parameters
        for key, value in kwargs.items():
            cmd.append(f"--{key}")
            cmd.append(str(value))
        
        try:
            result = subprocess.run(cmd, capture_output=True, text=True)
            return result.stdout
        except Exception as e:
            print(f"Error running {plugin}: {e}")
            return None
    
    def list_processes(self):
        """List all running processes from memory dump"""
        print("[*] Listing processes...")
        output = self.run_plugin("windows.pslist")
        
        # Save to file
        with open("process_list.txt", "w") as f:
            f.write(output)
        
        # Extract process names and PIDs
        process_pattern = re.compile(r'(\d+)\s+(\S+\.exe|\S+)', re.IGNORECASE)
        processes = []
        
        for line in output.split('\n'):
            match = process_pattern.search(line)
            if match and 'Offset' not in line:
                processes.append({'pid': match.group(1), 'name': match.group(2)})
        
        self.results['processes'] = processes
        return processes
    
    def dump_process_memory(self, pid):
        """Extract memory of a specific process"""
        print(f"[*] Dumping memory for PID {pid}...")
        output = self.run_plugin("windows.memmap.Memmap", pid=pid, dump=True)
        
        # Volatility creates a file like pid.XXX.dmp
        dump_file = f"pid.{pid}.dmp"
        if os.path.exists(dump_file):
            print(f"[+] Process memory dumped to: {dump_file}")
            return dump_file
        return None
    
    def extract_strings(self, binary_file, min_length=8):
        """Extract readable strings from binary"""
        print(f"[*] Extracting strings from {binary_file}...")
        
        try:
            # Using system strings command
            result = subprocess.run(['strings', '-n', str(min_length), binary_file], 
                                  capture_output=True, text=True)
            strings = result.stdout.split('\n')
            
            # Save to file
            output_file = f"{binary_file}.strings.txt"
            with open(output_file, 'w') as f:
                f.write(result.stdout)
            
            return strings, output_file
        except Exception as e:
            print(f"Error extracting strings: {e}")
            return [], None
    
    def find_encryption_keys(self, strings_list):
        """Search for potential encryption keys in extracted strings"""
        patterns = {
            'aes_128': re.compile(r'[a-fA-F0-9]{32}'),      # 32 hex chars = 128-bit key
            'aes_256': re.compile(r'[a-fA-F0-9]{64}'),      # 64 hex chars = 256-bit key
            'base64_key': re.compile(r'[A-Za-z0-9+/]{32,}={0,2}'),  # Base64 encoded keys
            'potential_message': re.compile(r'[\w\s]{10,200}')      # Potential message text
        }
        
        found_keys = {
            'aes_128': [],
            'aes_256': [],
            'base64_key': [],
            'messages': []
        }
        
        for line in strings_list:
            for key_type, pattern in patterns.items():
                matches = pattern.findall(line)
                for match in matches:
                    # Filter out false positives
                    if len(match) > 10 and not match.isdigit():
                        found_keys[key_type].append(match)
        
        # Remove duplicates
        for key in found_keys:
            found_keys[key] = list(set(found_keys[key]))
        
        return found_keys
    
    def analyze_messages(self, strings_list):
        """Extract message-like content"""
        message_patterns = [
            r'(?i)message[:\s]+(.+)',
            r'(?i)text[:\s]+(.+)',
            r'(?i)content[:\s]+(.+)',
            r'\"([^\"]{10,200})\"',  # Quoted text
            r'[\w\s]{20,200}\?',     # Sentences ending with question mark
        ]
        
        messages = []
        for line in strings_list:
            for pattern in message_patterns:
                matches = re.findall(pattern, line)
                messages.extend(matches)
        
        return list(set(messages))
    
    def generate_report(self):
        """Generate comprehensive analysis report"""
        report = {
            'analysis_time': str(datetime.now()),
            'memory_dump': self.memory_dump,
            'findings': self.results
        }
        
        with open('forensics_report.json', 'w') as f:
            json.dump(report, f, indent=2)
        
        print("[+] Report saved to forensics_report.json")

if __name__ == "__main__":
    from datetime import datetime
    
    if len(sys.argv) < 2:
        print("Usage: python analyze_memory.py <memory_dump.raw>")
        sys.exit(1)
    
    analyzer = VolatilityAnalyzer(sys.argv[1])
    
    # Run analysis
    processes = analyzer.list_processes()
    
    print("\n[+] Found Processes:")
    for proc in processes[:20]:  # Show first 20
        print(f"    PID: {proc['pid']:6} Name: {proc['name']}")
    
    # Let user choose process to analyze
    target_pid = input("\n[*] Enter PID to analyze (or press Enter to skip): ")
    
    if target_pid:
        dump_file = analyzer.dump_process_memory(target_pid)
        
        if dump_file:
            strings, string_file = analyzer.extract_strings(dump_file)
            keys = analyzer.find_encryption_keys(strings)
            
            print("\n[+] Potential Encryption Keys Found:")
            print(f"    AES-128 Keys: {keys['aes_128'][:5]}")
            print(f"    AES-256 Keys: {keys['aes_256'][:5]}")
            print(f"    Base64 Keys: {keys['base64_key'][:5]}")
            
            messages = analyzer.analyze_messages(strings)
            print(f"\n[+] Potential Messages Found: {len(messages)}")
            for msg in messages[:10]:
                print(f"    {msg[:100]}")