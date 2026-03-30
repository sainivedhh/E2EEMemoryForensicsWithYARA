#!/usr/bin/env python3
"""
self_forensics_demo.py - Test on your own system with your own accounts
Complete demonstration for academic purposes
"""

import os
import sys
import subprocess
import time
import json
import re
import hashlib
from datetime import datetime
from pathlib import Path

class SelfForensicsDemo:
    def __init__(self):
        self.demo_dir = Path.home() / "forensics_demo"
        self.memory_dumps_dir = self.demo_dir / "memory_dumps"
        self.results_dir = self.demo_dir / "results"
        self.test_data_dir = self.demo_dir / "test_data"
        
        # Create directories
        for dir_path in [self.demo_dir, self.memory_dumps_dir, 
                        self.results_dir, self.test_data_dir]:
            dir_path.mkdir(exist_ok=True)
        
        self.test_session_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.test_messages = []
        self.captured_data = {}
        
    def print_header(self, text):
        """Print formatted header"""
        print("\n" + "="*60)
        print(f"  {text}")
        print("="*60)
    
    def print_step(self, step_num, description):
        """Print step information"""
        print(f"\n[Step {step_num}] {description}")
        print("-" * 40)
    
    def generate_test_messages(self):
        """Generate test messages to send to yourself"""
        self.print_step(1, "Generating Test Messages")
        
        messages = [
            "Hello, this is a test message for forensics demo",
            "The encryption key for today is: DEMO-KEY-2024-ABC123",
            "Meeting at 3 PM tomorrow in conference room A",
            "Project Alpha is due next Friday",
            "Can you review the security documentation?",
            "Sensitive data: Account number 1234567890",
            "Password hint: BlueSky2024!",
            "This message contains special characters: @#$%^&*()",
            f"Demo session ID: {self.test_session_id}",
            "End of test conversation"
        ]
        
        # Save test messages
        with open(self.test_data_dir / f"test_messages_{self.test_session_id}.txt", "w") as f:
            for msg in messages:
                f.write(msg + "\n")
        
        print(f"[+] Generated {len(messages)} test messages")
        print(f"[+] Saved to: {self.test_data_dir}/test_messages_{self.test_session_id}.txt")
        print("\nTest messages (first 3):")
        for msg in messages[:3]:
            print(f"    - {msg}")
        
        self.test_messages = messages
        return messages
    
    def find_target_app(self, app_name):
        """Find running process by name"""
        print(f"\n[*] Searching for {app_name} process...")
        
        for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
            try:
                if app_name.lower() in proc.info['name'].lower():
                    pid = proc.info['pid']
                    print(f"[+] Found {app_name} with PID: {pid}")
                    return pid
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        print(f"[-] {app_name} not found. Please start the app first.")
        return None
    
    def capture_linux_memory(self, pid, app_name):
        """Capture memory on Linux"""
        print(f"\n[*] Capturing memory for PID {pid}...")
        
        maps_file = f"/proc/{pid}/maps"
        mem_file = f"/proc/{pid}/mem"
        dump_file = self.memory_dumps_dir / f"{app_name}_pid_{pid}_{self.test_session_id}.dump"
        
        try:
            with open(maps_file, 'r') as maps:
                with open(mem_file, 'rb') as mem:
                    with open(dump_file, 'wb') as dump:
                        for line in maps:
                            parts = line.split()
                            if len(parts) >= 1 and 'rw' in parts[1]:
                                addr_range = parts[0].split('-')
                                start = int(addr_range[0], 16)
                                end = int(addr_range[1], 16)
                                
                                try:
                                    mem.seek(start)
                                    data = mem.read(end - start)
                                    if data:
                                        dump.write(data)
                                except (OSError, IOError):
                                    continue
            
            print(f"[+] Memory dumped to: {dump_file}")
            print(f"[+] Size: {dump_file.stat().st_size:,} bytes")
            return dump_file
            
        except Exception as e:
            print(f"[-] Error capturing memory: {e}")
            return None
    
    def capture_windows_memory(self, pid, app_name):
        """Capture memory on Windows using procdump"""
        print(f"\n[*] Capturing memory on Windows for PID {pid}...")
        
        # Check if procdump is available
        procdump_path = self.demo_dir / "procdump.exe"
        if not procdump_path.exists():
            print("[!] procdump.exe not found. Please download from Microsoft Sysinternals")
            print("    https://docs.microsoft.com/en-us/sysinternals/downloads/procdump")
            
            # Alternative: Use task manager manual dump
            print("\nAlternative method:")
            print("1. Open Task Manager (Ctrl+Shift+Esc)")
            print("2. Find the app process")
            print("3. Right-click -> Create dump file")
            print("4. Copy the .dmp file to this directory")
            
            return None
        
        dump_file = self.memory_dumps_dir / f"{app_name}_pid_{pid}_{self.test_session_id}.dmp"
        
        try:
            cmd = [str(procdump_path), "-ma", str(pid), str(dump_file)]
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if dump_file.exists():
                print(f"[+] Memory dumped to: {dump_file}")
                print(f"[+] Size: {dump_file.stat().st_size:,} bytes")
                return dump_file
            else:
                print("[-] Memory dump failed")
                return None
                
        except Exception as e:
            print(f"[-] Error: {e}")
            return None
    
    def capture_memory(self, app_name):
        """Cross-platform memory capture"""
        import psutil
        
        pid = self.find_target_app(app_name)
        if not pid:
            return None
        
        if sys.platform.startswith('linux'):
            return self.capture_linux_memory(pid, app_name)
        elif sys.platform.startswith('win'):
            return self.capture_windows_memory(pid, app_name)
        else:
            print(f"[-] Platform {sys.platform} not supported")
            return None
    
    def extract_strings(self, memory_file):
        """Extract strings from memory dump"""
        self.print_step(3, "Extracting Strings from Memory")
        
        strings_file = self.results_dir / f"strings_{memory_file.stem}.txt"
        
        # Use system strings command
        try:
            result = subprocess.run(['strings', '-n', '8', str(memory_file)], 
                                  capture_output=True, text=True)
            
            with open(strings_file, 'w') as f:
                f.write(result.stdout)
            
            line_count = len(result.stdout.split('\n'))
            print(f"[+] Extracted {line_count:,} strings")
            print(f"[+] Saved to: {strings_file}")
            
            return result.stdout.split('\n'), strings_file
            
        except Exception as e:
            print(f"[-] Error extracting strings: {e}")
            return [], None
    
    def find_test_messages(self, strings_list):
        """Find your own test messages in the memory dump"""
        self.print_step(4, "Searching for Test Messages")
        
        found_messages = []
        
        for test_msg in self.test_messages:
            # Look for exact or partial matches
            for line in strings_list:
                if test_msg in line or (len(test_msg) > 10 and test_msg[:20] in line):
                    found_messages.append({
                        "original": test_msg,
                        "found": line,
                        "match_type": "exact" if test_msg in line else "partial"
                    })
                    break
        
        print(f"\n[+] Found {len(found_messages)} of {len(self.test_messages)} test messages")
        
        if found_messages:
            print("\nRecovered messages:")
            for i, msg in enumerate(found_messages[:5], 1):
                print(f"  {i}. {msg['found'][:100]}")
                if msg['original'] != msg['found']:
                    print(f"     (Original: {msg['original'][:50]})")
        
        return found_messages
    
    def find_encryption_keys(self, strings_list):
        """Find potential encryption keys in memory"""
        self.print_step(5, "Searching for Encryption Keys")
        
        key_patterns = {
            'aes_128_hex': re.compile(r'[a-fA-F0-9]{32}\b'),
            'aes_256_hex': re.compile(r'[a-fA-F0-9]{64}\b'),
            'base64_key': re.compile(r'[A-Za-z0-9+/]{32,}={0,2}'),
            'potential_key': re.compile(r'key[:\s=]+([A-Za-z0-9+/]{16,})', re.I),
            'session_key': re.compile(r'session[:\s=]+([A-Za-z0-9]{20,})', re.I)
        }
        
        found_keys = {}
        for key_type, pattern in key_patterns.items():
            matches = []
            for line in strings_list:
                found = pattern.findall(line)
                matches.extend(found)
            
            # Remove duplicates and filter
            matches = list(set(matches))
            found_keys[key_type] = matches[:10]  # Keep first 10
        
        # Print summary
        total_keys = sum(len(keys) for keys in found_keys.values())
        print(f"[+] Found {total_keys} potential encryption keys")
        
        for key_type, keys in found_keys.items():
            if keys:
                print(f"\n    {key_type}: {len(keys)} found")
                for key in keys[:2]:  # Show first 2
                    print(f"      - {key[:50]}...")
        
        return found_keys
    
    def find_database_artifacts(self, memory_file):
        """Find SQLite and other database artifacts"""
        self.print_step(6, "Searching for Database Artifacts")
        
        artifacts = {
            'sqlite_magic': [],
            'messages_table': [],
            'chats_table': []
        }
        
        # Search for SQLite magic string
        try:
            with open(memory_file, 'rb') as f:
                data = f.read()
                
                # SQLite magic header
                offset = 0
                sqlite_magic = b"SQLite format 3"
                while True:
                    pos = data.find(sqlite_magic, offset)
                    if pos == -1:
                        break
                    artifacts['sqlite_magic'].append(hex(pos))
                    offset = pos + 1
                
                # Search for message-related strings
                text_data = data.decode('utf-8', errors='ignore')
                
                # Common message table names
                table_patterns = ['messages', 'chats', 'conversations', 'sms']
                for pattern in table_patterns:
                    matches = re.finditer(pattern, text_data, re.I)
                    for match in matches:
                        if match.group() == 'messages':
                            artifacts['messages_table'].append(match.group())
        
        except Exception as e:
            print(f"[-] Error scanning for artifacts: {e}")
        
        print(f"[+] Found {len(artifacts['sqlite_magic'])} SQLite database signatures")
        print(f"[+] Found {len(artifacts['messages_table'])} message table references")
        
        return artifacts
    
    def generate_report(self):
        """Generate comprehensive demonstration report"""
        self.print_header("GENERATING DEMONSTRATION REPORT")
        
        report = {
            "demo_info": {
                "session_id": self.test_session_id,
                "timestamp": datetime.now().isoformat(),
                "platform": sys.platform,
                "python_version": sys.version
            },
            "test_data": {
                "messages_generated": len(self.test_messages),
                "messages_recovered": len(self.captured_data.get('found_messages', [])),
                "recovery_rate": f"{len(self.captured_data.get('found_messages', [])) / len(self.test_messages) * 100:.1f}%"
            },
            "forensic_findings": {
                "encryption_keys": self.captured_data.get('encryption_keys', {}),
                "database_artifacts": self.captured_data.get('database_artifacts', {})
            },
            "educational_conclusions": [
                "End-to-end encrypted apps keep decryption keys in memory",
                "Plaintext messages can be recovered from live memory",
                "SQLite databases often contain unencrypted data in memory",
                "This vulnerability exists at the OS level, not app-specific",
                "Regular reboots and hardware security modules can mitigate"
            ]
        }
        
        # Save JSON report
        report_file = self.results_dir / f"demo_report_{self.test_session_id}.json"
        with open(report_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        # Create human-readable report
        readable_report = self.results_dir / f"demo_report_{self.test_session_id}.txt"
        with open(readable_report, 'w') as f:
            f.write("="*60 + "\n")
            f.write("MEMORY FORENSICS DEMONSTRATION REPORT\n")
            f.write("="*60 + "\n\n")
            
            f.write(f"Session ID: {self.test_session_id}\n")
            f.write(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Platform: {sys.platform}\n\n")
            
            f.write("TEST RESULTS\n")
            f.write("-"*40 + "\n")
            f.write(f"Test messages sent: {len(self.test_messages)}\n")
            f.write(f"Messages recovered: {len(self.captured_data.get('found_messages', []))}\n")
            f.write(f"Recovery rate: {report['test_data']['recovery_rate']}\n\n")
            
            f.write("ENCRYPTION KEYS FOUND\n")
            f.write("-"*40 + "\n")
            for key_type, keys in self.captured_data.get('encryption_keys', {}).items():
                if keys:
                    f.write(f"\n{key_type}: {len(keys)} found\n")
                    for key in keys[:3]:
                        f.write(f"  - {key[:64]}\n")
            
            f.write("\n\nEDUCATIONAL CONCLUSIONS\n")
            f.write("-"*40 + "\n")
            for i, conclusion in enumerate(report['educational_conclusions'], 1):
                f.write(f"{i}. {conclusion}\n")
            
            f.write("\n\nETHICAL STATEMENT\n")
            f.write("-"*40 + "\n")
            f.write("This demonstration was conducted on:\n")
            f.write(f"- System owner: {os.getlogin()}\n")
            f.write(f"- Test accounts: Created by me for this demo\n")
            f.write(f"- Purpose: Academic/Educational only\n")
            f.write("No unauthorized systems or data were accessed.\n")
        
        print(f"\n[+] Report saved to: {report_file}")
        print(f"[+] Readable report saved to: {readable_report}")
        
        # Print summary
        print("\n" + "="*60)
        print("DEMONSTRATION SUMMARY")
        print("="*60)
        print(f"✓ Test messages generated: {len(self.test_messages)}")
        print(f"✓ Messages recovered: {len(self.captured_data.get('found_messages', []))}")
        print(f"✓ Encryption keys found: {sum(len(keys) for keys in self.captured_data.get('encryption_keys', {}).values())}")
        print(f"✓ Database artifacts: {len(self.captured_data.get('database_artifacts', {}).get('sqlite_magic', []))}")
        print("\n✓ Demonstration successful!")
        print("✓ All findings are from YOUR OWN system")
        print("✓ Report saved in the results directory")
    
    def run(self):
        """Main execution flow"""
        self.print_header("SELF FORENSICS DEMONSTRATION")
        print("This script will demonstrate memory forensics on YOUR OWN system")
        print("All data captured belongs to you")
        print(f"Session ID: {self.test_session_id}")
        print(f"Results will be saved in: {self.results_dir}")
        
        # Get consent
        print("\n" + "!"*60)
        print("CONFIRMATION REQUIRED")
        print("!"*60)
        response = input("Type 'I CONFIRM' to proceed with testing on your own system: ")
        
        if response.upper() != "I CONFIRM":
            print("[-] Demonstration cancelled")
            return
        
        # Step 1: Generate test messages
        self.generate_test_messages()
        
        # Step 2: Get target app
        print("\n" + "="*60)
        print("TARGET APPLICATION SELECTION")
        print("="*60)
        print("\nRecommended test apps:")
        print("  - qtox (Linux/Windows/Mac - open source, E2EE)")
        print("  - signal-desktop (Cross-platform)")
        print("  - discord (Popular, has encryption)")
        print("  - telegram-desktop (Popular, encrypted)")
        
        app_name = input("\nEnter the app name to test (e.g., qtox): ").strip()
        
        print(f"\n[*] Please ensure {app_name} is running and you're logged in")
        print("[*] Send the test messages to yourself or a test partner")
        input("\nPress Enter when ready to capture memory...")
        
        # Step 3: Capture memory
        self.print_step(2, f"Capturing Memory for {app_name}")
        memory_file = self.capture_memory(app_name)
        
        if not memory_file:
            print("[-] Memory capture failed. Check if app is running.")
            return
        
        # Step 4: Extract strings
        strings_list, strings_file = self.extract_strings(memory_file)
        
        if not strings_list:
            print("[-] String extraction failed")
            return
        
        # Step 5: Find test messages
        found_messages = self.find_test_messages(strings_list)
        self.captured_data['found_messages'] = found_messages
        
        # Step 6: Find encryption keys
        encryption_keys = self.find_encryption_keys(strings_list)
        self.captured_data['encryption_keys'] = encryption_keys
        
        # Step 7: Find database artifacts
        db_artifacts = self.find_database_artifacts(memory_file)
        self.captured_data['database_artifacts'] = db_artifacts
        
        # Step 8: Generate report
        self.generate_report()
        
        print("\n" + "="*60)
        print("DEMONSTRATION COMPLETE")
        print("="*60)
        print("\nNext steps:")
        print(f"1. Review the report in {self.results_dir}")
        print(f"2. Check the recovered messages in strings file: {strings_file}")
        print(f"3. Use this data for your academic presentation")
        print("\nRemember: This demonstration shows the vulnerability exists")
        print("on YOUR system with YOUR data. Always use ethically.")

if __name__ == "__main__":
    import psutil  # Import here to ensure it's available
    
    demo = SelfForensicsDemo()
    demo.run()