#!/usr/bin/env python3
"""
Advanced AES Key Finder from Memory Dumps
Searches for potential encryption keys using entropy analysis
"""

import re
import sys
import struct
from collections import Counter

class AESKeyFinder:
    def __init__(self, dump_file):
        self.dump_file = dump_file
        self.data = None
        self.load_dump()
    
    def load_dump(self):
        """Load memory dump into memory"""
        try:
            with open(self.dump_file, 'rb') as f:
                self.data = f.read()
            print(f"[+] Loaded {len(self.data)} bytes from {self.dump_file}")
        except Exception as e:
            print(f"[-] Failed to load dump: {e}")
            sys.exit(1)
    
    def calculate_entropy(self, data):
        """Calculate Shannon entropy of data"""
        if not data:
            return 0
        
        entropy = 0
        counter = Counter(data)
        length = len(data)
        
        for count in counter.values():
            probability = count / length
            entropy -= probability * (probability.bit_length() - 1)
        
        return entropy
    
    def find_aes_keys(self):
        """Find potential AES keys in memory"""
        keys = []
        
        # AES-128: 16 bytes, AES-256: 32 bytes
        key_lengths = [16, 24, 32]
        
        print("[*] Searching for AES keys...")
        
        for length in key_lengths:
            for i in range(0, len(self.data) - length):
                candidate = self.data[i:i+length]
                
                # Check entropy (encrypted keys should have high entropy)
                entropy = self.calculate_entropy(candidate)
                
                # Good keys typically have entropy > 7.5
                if entropy > 7.5:
                    # Check if it looks like random bytes
                    if not all(32 <= b <= 126 for b in candidate[:10]):  # Not all printable
                        keys.append({
                            'offset': hex(i),
                            'length': length,
                            'hex': candidate.hex(),
                            'entropy': entropy
                        })
        
        # Remove duplicates and sort by entropy
        keys.sort(key=lambda x: x['entropy'], reverse=True)
        
        return keys[:50]  # Return top 50
    
    def find_sqlite_databases(self):
        """Find SQLite database headers in memory"""
        sqlite_magic = b"SQLite format 3"
        databases = []
        
        offset = 0
        while True:
            offset = self.data.find(sqlite_magic, offset)
            if offset == -1:
                break
            
            # Extract database name if possible
            db_info = {
                'offset': hex(offset),
                'header': self.data[offset:offset+100].hex(),
                'size': 0
            }
            databases.append(db_info)
            offset += 1
        
        return databases
    
    def extract_messages(self, strings_file):
        """Extract message-like content from strings output"""
        messages = []
        
        try:
            with open(strings_file, 'r', errors='ignore') as f:
                for line in f:
                    line = line.strip()
                    
                    # Message patterns
                    if (len(line) > 20 and len(line) < 500 and 
                        any(c.isalpha() for c in line) and
                        not all(ord(c) < 128 for c in line)):  # Mostly ASCII
                        messages.append(line)
        except Exception as e:
            print(f"[-] Error reading strings file: {e}")
        
        return messages
    
    def generate_report(self, keys, databases):
        """Generate comprehensive report"""
        report = "="*60 + "\n"
        report += "AES KEY FINDER REPORT\n"
        report += "="*60 + "\n\n"
        
        report += "Potential AES Keys Found:\n"
        report += "-"*40 + "\n"
        for i, key in enumerate(keys[:20], 1):
            report += f"{i:2}. Offset: {key['offset']:10} "
            report += f"Length: {key['length']:2} "
            report += f"Entropy: {key['entropy']:.2f}\n"
            report += f"    Key: {key['hex']}\n\n"
        
        report += "\nSQLite Databases Found:\n"
        report += "-"*40 + "\n"
        for db in databases[:10]:
            report += f"Offset: {db['offset']}\n"
            report += f"Header: {db['header']}\n\n"
        
        # Save report
        with open("key_finder_report.txt", "w") as f:
            f.write(report)
        
        print("[+] Report saved to key_finder_report.txt")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python aes_key_finder.py <memory_dump.dmp>")
        sys.exit(1)
    
    finder = AESKeyFinder(sys.argv[1])
    
    # Find AES keys
    keys = finder.find_aes_keys()
    print(f"\n[+] Found {len(keys)} potential AES keys")
    for i, key in enumerate(keys[:10], 1):
        print(f"    {i}. {key['hex'][:32]}... (entropy: {key['entropy']:.2f})")
    
    # Find SQLite databases
    databases = finder.find_sqlite_databases()
    print(f"\n[+] Found {len(databases)} SQLite database signatures")
    
    # Generate report
    finder.generate_report(keys, databases)