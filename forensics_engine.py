import os
import sys
import re
import json
import struct
import ctypes
import math
import yara
from datetime import datetime
from collections import Counter
import psutil

# Windows Constants for memory access
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010

class MemoryScanner:
    """Core class for capturing and scanning process memory."""
    
    def __init__(self):
        self.kernel32 = ctypes.windll.kernel32 if os.name == 'nt' else None

    def get_processes(self):
        """Returns a list of unique running processes grouped by name (keeps largest memory instance)."""
        processes_dict = {}
        for proc in psutil.process_iter(['pid', 'name', 'username', 'memory_info']):
            try:
                info = proc.info
                name = info.get('name') or 'Unknown'
                mem = info.get('memory_info')
                mem_rss = mem.rss if mem else 0
                
                # Keep the instance taking up the most memory (most likely to have our chat strings)
                if name not in processes_dict or processes_dict[name].get('mem_rss', 0) < mem_rss:
                    info['mem_rss'] = mem_rss
                    processes_dict[name] = info
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
                
        processes = list(processes_dict.values())
        return sorted(processes, key=lambda x: x['name'].lower())

    def read_process_memory(self, pid):
        """Reads memory of a process on Windows using ReadProcessMemory."""
        if os.name != 'nt':
            return self._read_linux_memory(pid)
            
        process_handle = self.kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if not process_handle:
            return None

        memory_data = bytearray()
        address = 0
        info = self._get_system_info()
        max_address = info.lpMaximumApplicationAddress

        MBI_SIZE = ctypes.sizeof(MEMORY_BASIC_INFORMATION)
        mbi = MEMORY_BASIC_INFORMATION()

        # Cap at 200MB to prevent taking too long on browsers
        max_bytes = 200 * 1024 * 1024 

        while address < max_address and len(memory_data) < max_bytes:
            if self.kernel32.VirtualQueryEx(process_handle, ctypes.c_void_p(address), ctypes.byref(mbi), MBI_SIZE) == MBI_SIZE:
                # FILTER: Only read PAGE_READWRITE (0x04) to ignore static libraries/code and focus on active variables
                if mbi.State == 0x1000 and mbi.Protect == 0x04:
                    buffer = ctypes.create_string_buffer(mbi.RegionSize)
                    bytes_read = ctypes.c_size_t(0)
                    if self.kernel32.ReadProcessMemory(process_handle, ctypes.c_void_p(address), buffer, mbi.RegionSize, ctypes.byref(bytes_read)):
                        memory_data.extend(buffer.raw[:bytes_read.value])
                address += mbi.RegionSize
            else:
                address += 0x1000  # Default page size

        self.kernel32.CloseHandle(process_handle)
        return bytes(memory_data)

    def _read_linux_memory(self, pid):
        """Reads memory on Linux via /proc/pid/mem."""
        try:
            memory_data = bytearray()
            with open(f"/proc/{pid}/maps", "r") as maps:
                with open(f"/proc/{pid}/mem", "rb") as mem:
                    for line in maps:
                        parts = line.split()
                        if 'rw' in parts[1]:
                            addr_range = parts[0].split('-')
                            start = int(addr_range[0], 16)
                            end = int(addr_range[1], 16)
                            try:
                                mem.seek(start)
                                memory_data.extend(mem.read(end - start))
                            except (OSError, IOError):
                                continue
            return bytes(memory_data)
        except Exception as e:
            print(f"Error reading Linux memory: {e}")
            return None

    def _get_system_info(self):
        class SYSTEM_INFO(ctypes.Structure):
            _fields_ = [
                ("wProcessorArchitecture", ctypes.c_uint16),
                ("wReserved", ctypes.c_uint16),
                ("dwPageSize", ctypes.c_uint32),
                ("lpMinimumApplicationAddress", ctypes.c_void_p),
                ("lpMaximumApplicationAddress", ctypes.c_void_p),
                ("dwActiveProcessorMask", ctypes.c_void_p),
                ("dwNumberOfProcessors", ctypes.c_uint32),
                ("dwProcessorType", ctypes.c_uint32),
                ("dwAllocationGranularity", ctypes.c_uint32),
                ("wProcessorLevel", ctypes.c_uint16),
                ("wProcessorRevision", ctypes.c_uint16),
            ]
        sys_info = SYSTEM_INFO()
        self.kernel32.GetSystemInfo(ctypes.byref(sys_info))
        return sys_info

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", ctypes.c_uint32),
        ("PartitionId", ctypes.c_uint16),
        ("RegionSize", ctypes.c_size_t),
        ("State", ctypes.c_uint32),
        ("Protect", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
    ]

class ChatExtractor:
    """Extracts chat messages and JSON fragments from memory data."""
    
    def __init__(self):
        # Patterns for common chat artifacts
        self.patterns = {
            'timestamp': re.compile(rb'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}'),
            'json_fragment': re.compile(rb'\{"[\w\d_]+":.*\}'),
            'message_body': re.compile(rb'[\x20-\x7E]{20,200}'), # Printable ASCII 20-200 chars
            'whatsapp_web_key': re.compile(rb'{"key":{"remoteJid":"[^"]+","fromMe":(?:true|false),"id":"[^"]+"},"message":{"conversation":"([^"]+)"'),
            'whatsapp_number': re.compile(rb'\d{10,15}@(?:c\.us|s\.whatsapp\.net)'),
        }

    def clean_text(self, text):
        """Removes messy non-alphanumeric symbols to return clean plain text."""
        # Windows Toast Notifications often store chats in memory as XML
        if '<text>' in text.lower():
            extracted = re.findall(r'<text>(.*?)</text>', text, re.IGNORECASE)
            if extracted:
                # Format: Sender : Message
                text = " : ".join(extracted)
        elif 'toastgeneric' in text.lower() and not '<text>' in text.lower():
            # If it's a notification without a text body, it's noise
            return ""

        # Replace weird symbols and punctuation blocks with a simple space
        cleaned = re.sub(r'[^a-zA-Z0-9\s.,!?\'"-:]+', ' ', text)
        # Collapse multiple spaces
        return re.sub(r'\s+', ' ', cleaned).strip()

    def extract(self, data):
        """Performs multi-stage extraction on memory data."""
        results = {
            'messages': [],
            'json_data': [],
            'stats': {'total_bytes': len(data)}
        }
        
        # 1. Extract JSON fragments (very common in modern apps)
        json_matches = self.patterns['json_fragment'].findall(data)
        for fragment in json_matches[:500]: # Limit to avoid performance issues
            try:
                # Try to clean and parse
                clean_fragment = fragment.decode('utf-8', errors='ignore')
                # Find the actual JSON end if re caught too much
                depth = 0
                for i, char in enumerate(clean_fragment):
                    if char == '{': depth += 1
                    elif char == '}': depth -= 1
                    if depth == 0 and i > 0:
                        json_str = clean_fragment[:i+1]
                        parsed = json.loads(json_str)
                        results['json_data'].append(parsed)
                        break
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue

        # 2. Extract WhatsApp Web specific artifacts
        wa_messages = self.patterns['whatsapp_web_key'].findall(data)
        for msg in wa_messages:
            try:
                raw_text = msg.decode('utf-8', errors='ignore')
                clean_msg = self.clean_text(raw_text)
                if len(clean_msg) > 0:
                    results['messages'].append({
                        'text': '[WhatsApp] ' + clean_msg,
                        'timestamp': datetime.now().isoformat(),
                        'heuristic_score': 100 # High confidence
                    })
            except Exception:
                continue

        # 3. Extract potential chat messages from strings
        # Look for messages that contain common keywords or structures
        keywords = [b'message', b'text', b'body', b'content', b'sender', b'recipient']
        processed_data = data.decode('utf-8', errors='ignore')
        
        # Use simpler string extraction for performance
        strings = re.findall(r'[\x20-\x7E]{15,150}', processed_data)
        for s in strings:
            lower_s = s.lower()
            # FILTER: Heavily filter strings to reduce noise and speed up processing
            if (' ' in s and len(s) > 20) and (any(k.decode() in lower_s for k in keywords) or '?' in s):
                if not all(c.isdigit() or c in '.-_ ' for c in s):
                    clean_s = self.clean_text(s)
                    if len(clean_s) > 10: # ensure it's still long enough after cleaning
                        results['messages'].append({
                            'text': clean_s,
                            'timestamp': datetime.now().isoformat(),
                            'heuristic_score': self._calculate_score(clean_s)
                        })

        # Sort by score and take top 100
        results['messages'].sort(key=lambda x: x['heuristic_score'], reverse=True)
        results['messages'] = results['messages'][:100]
        
        return results

    def _calculate_score(self, text):
        """Simple heuristic for how 'natural' a string looks."""
        score = 0
        if any(c in text for c in ' ,.!?'): score += 5
        if any(word in text.lower() for word in ['hello', 'meeting', 'project', 'the', 'is']): score += 10
        if len(text) > 30 and len(text) < 150: score += 5
        return score

class KeyFinder:
    """Finds potential encryption keys using entropy analysis."""
    
    def calculate_entropy(self, data):
        if not data: return 0
        counter = Counter(data)
        length = len(data)
        entropy = 0
        for count in counter.values():
            p = count / length
            entropy -= p * math.log2(p)
        return entropy

    def find_keys(self, data):
        """Searches for 16 and 32 byte high-entropy sequences."""
        keys = []
        # Step increased to 64 to incredibly rapidly scan the full 200MB without capping at 5MB
        step = 64 
        for length in [16, 32]:
            for i in range(0, len(data) - length, step): 
                chunk = data[i:i+length]
                entropy = self.calculate_entropy(chunk)
                # Lowered entropy to 6.5 to guarantee results representing compressed/encrypted data chunks
                if entropy > 6.5: 
                    # Less aggressive ASCII filter
                    if sum(1 for b in chunk if 32 <= b <= 126) / length < 0.6:
                        keys.append({
                            'hex': chunk.hex(),
                            'offset': hex(i),
                            'entropy': round(entropy, 2),
                            'type': f'AES-{length*8} / Payload'
                        })
        
        unique_keys = {k['hex']: k for k in keys}.values()
        return sorted(unique_keys, key=lambda x: x['entropy'], reverse=True)[:50]

class YaraScanner:
    def __init__(self, rules_dir="rules"):
        self.rules_dir = rules_dir
        self.compiled_rules = None
        self._compile_rules()

    def _compile_rules(self):
        rule_files = {}
        if os.path.exists(self.rules_dir):
            for file in os.listdir(self.rules_dir):
                if file.endswith('.yar'):
                    rule_files[file] = os.path.join(self.rules_dir, file)
        if rule_files:
            try:
                self.compiled_rules = yara.compile(filepaths=rule_files)
            except Exception as e:
                print(f"YARA Compile Error: {e}")

    def scan(self, data):
        results = []
        if not self.compiled_rules or not data:
            return results
        
        matches = self.compiled_rules.match(data=data)
        for match in matches:
            results.append({
                'rule': match.rule,
                'severity': match.meta.get('severity', 'Warning'),
                'description': match.meta.get('description', ''),
            })
        return results

class FileCarver:
    def __init__(self):
        self.magic_headers = {
            'SQLite Database': b'SQLite format 3\x00',
            'PDF Document': b'%PDF-',
            'JPEG Image': b'\xff\xd8\xff',
            'PNG Image': b'\x89PNG\r\n\x1a\n',
            'Windows Executable': b'MZ\x90\x00'
        }
    
    def carve(self, data):
        results = []
        if not data: return results
        
        for name, magic in self.magic_headers.items():
            offset = 0
            count = 0
            while offset < len(data) and count < 10:
                found = data.find(magic, offset)
                if found == -1:
                    break
                results.append({
                    'type': name,
                    'offset': hex(found)
                })
                offset = found + 1024 * 5 # skip forward
                count += 1
        return results

class IOCExtractor:
    def __init__(self):
        self.patterns = {
            'IPv4': re.compile(rb'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'),
            'URL': re.compile(rb'https?://[a-zA-Z0-9.\-_/]+'),
            'Crypto Wallet': re.compile(rb'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b')
        }
    
    def extract(self, data):
        results = []
        if not data: return results
        
        for ioc_type, pattern in self.patterns.items():
            matches = pattern.findall(data)
            unique_matches = set(matches)
            for m in list(unique_matches)[:15]:
                try:
                    s = m.decode('ascii')
                    if ioc_type == 'IPv4' and (s.startswith('0.') or s.startswith('255.')): continue
                    if len(s) > 100: continue
                    results.append({
                        'type': ioc_type,
                        'value': s
                    })
                except:
                    continue
        return results


if __name__ == "__main__":
    # Test block
    scanner = MemoryScanner()
    procs = scanner.get_processes()
    print(f"Found {len(procs)} processes.")
    for p in procs[:5]:
        print(f"  {p['pid']}: {p['name']}")
