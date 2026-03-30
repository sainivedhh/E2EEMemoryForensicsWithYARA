# 🔍 Live Memory Forensics Suite
**For Investigating E2EE Messaging Applications**

[![Python Version](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Platform](https://img.shields.io/badge/Platform-Windows-lightgrey.svg)]()

> A powerful, open-source volatile memory forensics pipeline that bypasses End-to-End Encryption (E2EE) by extracting plaintext messaging artifacts, encryption keys, and IOCs directly from live process RAM.

---

## 📖 Overview

End-to-End Encrypted (E2EE) platforms like **WhatsApp**, **Signal**, and **Telegram** make conventional disk forensics and network traffic analysis nearly impossible. However, to display messages to a user, these applications must temporarily decrypt their payloads in volatile memory (RAM). 

This tool automates the extraction of these fleeting artifacts before they are overwritten. It provides an enterprise-grade web dashboard capable of capturing live process memory, hunting for encryption keys using Shannon Entropy, and cross-referencing injected threats using **YARA**.

---

## ✨ Key Features

- **🛡️ E2EE Circumvention:** Safely extracts decrypted WhatsApp JIDs, group identifiers, session URLs, and message fragments directly from active windows.
- **🦠 YARA Threat Intelligence:** Compiles and scans active RAM dumps against `.yar` signatures to detect memory-resident malware, injected DLLs, and cryptominers.
- **📂 File Carver Engine:** Scrapes the heap for "Magic Header Bytes" to locate executing binaries (`MZ`), PDFs, and SQLite databases stored entirely in RAM.
- **🌐 Network IOC Extractor:** Captures Indicators of Compromise (IOCs) including IPv4 addresses, domains, and known Crypto-wallet strings.
- **🔐 Encryption Key Finder:** Scans memory chunks for cryptographic payloads using advanced entropy heuristics (Shannon Entropy formulas).
- **🖥️ Premium Web Dashboard:** A beautiful, responsive, glassmorphism UI built with Vanilla JS that connects to a high-speed Python FastAPI backend.
- **💾 Offline Reporting:** Extracted memory structures are securely saved as local JSON reports for chain-of-custody preservation.

---

## 🛠️ Tech Stack & Requirements

- **Backend:** Python 3, FastAPI, Uvicorn, Sysinternals APIs (`ctypes`), `psutil`, `yara-python`.
- **Frontend:** HTML5, CSS3, Vanilla JavaScript.
- **Target OS:** Windows 10/11 x64 (Requires Administrator Privileges for deep memory access).

---

## 🚀 Installation & Setup

1. **Clone the repository:**
   ```bash
   git clone https://github.com/yourusername/Live-Memory-Forensics.git
   cd Live-Memory-Forensics
   ```

2. **Set up a Virtual Environment & Install Dependencies:**
   ```bash
   python -m venv venv
   .\venv\Scripts\activate
   pip install fastapi uvicorn psutil yara-python
   ```

3. **Start the FastAPI Backend:**
   *Note: Ensure your terminal has Administrator Privileges so it can read protected process memory.*
   ```bash
   python backend/main.py
   ```
   *The backend will boot up on `http://localhost:8085`*

4. **Start the Web Dashboard (Frontend):**
   Open a **new** terminal tab:
   ```bash
   cd frontend
   python -m http.server 3000
   ```

5. **Access the Suite:**
   Open your browser and navigate to `http://localhost:3000`.

---

## 🎯 How it Works

1. **Target Identification:** The web portal lists all actively running processes and their memory signatures. 
2. **Native Acquisition:** Using the Windows `ReadProcessMemory` API, the scanner dumps chunks of active heap memory straight into the multi-stage extraction pipeline.
3. **Artifact Discovery:** Memory arrays are processed through four independent heuristic extractors (Chat Extractor, YARA Scanner, Carver, IOC Hunter).
4. **Intelligence Parsing:** Discovered intel is stripped of null-bytes, sanitized, scored, and delivered natively to the asynchronous UI grids.

---

## 📚 Authors & Academic Thesis

This pipeline was designed and implemented as part of a formal academic Capstone/Thesis at the **Amrita School of Computing**.

- **Sai Nivedh S** (CH.SC.U4CYS23041)
- **Samudrala Sai Satya Vikas** (CH.SC.U4CYS23042)
- **Guided by:** Prof. K. Geetha (CSE-CYS Dept.)

---

## ⚠️ Legal Disclaimer
*This tool was built strictly for academic research, authorized digital forensics, and law enforcement applications. Memory acquisition should only be executed on authorized endpoints where proper consent has been obtained. The authors hold no liability for the misuse of this platform.*
