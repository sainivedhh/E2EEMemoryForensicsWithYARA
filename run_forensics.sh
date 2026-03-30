#!/bin/bash
# Automated Memory Forensics Pipeline

echo "=========================================="
echo "Live Memory Forensics for E2EE Messaging"
echo "=========================================="

TARGET_APP=${1:-"qtox"}
MEMORY_DUMP=${2:-""}

# Step 1: Capture Memory
if [ -z "$MEMORY_DUMP" ]; then
    echo "[1/4] Capturing memory for $TARGET_APP..."
    python3 capture_memory.py "$TARGET_APP"
    
    # Find the latest dump
    MEMORY_DUMP=$(ls -t *.dump 2>/dev/null | head -1)
fi

if [ -z "$MEMORY_DUMP" ]; then
    echo "[-] No memory dump found. Exiting."
    exit 1
fi

echo "[+] Using memory dump: $MEMORY_DUMP"

# Step 2: Extract Strings
echo "[2/4] Extracting strings..."
strings -n 8 "$MEMORY_DUMP" > strings_output.txt
echo "[+] Strings saved to strings_output.txt"

# Step 3: Search for Keys and Messages
echo "[3/4] Searching for encryption keys..."
python3 aes_key_finder.py "$MEMORY_DUMP"

echo "[4/4] Searching for messages..."
grep -i -E "(message|text|hello|hi|chat|conversation)" strings_output.txt | \
    grep -v "^[[:space:]]*$" > messages_found.txt

echo ""
echo "=========================================="
echo "Analysis Complete!"
echo "=========================================="
echo "Files generated:"
echo "  - strings_output.txt      (all extracted strings)"
echo "  - messages_found.txt      (potential messages)"
echo "  - key_finder_report.txt   (encryption keys found)"
echo ""
echo "Review these files for decrypted content!"