#!/bin/bash
# quick_test_qtox.sh - Quick test with qTox

echo "=========================================="
echo "Quick Test with qTox"
echo "=========================================="

# Start qTox if not running
if ! pgrep -x "qtox" > /dev/null; then
    echo "Starting qTox..."
    qtox &
    sleep 5
fi

echo ""
echo "Instructions:"
echo "1. Create a test account in qTox (or use ToxMe)"
echo "2. Send test messages to yourself"
echo "3. Use the messages from the test list above"
echo ""
read -p "Press Enter when messages have been sent..."

# Run the Python script
python3 self_forensics_demo.py

echo ""
echo "Check the results directory for findings!"