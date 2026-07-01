#!/bin/zsh
# Double-click to run the demo scope (no password, synthetic contacts).
# Best for showing people how it works. Press 'q' to quit.
cd "$(cd "$(dirname "$0")" && pwd)" || exit 1
clear
echo "Starting Digital Quartermaster — DEMO. Press 'q' in the scope to quit."
echo
.venv/bin/python quartermaster.py --demo -r roster.json
echo
echo "Demo ended. You can close this window."
