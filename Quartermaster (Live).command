#!/bin/zsh
# Double-click to start the live scope on your real network.
# Asks for your Mac password (needed to listen to network traffic).
cd "$(cd "$(dirname "$0")" && pwd)" || exit 1
clear
echo "Starting Digital Quartermaster — LIVE watch on en1."
echo "Enter your Mac password when asked. Press 'q' in the scope to secure the watch."
echo
# Uses your private roster if present (roster.local.json), else the example one.
ROSTER="roster.json"; [ -f roster.local.json ] && ROSTER="roster.local.json"
sudo .venv/bin/python quartermaster.py --scope --sweep -i en1 -r "$ROSTER"
echo
echo "Watch secured. You can close this window."
