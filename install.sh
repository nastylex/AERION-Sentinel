#!/usr/bin/env bash
set -e
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
printf '\nAERION Sentinel setup complete. Start with: source .venv/bin/activate && python sentinel.py\n'
# Author: nastylex
