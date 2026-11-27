$ErrorActionPreference = "Stop"
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Write-Host "AERION Sentinel setup complete. Run: python sentinel.py"
# Author: nastylex
