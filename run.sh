#!/bin/bash
# Run tools from the project's virtual environment.
#
# Usage:
#   ./run.sh                      # runs malware_response.py (report only)
#   ./run.sh response             # runs malware_response.py
#   ./run.sh response --auto-kill --yes
#   ./run.sh main                 # runs main.py (VirusTotal GUI)
#   ./run.sh vt                   # runs main.py
#
cd "$(dirname "$0")"

SCRIPT="malware_response.py"

case "$1" in
  main|vt|virustotal)
    SCRIPT="main.py"
    shift
    ;;
  response|malware|detector)
    SCRIPT="malware_response.py"
    shift
    ;;
esac

exec .venv/bin/python "$SCRIPT" "$@"
