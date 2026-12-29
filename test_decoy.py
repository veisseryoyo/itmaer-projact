#!/usr/bin/env python3
"""
TEST_DECOY.PY — Harmless classroom test script for malware_response.py

This file is SAFE. It does NOT capture keystrokes, does NOT open network
connections, and does NOT persist itself.

It only imports `pynput` so that malware_response.py will flag it as a
"suspicious module" during testing.  It also lives in a user-writable
location so the "suspicious path" check triggers too.

Usage (classroom exercise):
    1. Copy this file into a temp/startup location:
       cp test_decoy.py /tmp/test_decoy.py          (Linux)
       copy test_decoy.py %TEMP%\test_decoy.py     (Windows)

    2. Run it in the background:
       python3 /tmp/test_decoy.py &                 (Linux)
       start pythonw test_decoy.py                  (Windows)

    3. Run the detector:
       python3 malware_response.py                  (report only)
       python3 malware_response.py --auto-kill --yes (kill it)
"""

# NOTE: This import is what the detector flags.  It is wrapped in try/except
# so the decoy runs even if pynput is not installed — it does NOT actually
# capture keystrokes or open any network connection.
try:
    import pynput  # noqa: F401  <-- detector flags this text
except ImportError:
    pass

print("=== TEST DECOY RUNNING ===")
print("This is a harmless classroom test script.")
print("It imports pynput but does NOT capture keystrokes.")
print("It does NOT open any network connections.")
print("It does NOT persist itself.")
print("==========================")

try:
    while True:
        import time
        time.sleep(60)
except KeyboardInterrupt:
    print("Decoy stopped.")
