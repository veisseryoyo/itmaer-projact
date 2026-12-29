# Anti-Virus Project — Programmers Academy (Itamar) and foxy 

Defensive security toolkit for detecting and responding to simple Python-based malware
(keyloggers, input hooks, hidden consoles, suspicious persistence, and data exfiltration).
Built for educational/classroom use.

## Project Structure

```
anti virus project/
├── main.py                      # VirusTotal scanner (pygame GUI)
├── main.py.bak                  # Backup of main.py
├── malware_detector.py          # Read-only Python malware detector (reports only)
├── malware_response.py          # Active-response detector (kill + delete)
├── test_decoy.py                # Harmless classroom test script
├── run.sh                       # Launcher for both tools
├── .env                         # Environment variables (VT_API_KEY, etc.)
├── .env.example                 # Example environment variables
└── .venv/                       # Project virtual environment
```

## Tools Overview

| Tool | File | Kills Processes? | Deletes Files? | Use Case |
|------|------|-----------------|----------------|----------|
| Read-only Detector | `malware_detector.py` | No | No | Safe scanning, reporting findings |
| Active Responder | `malware_response.py` | Yes (optional) | Yes (optional) | Kill threats, remove persistence |
| VirusTotal Scanner | `main.py` | No | No (quarantine optional) | File hash lookup via VirusTotal API |
| Test Decoy | `test_decoy.py` | N/A | N/A | Safe test target for the detector |

---

## Getting Started

### 1. Activate the virtual environment

```bash
cd "$HOME/programmersacademy-itamar/anti virus project"
source .venv/bin/activate
```

### 2. Install dependencies

```bash
pip install psutil
```

For `main.py` (VirusTotal GUI) you also need:
```bash
pip install pygame requests python-dotenv
```

---

## malware_response.py — Active-Response Detector

Scans for Python-based malware indicators and can optionally kill processes or
delete persistence files/tasks.

### How it works

1. **Lists Python processes** — finds all `python`, `pythonw`, `python3` processes.
2. **Flags suspicious indicators**:
   - Hook libraries in command line or script file (`pynput`, `keyboard`, `pyautogui`, etc.)
   - Hidden console window (`pythonw.exe` on Windows)
   - Script running from Temp, Startup, AppData, or other user-writable locations
   - Outbound network connections to non-loopback addresses
3. **Scans persistence locations** — Startup folders, AppData, Temp, Scheduled Tasks (Windows).
4. **Prints a color-coded report** with severity, reason, and manual check steps.
5. **Optional actions** — kill flagged processes, delete persistence files/tasks.

### Usage

```bash
# Report only (safe — recommended first)
./run.sh response

# Kill flagged processes (asks before each kill)
./run.sh response --auto-kill

# Kill without asking
./run.sh response --auto-kill --yes

# Delete persistence files and scheduled tasks (asks before each)
./run.sh response --auto-delete

# Kill + delete, no prompts (destructive)
./run.sh response --auto-kill --auto-delete --yes
```

Or run directly:
```bash
python3 malware_response.py [--auto-kill] [--auto-delete] [--yes]
```

### Safety Guards

- **Never kills itself, PID 1, or core system processes** (`csrss.exe`, `systemd`, `init`, etc.)
- **Never deletes files under system directories** (`C:\Windows\`, `C:\Program Files\`, `/usr/`, `/bin/`, `/etc/`, etc.)
- **Prompts before every kill/delete** unless `--yes` is passed
- **Graceful shutdown** — sends terminate first, waits 3 seconds, then force-kills

---

## malware_detector.py — Read-Only Detector

Same detection logic as `malware_response.py` but **never** kills or deletes anything.
Use this when you want to review findings before taking action.

### Usage
```bash
python3 malware_detector.py
```

---

## run.sh — Launcher

```bash
./run.sh                    # Runs malware_response.py (report only)
./run.sh response           # Runs malware_response.py
./run.sh response --auto-kill --auto-delete --yes
./run.sh main               # Runs main.py (VirusTotal GUI)
./run.sh vt                 # Runs main.py
```

---

## test_decoy.py — Harmless Test Script

A safe classroom test target. It contains the text `import pynput` (which the
detector flags) but is wrapped in `try/except ImportError` so it runs even if
`pynput` is not installed. It does **not** capture keystrokes, **not** open
network connections, and **not** persist itself.

### Test Procedure

```bash
cd "$HOME/programmersacademy-itamar/anti virus project"

# Copy decoy to a temp location (simulates malware dropping a script)
cp test_decoy.py /tmp/test_decoy.py

# Run the decoy in the background
python3 /tmp/test_decoy.py &

# Run the detector (report only — safe)
./run.sh response

# Expected output: SUSPICIOUS MODULE / HIGH severity for /tmp/test_decoy.py

# Clean up
kill %1
rm -f /tmp/test_decoy.py
```

To test auto-kill, run `./run.sh response --auto-kill --yes` while the decoy is running.
To test auto-delete, place a `.py` file in a Startup/AppData folder and run with `--auto-delete`.

---

## Detection Logic Explained

| Indicator | What It Catches | Severity |
|-----------|----------------|----------|
| Suspicious module in cmdline | `pynput`, `keyboard`, etc. in process arguments | HIGH |
| Suspicious module in script file | Same libraries imported inside a `.py` file | HIGH |
| Hidden console (`pythonw.exe`) | Python with no visible window (Windows) | MEDIUM |
| Suspicious path | Script running from Temp, Startup, AppData | MEDIUM |
| Outbound network connection | Python process connected to remote non-loopback IP | MEDIUM |
| Persistence file | `.py`/`.pyw` in Startup, AppData, autostart folders | LOW |
| Scheduled task | Windows task launching a Python script | LOW |

### Severity Definitions

- **HIGH** — Strong indicator of keylogger/implant behavior (hook libraries, network exfiltration).
- **MEDIUM** — Suspicious but could be legitimate (hidden console, temp path, network connection).
- **LOW** — Persistence mechanism; common malware technique but not proof of malware by itself.

---

## Limitations

This is an **educational/classroom tool**, not a production antivirus.

- Only detects **simple, static** Python malware indicators.
- Will **not** detect:
  - Malware that downloads hooks at runtime
  - Encrypted or obfuscated payloads
  - Non-Python malware (C++, Go, Rust, etc.)
  - Rootkits or kernel-level threats
  - Malware running under a different interpreter name
- Network connections may be missed if they are short-lived or use DNS/HTTPS exfiltration.
- Requires `psutil` and may need admin/root privileges to see all processes and connections.

---

## Disclaimer

> **For defensive security education only.** Only run on systems you own or have
> written permission to administer. `--auto-kill` and `--auto-delete` permanently
> stop processes and delete files. The authors are not responsible for damage
> caused by misuse.

---

## File Summary

| File | Lines | Language | Role |
|------|-------|----------|------|
| `malware_response.py` | ~280 | Python | Active detector + responder |
| `malware_detector.py` | ~420 | Python | Read-only detector |
| `main.py` | ~630 | Python | VirusTotal GUI scanner |
| `test_decoy.py` | ~45 | Python | Safe test target |
| `run.sh` | ~20 | Bash | Tool launcher |
