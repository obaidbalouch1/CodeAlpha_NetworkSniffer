# Windows Setup Guide

Complete guide for running Network Sniffer on Windows 10/11 without WinPcap.

## Prerequisites

- Windows 10 or 11
- Python 3.7+ installed
- Administrator access (required for packet capture)

## Installation Steps

### 1. Install Python (if not already installed)

Download from: https://www.python.org/downloads/

During installation:
- ✓ Check "Add Python to PATH"
- ✓ Check "Install pip"

Verify installation:
```bash
python --version
pip --version
```

### 2. Install Dependencies

Open Command Prompt as Administrator and run:

```bash
cd path\to\NetworkSniffer
pip install -r requirements.txt
```

Wait for all packages to install:
- scapy (packet manipulation)
- colorama (colored output)
- pandas (data handling)
- PySimpleGUI (graphical interface)
- psutil (system utilities)

### 3. Run the Application

#### Option A: GUI Version (Recommended)

```bash
python gui_main.py
```

**Advantages:**
- No WinPcap required
- Easy interface selection
- Visual packet display
- One-click save/export

#### Option B: CLI Version

Open Command Prompt as Administrator:

```bash
python main.py
```

## Running as Administrator

### Method 1: Command Prompt
1. Press `Win + R`
2. Type `cmd`
3. Press `Ctrl + Shift + Enter` (runs as Administrator)
4. Navigate to folder: `cd path\to\NetworkSniffer`
5. Run: `python gui_main.py` or `python main.py`

### Method 2: PowerShell
1. Press `Win + X`
2. Click "Windows Terminal (Admin)"
3. Navigate and run: `python gui_main.py`

### Method 3: Create Shortcut
1. Create batch file `run_sniffer.bat`:
```batch
@echo off
cd /d "%~dp0"
python gui_main.py
pause
```
2. Right-click → Properties → Advanced → Check "Run as Administrator"
3. Double-click to run

## No WinPcap Required!

Network Sniffer for Windows uses **raw sockets** instead of WinPcap:

✓ Works on stock Windows installation
✓ No additional drivers needed
✓ No compatibility issues
✓ Just run with Administrator privileges

## Verifying Installation

Test if everything works:

```bash
python -c "import scapy; import colorama; import PySimpleGUI; print('All OK')"
```

Should output: `All OK`

## Troubleshooting

### "Command not found" or "python not recognized"
- Python not in PATH
- Solution: Reinstall Python with "Add to PATH" checked

### "Access Denied" when installing packages
- Run Command Prompt as Administrator
- Then run: `pip install -r requirements.txt`

### "Permission denied" when running sniffer
- Must run as Administrator (see "Running as Administrator" section)
- GUI will show error if missing privileges

### "No network interfaces found"
- Check Device Manager → Network adapters
- Ensure at least one adapter is enabled
- Try running from Command Prompt instead of PowerShell

### Scapy warning about "No libpcap provider"
- This is normal on Windows
- Application uses raw sockets instead
- Warning can be ignored - everything still works!

## What's Captured

The sniffer can capture:

- TCP connections and traffic
- UDP packets and DNS queries
- ICMP (ping) packets
- ARP requests/replies
- IPv4 traffic
- Packet headers and payloads

## Performance Notes

- Real-time capture of all protocols
- Statistics update live during capture
- Typical memory usage: 50-150 MB
- Can capture hundreds of packets per second
- Export to PCAP/CSV for offline analysis

## Next Steps

1. Read QUICKSTART.md for usage guide
2. Run `python gui_main.py` to start
3. Select your network interface
4. Choose a filter
5. Monitor live packet traffic!

## Educational Resources

- Packet analysis fundamentals
- TCP/IP protocol stack
- Network packet structure
- Wireshark integration (import PCAP files)
- CSV analysis with Excel/Python

## Legal Disclaimer

⚠️ This tool is for authorized network analysis only.

- Only capture traffic on networks you own
- Get explicit permission before monitoring others
- Unauthorized packet capture may violate laws
- Use responsibly and ethically

---

**Ready to start?** Run `python gui_main.py` with Administrator privileges!
