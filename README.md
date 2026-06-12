# 🌐 Network Sniffer

A real-time network packet analyzer with a live web dashboard. Built with Python and Flask — captures live traffic directly in your browser with zero page refresh.

**by [Obaid Ur Rehman](https://github.com/obaidbalouch1)**

---

## 📸 Preview

> Dark-themed web dashboard with live packet stream, protocol stats, and detail popups.

```
┌─────────────────────────────────────────────────────────────┐
│  🌐 Network Sniffer          ● Capturing    1,204 packets   │
├─────────────────────────────────────────────────────────────┤
│  Interface: [Wi-Fi (192.168.1.5) ▼]  Filter: [All ▼]       │
│  [▶ Start]  [■ Stop]  [⬇ Export CSV]  [✕ Clear]            │
├──────┬──────┬──────┬──────┬──────┬──────┬──────┬───────────┤
│ 1204 │ 2.4MB│ TCP  │ UDP  │ ICMP │ DNS  │ ARP  │ Other     │
│ pkts │ total│  892 │  210 │   18 │   67 │    5 │    12     │
├──────┴──────┴──────┴──────┴──────┴──────┴──────┴───────────┤
│  #   TIME    SOURCE IP       DST IP          PROTO  LENGTH  │
│  1   09:12   192.168.1.5  →  23.44.5.122     TCP    1452B  │
│  2   09:12   192.168.1.5  →  23.44.5.122     HTTPS  128B   │
│  3   09:12   8.8.8.8      →  192.168.1.5     DNS    56B    │
└─────────────────────────────────────────────────────────────┘
```

---

## ✨ Features

- **Live packet capture** — streams packets to the browser in real time via SSE
- **No WinPcap/Npcap required** — uses Windows raw sockets natively
- **Protocol detection** — TCP, UDP, ICMP, DNS, HTTP, HTTPS, ARP
- **Stats dashboard** — per-protocol counters updated every second
- **Packet detail panel** — click any row for full info, ASCII + hex payload
- **Search & filter** — filter by IP, port, or protocol on the fly
- **CSV export** — save captured packet summaries with one click
- **Dark UI** — clean GitHub-style dark theme

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Packet Capture | Python `socket` (raw sockets, `IPPROTO_IP`) |
| Backend | Python, Flask, Server-Sent Events |
| Frontend | HTML, CSS, Vanilla JavaScript |
| Export | CSV via Python `csv` module |

---

## 📋 Requirements

- Python 3.7+
- Windows 10/11
- **Administrator privileges** (required for raw socket access)

---

## ⚡ Quick Start

**1. Clone the repo**
```bash
git clone https://github.com/obaidbalouch1/CodeAlpha_NetworkSniffer.git
cd CodeAlpha_NetworkSniffer
```

**2. Install dependencies**
```bash
pip install -r NetworkSniffer/requirements.txt
```

**3. Run as Administrator**

Open **PowerShell or Command Prompt as Administrator**, then:
```bash
python NetworkSniffer/web_app.py
```

Browser opens automatically at **http://127.0.0.1:5000**

---

## 🖥️ Usage

1. Select your **network interface** from the dropdown
2. Choose a **protocol filter** (optional — defaults to all)
3. Click **▶ Start** to begin capture
4. Click any **table row** to inspect the full packet
5. Click **■ Stop** then **⬇ Export CSV** to save results

---

## 📁 Project Structure

```
NetworkSniffer/
├── web_app.py            # Flask server + SSE packet streaming
├── sniffer_windows.py    # Raw socket capture & packet parsing
├── logger.py             # CSV export handler
├── utils.py              # Formatting utilities
├── main.py               # CLI fallback (non-Windows)
├── templates/
│   └── index.html        # Dashboard UI
├── static/
│   ├── style.css         # Dark theme stylesheet
│   └── app.js            # Frontend — SSE, table, stats, detail panel
├── requirements.txt      # Python dependencies
├── logs/                 # Exported CSV files (auto-created)
└── packets/              # Exported PCAP files (auto-created)
```

---

## 🔍 Supported Protocols

| Protocol | Detection Method |
|---|---|
| TCP | IP protocol number 6 |
| UDP | IP protocol number 17 |
| ICMP | IP protocol number 1 |
| DNS | UDP port 53 |
| HTTP | TCP port 80 / 8080 |
| HTTPS | TCP port 443 |
| ARP | Ethernet type 0x0806 |

---

## ⚠️ Troubleshooting

| Issue | Solution |
|---|---|
| `Permission denied` | Run PowerShell/CMD as Administrator |
| No interfaces in dropdown | Ensure a network adapter is active |
| No packets appearing | Open a browser tab or run `ping google.com` |
| Ports show `—` | Restart the server |
| `ModuleNotFoundError` | Run `pip install -r requirements.txt` |

---

## 📦 Dependencies

```
flask>=3.0.0
scapy>=2.5.0
colorama>=0.4.6
pandas>=2.0.0
psutil>=5.9.0
```

---

## 📄 License

MIT License — free to use, modify, and distribute.

---

<div align="center">
  <strong>Built by Obaid Ur Rehman</strong>
</div>
