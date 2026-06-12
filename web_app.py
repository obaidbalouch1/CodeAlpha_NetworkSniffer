"""
Flask web server for Network Sniffer.
Serves the HTML dashboard and streams live packet data to the browser.
"""

import threading
import queue
import socket
import platform
import json
import webbrowser
import time
from datetime import datetime
from flask import Flask, Response, jsonify, request, send_from_directory
from pathlib import Path

# Use Windows raw-socket sniffer; swap for sniffer.NetworkSniffer on Linux/macOS
from sniffer_windows import WindowsNetworkSniffer
import utils

app = Flask(__name__, static_folder="static", template_folder="templates")

# ── Shared state ────────────────────────────────────────────────────────────
sniffer: WindowsNetworkSniffer | None = None
sniff_thread: threading.Thread | None = None

# Every captured packet is pushed here as a JSON-serialisable dict.
# Flask's SSE endpoint drains the queue and sends it to the browser.
packet_queue: queue.Queue = queue.Queue(maxsize=2000)


# ── Packet data builder ──────────────────────────────────────────────────────
def make_packet_dict(packet_num: int, info: dict, protocol: str) -> dict:
    """Turn a captured packet into a plain dict for JSON serialisation."""
    payload_bytes = info.get("payload") or b""
    return {
        "num":       packet_num,
        "time":      datetime.now().strftime("%H:%M:%S"),
        "src_ip":    info.get("src_ip", "N/A"),
        "dst_ip":    info.get("dst_ip", "N/A"),
        "src_port":  info.get("src_port") or "—",
        "dst_port":  info.get("dst_port") or "—",
        "protocol":  protocol,
        "ttl":       info.get("ttl", "N/A"),
        "length":    info.get("length", 0),
        "ascii":     utils.extract_ascii_payload(payload_bytes) if payload_bytes else "",
        "hex":       utils.format_hex_payload(payload_bytes)    if payload_bytes else "",
    }


# ── Routes ───────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return send_from_directory("templates", "index.html")


@app.route("/api/interfaces")
def get_interfaces():
    """Return available network interfaces as JSON."""
    tmp = WindowsNetworkSniffer()
    return jsonify(tmp.get_network_interfaces())


@app.route("/api/start", methods=["POST"])
def start_capture():
    """Start packet capture on the chosen interface / filter."""
    global sniffer, sniff_thread

    if sniffer and sniffer.running:
        return jsonify({"status": "already running"})

    data        = request.get_json(force=True)
    iface_ip    = data.get("interface_ip", "")
    filt        = data.get("filter") or None   # None → capture everything

    if not iface_ip:
        return jsonify({"error": "No interface IP provided"}), 400

    sniffer = WindowsNetworkSniffer()
    sniffer.set_capture_filter(filt)

    # Monkey-patch packet_callback so packets go into our queue instead of stdout
    original_callback = sniffer.packet_callback

    def web_callback(data_bytes, addr):
        """Intercept each raw packet and push a structured dict to the queue."""
        # Run the original logic (updates stats, parses layers)
        # But we need the parsed values, so we re-parse here.
        try:
            sniffer.packet_count += 1
            sniffer.stats["total_packets"] += 1
            sniffer.stats["total_bytes"]   += len(data_bytes)

            src_ip, dst_ip, protocol_num, ttl, payload = \
                sniffer.parse_ipv4_packet(data_bytes)

            if src_ip is None:
                return

            sniffer.stats["ipv4_count"] += 1
            protocol_name = "Unknown"
            info = {
                "src_ip":   src_ip,
                "dst_ip":   dst_ip,
                "ttl":      ttl,
                "length":   len(data_bytes),
                "src_port": None,
                "dst_port": None,
                "payload":  payload,
            }

            if protocol_num == 1:
                protocol_name = "ICMP"
                sniffer.stats["icmp_count"] += 1
            elif protocol_num == 6:
                protocol_name = "TCP"
                sniffer.stats["tcp_count"] += 1
                sp, dp, _, _, tcp_pl = sniffer.parse_tcp_segment(payload)
                if sp is not None:
                    info.update(src_port=sp, dst_port=dp, payload=tcp_pl)
                    if dp in (80, 8080):
                        protocol_name = "HTTP"
                    elif dp == 443:
                        protocol_name = "HTTPS"
            elif protocol_num == 17:
                protocol_name = "UDP"
                sniffer.stats["udp_count"] += 1
                sp, dp, _, udp_pl = sniffer.parse_udp_segment(payload)
                if sp is not None:
                    info.update(src_port=sp, dst_port=dp, payload=udp_pl)
                    if sp == 53 or dp == 53:
                        protocol_name = "DNS"
                        sniffer.stats["dns_count"] += 1

            # Apply protocol filter
            if filt:
                filt_lower = filt.lower()
                if filt_lower == "tcp"         and protocol_name not in ("TCP","HTTP","HTTPS"):
                    return
                if filt_lower == "udp"         and protocol_name not in ("UDP","DNS"):
                    return
                if filt_lower == "icmp"        and protocol_name != "ICMP":
                    return
                if filt_lower == "arp"         and protocol_name != "ARP":
                    return
                if filt_lower == "udp port 53" and protocol_name != "DNS":
                    return

            pkt = make_packet_dict(sniffer.packet_count, info, protocol_name)

            # Log for CSV
            sniffer.logger.add_packet({
                "Packet #": sniffer.packet_count,
                "Time": pkt["time"],
                "Source IP": src_ip,
                "Destination IP": dst_ip,
                "Protocol": protocol_name,
                "Source Port": info["src_port"] or "N/A",
                "Destination Port": info["dst_port"] or "N/A",
                "TTL": ttl,
                "Packet Length": len(data_bytes),
                "MAC Source": "N/A",
                "MAC Destination": "N/A",
            })

            try:
                packet_queue.put_nowait(pkt)
            except queue.Full:
                packet_queue.get_nowait()   # drop oldest
                packet_queue.put_nowait(pkt)

        except Exception as e:
            pass

    sniffer.packet_callback = web_callback

    sniff_thread = threading.Thread(
        target=sniffer.start_sniffing,
        args=(iface_ip,),
        daemon=True,
    )
    sniff_thread.start()

    return jsonify({"status": "started", "interface": iface_ip, "filter": filt})


@app.route("/api/stop", methods=["POST"])
def stop_capture():
    """Stop the running capture."""
    global sniffer
    if sniffer:
        sniffer.running = False
    return jsonify({"status": "stopped"})


@app.route("/api/stats")
def get_stats():
    """Return live statistics."""
    if not sniffer:
        return jsonify({})
    s = sniffer.stats.copy()
    s["total_bytes_human"] = utils.bytes_to_human_readable(s["total_bytes"])
    s["running"] = sniffer.running
    return jsonify(s)


@app.route("/api/export/csv", methods=["POST"])
def export_csv():
    """Export captured packets to CSV."""
    if not sniffer or not sniffer.logger.packets:
        return jsonify({"error": "No packets captured yet"}), 400
    path = sniffer.logger.save_csv()
    return jsonify({"path": path})


@app.route("/api/export/pcap", methods=["POST"])
def export_pcap():
    """Export captured packets to PCAP (stub — no raw Scapy packets on Windows)."""
    return jsonify({"error": "PCAP export requires Scapy. Use CSV export instead."}), 400


@app.route("/stream")
def stream():
    """
    Server-Sent Events endpoint.
    The browser connects once and receives a continuous stream of JSON packet objects.
    """
    def event_generator():
        while True:
            try:
                pkt = packet_queue.get(timeout=1)
                yield f"data: {json.dumps(pkt)}\n\n"
            except queue.Empty:
                # Send a keepalive comment so the connection stays alive
                yield ": keepalive\n\n"

    return Response(event_generator(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


# ── Launch ────────────────────────────────────────────────────────────────────
def open_browser():
    time.sleep(1.2)
    webbrowser.open("http://127.0.0.1:5000")


if __name__ == "__main__":
    print("\n" + "="*55)
    print("  Network Sniffer — by Obaid Ur Rehman")
    print("  Open your browser at: http://127.0.0.1:5000")
    print("  Run as Administrator for packet capture to work")
    print("="*55 + "\n")
    threading.Thread(target=open_browser, daemon=True).start()
    app.run(debug=False, threaded=True, port=5000)
