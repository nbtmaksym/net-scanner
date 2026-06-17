"""
Network Scanner - entry point
Starts Flask server and opens browser automatically.
Author: github.com/nbtmaksym
"""

import os
import sys
import webbrowser
import threading
import time

# Add src to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from flask import Flask, send_from_directory, request, Response, stream_with_context
import json

from scanner import (
    scan_host,
    scan_network,
    get_default_network,
    get_local_ip,
    COMMON_PORTS,
)

app = Flask(__name__, static_folder="gui")

GUI_PATH = os.path.join(os.path.dirname(__file__), "gui", "index.html")


@app.route("/")
def index():
    with open(GUI_PATH, "r", encoding="utf-8") as f:
        return f.read()


@app.route("/api/info")
def info():
    return {
        "local_ip": get_local_ip(),
        "default_network": get_default_network(),
        "common_ports": list(COMMON_PORTS.keys()),
    }


@app.route("/api/scan/host")
def scan_host_route():
    ip = request.args.get("ip", "")
    ports_raw = request.args.get("ports", "")
    timeout = float(request.args.get("timeout", 1.0))

    if not ip:
        return {"error": "Missing ip"}, 400

    ports = [int(p.strip()) for p in ports_raw.split(",") if p.strip()] if ports_raw else list(COMMON_PORTS.keys())
    result = scan_host(ip, ports, port_timeout=timeout)
    return _host_to_dict(result)


@app.route("/api/scan/network")
def scan_network_route():
    network = request.args.get("network", get_default_network())
    ports_raw = request.args.get("ports", "")
    timeout = float(request.args.get("timeout", 1.0))
    workers = int(request.args.get("workers", 20))

    ports = [int(p.strip()) for p in ports_raw.split(",") if p.strip()] if ports_raw else list(COMMON_PORTS.keys())

    def generate():
        import queue as q_module
        results_queue = q_module.Queue()
        finished = threading.Event()

        def run_scan():
            def cb(current, total, host_result):
                results_queue.put({
                    "type": "progress",
                    "current": current,
                    "total": total,
                    "host": _host_to_dict(host_result),
                })
            try:
                scan_network(network, ports, host_workers=workers, port_timeout=timeout, progress_callback=cb)
            except Exception as e:
                results_queue.put({"type": "error", "message": str(e)})
            finally:
                finished.set()

        threading.Thread(target=run_scan, daemon=True).start()

        while not finished.is_set() or not results_queue.empty():
            try:
                item = results_queue.get(timeout=0.1)
                yield f"data: {json.dumps(item)}\n\n"
            except Exception:
                pass

        yield f"data: {json.dumps({'type': 'done'})}\n\n"

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


def _host_to_dict(host) -> dict:
    return {
        "ip": host.ip,
        "hostname": host.hostname,
        "is_alive": host.is_alive,
        "ping_ms": host.ping_ms,
        "scan_time": host.scan_time,
        "open_ports": [
            {"port": p.port, "service": p.service, "banner": p.banner}
            for p in host.open_ports
        ],
    }


def open_browser():
    time.sleep(1.2)
    webbrowser.open("http://localhost:5000")


if __name__ == "__main__":
    print("=" * 50)
    print("  NetScan - Network Scanner")
    print("  github.com/nbtmaksym")
    print("=" * 50)
    print(f"  Lokalny IP:  {get_local_ip()}")
    print(f"  Interfejs:   http://localhost:5000")
    print("  Ctrl+C aby zatrzymac")
    print("=" * 50)

    threading.Thread(target=open_browser, daemon=True).start()
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)
