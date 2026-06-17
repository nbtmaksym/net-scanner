"""
Network Scanner - Flask API server
Serves the HTML GUI and handles scan requests.
Author: github.com/nbtmaksym
"""

import json
import threading
from flask import Flask, render_template_string, request, Response, stream_with_context
from scanner import (
    scan_host,
    scan_network,
    get_default_network,
    get_local_ip,
    COMMON_PORTS,
)

app = Flask(__name__)

HTML_TEMPLATE = open("../gui/index.html").read()


@app.route("/")
def index():
    return render_template_string(HTML_TEMPLATE)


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
        return {"error": "Missing ip parameter"}, 400

    try:
        if ports_raw:
            ports = [int(p.strip()) for p in ports_raw.split(",") if p.strip()]
        else:
            ports = list(COMMON_PORTS.keys())
    except ValueError:
        return {"error": "Invalid port list"}, 400

    result = scan_host(ip, ports, port_timeout=timeout)
    return _host_to_dict(result)


@app.route("/api/scan/network")
def scan_network_route():
    """SSE stream: sends JSON line per host as scan progresses."""
    network = request.args.get("network", get_default_network())
    ports_raw = request.args.get("ports", "")
    timeout = float(request.args.get("timeout", 1.0))
    workers = int(request.args.get("workers", 20))

    try:
        if ports_raw:
            ports = [int(p.strip()) for p in ports_raw.split(",") if p.strip()]
        else:
            ports = list(COMMON_PORTS.keys())
    except ValueError:
        return {"error": "Invalid port list"}, 400

    def generate():
        def callback(current, total, host_result):
            data = {
                "type": "progress",
                "current": current,
                "total": total,
                "host": _host_to_dict(host_result),
            }
            pass  # yielding handled below via queue

        results_queue = []
        finished = threading.Event()

        def run_scan():
            def cb(current, total, host_result):
                results_queue.append({
                    "type": "progress",
                    "current": current,
                    "total": total,
                    "host": _host_to_dict(host_result),
                })
            try:
                scan_network(
                    network,
                    ports,
                    host_workers=workers,
                    port_timeout=timeout,
                    progress_callback=cb,
                )
            except Exception as e:
                results_queue.append({"type": "error", "message": str(e)})
            finally:
                finished.set()

        t = threading.Thread(target=run_scan, daemon=True)
        t.start()

        sent = 0
        while not finished.is_set() or sent < len(results_queue):
            while sent < len(results_queue):
                yield f"data: {json.dumps(results_queue[sent])}\n\n"
                sent += 1
            finished.wait(timeout=0.1)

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
            {
                "port": p.port,
                "service": p.service,
                "banner": p.banner,
            }
            for p in host.open_ports
        ],
    }


if __name__ == "__main__":
    import webbrowser
    print("Network Scanner uruchomiony na http://localhost:5000")
    webbrowser.open("http://localhost:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
