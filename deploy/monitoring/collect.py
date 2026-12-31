#!/usr/bin/env python3
"""Collect HomeKai hub counters and import them into the local VictoriaMetrics."""
import ipaddress
import json
from pathlib import Path
import subprocess
import sys
import urllib.request


def read(*cmd):
    return subprocess.check_output(cmd, timeout=4, text=True)


def collect():
    for transport, name in (("wireguard", "kai0"), ("kktun", "kaikt0")):
        stats = Path("/sys/class/net") / name / "statistics"
        for direction in ("rx", "tx"):
            count = int((stats / (direction + "_bytes")).read_text())
            yield f'kai_hub_{direction}_bytes_total{{transport="{transport}"}} {count}'

    status = json.loads(read("/usr/local/bin/home-kai", "status", "--json"))
    for peer in status["data"]["peers"]:
        device = json.dumps(peer["hostname"], ensure_ascii=False)
        ip = ipaddress.ip_address(peer["overlay_ip"])
        labels = f'transport="wireguard",device={device},ip="{ip}"'
        for direction in ("rx", "tx"):
            count = int(peer[direction + "_bytes"])
            yield f'kai_peer_{direction}_bytes_total{{{labels}}} {count}'

    yield read("/usr/bin/curl", "-fsS", "--noproxy", "*", "--unix-socket",
               "/run/kai-coordinator/metrics.sock", "http://localhost/metrics")


if __name__ == "__main__":
    host = ipaddress.IPv4Address(sys.argv[1])
    url = f"http://{host}:8428/vm/api/v1/import/prometheus"
    body = "\n".join(collect()).encode()
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with client.open(url, data=body, timeout=4) as response:
        if response.status != 204:
            sys.exit(f"VictoriaMetrics HTTP {response.status}")
