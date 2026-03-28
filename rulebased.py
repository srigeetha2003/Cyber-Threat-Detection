#!/usr/bin/env python3
"""
Simple Rule-Based PCAP Attack Detector
Works on synthetic traffic without ML features
"""

from scapy.all import rdpcap, TCP, IP, Raw
from collections import defaultdict
import pandas as pd

PCAP_FILE = "realistic_attack.pcap"

print("Loading PCAP...")
packets = rdpcap(PCAP_FILE)
print(f"Packets loaded: {len(packets)}")


# -------------------------------------------------------
# FLOW / COUNTERS
# -------------------------------------------------------

syn_counter = defaultdict(int)
port_targets = defaultdict(set)
http_requests = defaultdict(int)
ssh_attempts = defaultdict(int)
ftp_attempts = defaultdict(int)
endpoint_hits = defaultdict(int)
distributed_syn = defaultdict(int)

for pkt in packets:

    if IP not in pkt or TCP not in pkt:
        continue

    src = pkt[IP].src
    dst = pkt[IP].dst
    dport = pkt[TCP].dport
    flags = pkt[TCP].flags

    key = (src, dst)

    # SYN tracking
    if flags == "S":
        syn_counter[src] += 1
        port_targets[src].add(dport)
        distributed_syn[dst] += 1

    # Payload inspection
    if Raw in pkt:
        payload = pkt[Raw].load.decode(errors="ignore")

        if "GET" in payload:
            http_requests[src] += 1

        if "SSH" in payload:
            ssh_attempts[src] += 1

        if "USER" in payload or "PASS" in payload:
            ftp_attempts[src] += 1

        if any(x in payload for x in
               ["/admin", "/wp-admin", "/.env", "/config.php"]):
            endpoint_hits[src] += 1


# -------------------------------------------------------
# RULE ENGINE
# -------------------------------------------------------

results = []

all_sources = set(list(syn_counter.keys()) +
                  list(http_requests.keys()) +
                  list(ssh_attempts.keys()) +
                  list(ftp_attempts.keys()))

for src in all_sources:

    label = "BENIGN"

    # -------- Port Scan
    if len(port_targets[src]) > 30:
        label = "PortScan"

    # -------- HTTP Flood
    elif http_requests[src] > 50:
        label = "DoS Hulk"

    # -------- SSH brute
    elif ssh_attempts[src] > 5:
        label = "SSH-Patator"

    # -------- FTP brute
    elif ftp_attempts[src] > 5:
        label = "FTP-Patator"

    # -------- Bot probing
    elif endpoint_hits[src] > 5:
        label = "Bot"

    # -------- SYN flood (single source)
    elif syn_counter[src] > 100:
        label = "DoS"

    results.append({
        "Source": src,
        "SYNs": syn_counter[src],
        "PortsHit": len(port_targets[src]),
        "HTTP": http_requests[src],
        "SSH": ssh_attempts[src],
        "FTP": ftp_attempts[src],
        "BotHits": endpoint_hits[src],
        "Label": label
    })


# -------- DDoS Detection (target side)
ddos_targets = [
    dst for dst, count in distributed_syn.items()
    if count > 200
]

# -------------------------------------------------------
# OUTPUT
# -------------------------------------------------------

df = pd.DataFrame(results)
print("\n=== Source Classification ===")
print(df.sort_values("Label"))

print("\n=== Possible DDoS Targets ===")
print(ddos_targets if ddos_targets else "None detected")
