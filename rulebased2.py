from scapy.all import rdpcap, TCP, IP, Raw
from collections import defaultdict

PCAP_FILE = "simulated_attack.pcap" # "realistic_attack.pcap"

packets = rdpcap(PCAP_FILE)

syn_count = defaultdict(int)
unique_ports = defaultdict(set)
http_hits = defaultdict(int)
ssh_hits = defaultdict(int)
ftp_hits = defaultdict(int)
bot_hits = defaultdict(int)

for pkt in packets:

    if IP not in pkt or TCP not in pkt:
        continue

    src = pkt[IP].src
    dport = pkt[TCP].dport
    flags = pkt[TCP].flags

    # --- SYN tracking
    if flags & 0x02:
        syn_count[src] += 1
        unique_ports[src].add(dport)

    # --- Payload detection (safer)
    if pkt.haslayer(Raw):
        payload = bytes(pkt[Raw]).lower()

        if b"get " in payload:
            http_hits[src] += 1

        if b"ssh" in payload:
            ssh_hits[src] += 1

        if b"user " in payload or b"pass " in payload:
            ftp_hits[src] += 1

        if any(x in payload for x in
               [b"/admin", b"/wp-admin", b"/.env", b"config.php"]):
            bot_hits[src] += 1


# ============================================================
# ADAPTIVE THRESHOLD CLASSIFICATION
# (calibrated to YOUR simulator)
# ============================================================

labels = {}

for src in syn_count:

    label = "BENIGN"

    if len(unique_ports[src]) > 20:
        label = "PortScan"

    elif http_hits[src] > 15:
        label = "DoS Hulk"

    elif ssh_hits[src] > 2:
        label = "SSH-Patator"

    elif ftp_hits[src] > 2:
        label = "FTP-Patator"

    elif bot_hits[src] > 2:
        label = "Bot"

    elif syn_count[src] > 60:
        label = "DDoS"

    labels[src] = label


print("\nClassification:")
for k,v in labels.items():
    print(k, "->", v)
