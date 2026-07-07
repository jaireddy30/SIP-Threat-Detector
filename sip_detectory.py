from scapy.all import sniff, IP, Raw
from collections import defaultdict
from datetime import datetime
import json

APPROVED_PREFIX = "192.168.1."

ip_stats = defaultdict(lambda: {
    "register": 0,
    "invite": 0,
    "options": 0
})

def create_alert(ip, attack_type, severity, risk_score, count, action):
    alert = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source_ip": ip,
        "attack_type": attack_type,
        "severity": severity,
        "risk_score": risk_score,
        "event_count": count,
        "recommended_action": action
    }

    print("\n" + "=" * 60)
    print("SECURITY ALERT")
    print(json.dumps(alert, indent=4))
    print("=" * 60 + "\n")

def process_packet(packet):

    if not packet.haslayer(IP):
        return

    if not packet.haslayer(Raw):
        return

    try:
        payload = packet[Raw].load.decode(errors="ignore")
    except:
        return

    ip = packet[IP].src

    if "REGISTER" in payload:
        ip_stats[ip]["register"] += 1
        print(f"[REGISTER] {ip}")

        if ip_stats[ip]["register"] == 11:
            create_alert(
                ip,
                "Registration Flood",
                "HIGH",
                80,
                ip_stats[ip]["register"],
                "Block IP and investigate."
            )

    if "INVITE" in payload:
        ip_stats[ip]["invite"] += 1
        print(f"[INVITE] {ip}")

        if ip_stats[ip]["invite"] == 31:
            create_alert(
                ip,
                "INVITE Flood",
                "CRITICAL",
                95,
                ip_stats[ip]["invite"],
                "Apply rate limiting."
            )

    if "OPTIONS" in payload:
        ip_stats[ip]["options"] += 1
        print(f"[OPTIONS] {ip}")

        if ip_stats[ip]["options"] == 51:
            create_alert(
                ip,
                "OPTIONS Flood",
                "HIGH",
                85,
                ip_stats[ip]["options"],
                "Filter excessive OPTIONS requests."
            )

    if not ip.startswith(APPROVED_PREFIX):
        if ("REGISTER" in payload or
            "INVITE" in payload or
            "OPTIONS" in payload):

            create_alert(
                ip,
                "External SIP Activity",
                "HIGH",
                90,
                1,
                "Investigate unknown SIP source."
            )

print("=" * 60)
print("REAL-TIME SIP THREAT DETECTOR")
print("Monitoring SIP Traffic")
print("=" * 60)

sniff(
    filter="port 5060 or port 5061",
    prn=process_packet,
    store=False
)
