from scapy.all import sniff, IP, Raw
from collections import defaultdict
from datetime import datetime
import json

# Trusted SIP devices
TRUSTED_IPS = [
    "192.168.1.89",   # Asterisk
    "192.168.1.161",  # Zoiper
    "192.168.1.165"   # Softphone
]

ip_stats = defaultdict(lambda: {
    "register": 0,
    "invite": 0,
    "options": 0,
    "failed_reg": 0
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

    # Save alerts to file
    with open("sip_alerts.log", "a") as logfile:
        logfile.write(json.dumps(alert) + "\n")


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
    timestamp = datetime.now().strftime("%H:%M:%S")

    # REGISTER Detection
    if "REGISTER" in payload:
        ip_stats[ip]["register"] += 1
        print(f"[{timestamp}] [REGISTER] {ip}")

        if ip_stats[ip]["register"] >= 10:
            create_alert(
                ip,
                "Registration Flood",
                "HIGH",
                80,
                ip_stats[ip]["register"],
                "Block IP and investigate."
            )

    # INVITE Detection
    if "INVITE" in payload:
        ip_stats[ip]["invite"] += 1
        print(f"[{timestamp}] [INVITE] {ip}")

        if ip_stats[ip]["invite"] >= 30:
            create_alert(
                ip,
                "INVITE Flood",
                "CRITICAL",
                95,
                ip_stats[ip]["invite"],
                "Apply rate limiting."
            )

    # OPTIONS Detection
    if "OPTIONS" in payload:
        ip_stats[ip]["options"] += 1
        print(f"[{timestamp}] [OPTIONS] {ip}")

        if ip_stats[ip]["options"] >= 50:
            create_alert(
                ip,
                "OPTIONS Flood / SIP Scan",
                "HIGH",
                85,
                ip_stats[ip]["options"],
                "Investigate SIP scanning activity."
            )

    # Failed Registration Detection
    if "401 Unauthorized" in payload or "403 Forbidden" in payload:
        ip_stats[ip]["failed_reg"] += 1

        print(f"[{timestamp}] [FAILED REGISTER] {ip}")

        if ip_stats[ip]["failed_reg"] >= 5:
            create_alert(
                ip,
                "Possible SIP Brute Force",
                "CRITICAL",
                90,
                ip_stats[ip]["failed_reg"],
                "Block IP and reset credentials."
            )

    # External SIP Activity
    if ip not in TRUSTED_IPS:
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
print("Monitoring SIP Traffic on SIP Ports 5060/5061")
print("=" * 60)

sniff(
    filter="udp port 5060 or udp port 5061",
    prn=process_packet,
    store=False
)
