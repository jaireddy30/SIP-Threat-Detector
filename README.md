# Real-Time SIP Threat Detector

## Overview
This project is a Python-based Real-Time SIP Threat Detector developed for Asterisk PBX environments. It monitors live SIP traffic and detects suspicious activities such as SIP flooding and unauthorized SIP activity.

## Features
- Real-time SIP packet monitoring
- REGISTER request detection
- INVITE request detection
- OPTIONS request detection
- Registration Flood Detection
- INVITE Flood Detection
- OPTIONS Flood Detection
- External SIP Activity Detection
- JSON-based security alerts

## Technologies Used
- Python 3
- Scapy
- Asterisk PBX
- SIP Protocol
- Ubuntu Linux

## Installation

Install Scapy:

```bash
pip3 install scapy
```

## Run

```bash
sudo python3 sip_detectory.py
```

## Sample Output

```text
[REGISTER] 192.168.1.161
[INVITE] 192.168.1.161
[OPTIONS] 192.168.1.161
```

## Threats Detected
1. Registration Flood Attack
2. INVITE Flood Attack
3. OPTIONS Flood Attack
4. External SIP Activity

## Author
B. Jai Bhavin Reddy

B.Tech Computer Science and Engineering

Cyber Security Enthusiast
