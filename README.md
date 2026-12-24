# CodeAlpha Basic Network Sniffer

A Python-based network packet sniffer developed using **Scapy** as part of the CodeAlpha Cybersecurity Internship.

## Project Overview

This project captures and analyzes network packets in real time. It identifies network protocols, displays source and destination IP addresses, measures packet sizes, and generates traffic statistics.

## Features

- Real-time network packet capture
- Source and destination IP address identification
- Protocol detection (TCP, UDP, ICMP and Other)
- Packet size analysis
- Live packet information in the terminal
- Packet logging in TXT format
- CSV export for spreadsheet analysis
- Network traffic summary with packet counts, bytes and percentages

## Technologies Used

- Python
- Scapy
- Npcap
- CSV module
- Git and GitHub

## Project Structure

```text
CodeAlpha_BasicNetworkSniffer/
│
├── sniffer.py
├── requirements.txt
├── README.md
├── .gitignore
└── sample_packet_log.csv
```

## Installation and Setup

### 1. Clone the repository

```bash
git remote add origin https://github.com/shrivardhankate/CodeAlpha_BasicNetworkSniffer.git
cd CodeAlpha_BasicNetworkSniffer
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

### 3. Activate the virtual environment

Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

**Windows users:** Install Npcap and run the terminal with Administrator privileges if required for packet capture.

## How to Run

Execute:

```bash
python sniffer.py
```

The program will start capturing network packets.

Press **CTRL + C** to stop capturing and display the network traffic summary.

## Output Files

The program generates:

- `packet_log.txt` – Detailed packet capture records.
- `packet_log.csv` – Spreadsheet-friendly packet information.

A synthetic example is provided in `sample_packet_log.csv`.

Actual packet logs are excluded from GitHub to protect network privacy.

## Learning Outcomes

- Understanding TCP, UDP and ICMP protocols
- Learning how network packet capture works
- Analyzing network traffic
- Working with Python and Scapy
- Exporting captured data into CSV format
- Understanding basic network monitoring concepts

## Disclaimer

This project is developed for educational and authorized network monitoring purposes only.

Capture network traffic only on networks you own or have explicit permission to monitor. Do not share real packet captures publicly because they may contain sensitive network information.

## Internship

**CodeAlpha Cybersecurity Internship**

Project: Basic Network Sniffer
