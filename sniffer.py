
from scapy.all import AsyncSniffer, IP, TCP, UDP, ICMP
from datetime import datetime
import csv
import time

packet_count = 0

# Protocol statistics
protocol_stats = {
    "TCP": {"packets": 0, "bytes": 0},
    "UDP": {"packets": 0, "bytes": 0},
    "ICMP": {"packets": 0, "bytes": 0},
    "Other": {"packets": 0, "bytes": 0}
}

# CSV file
csv_file = open(
    "packet_log.csv",
    "w",
    newline="",
    encoding="utf-8"
)

csv_writer = csv.writer(csv_file)

csv_writer.writerow([
    "Timestamp",
    "Packet Number",
    "Source IP",
    "Destination IP",
    "Protocol",
    "Packet Size (Bytes)"
])


def analyze_packet(packet):
    global packet_count

    if IP not in packet:
        return

    packet_count += 1

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst
    packet_size = len(packet)

    if TCP in packet:
        protocol = "TCP"
    elif UDP in packet:
        protocol = "UDP"
    elif ICMP in packet:
        protocol = "ICMP"
    else:
        protocol = "Other"

    # Update statistics
    protocol_stats[protocol]["packets"] += 1
    protocol_stats[protocol]["bytes"] += packet_size

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Display packet details
    print(
        f"Packet: {packet_count} | "
        f"Source: {source_ip} | "
        f"Destination: {destination_ip} | "
        f"Protocol: {protocol} | "
        f"Size: {packet_size} bytes"
    )

    # Save to CSV
    csv_writer.writerow([
        timestamp,
        packet_count,
        source_ip,
        destination_ip,
        protocol,
        packet_size
    ])
    csv_file.flush()

    # Save to text log
    with open("packet_log.txt", "a", encoding="utf-8") as file:
        file.write(
            f"Time: {timestamp} | "
            f"Packet: {packet_count} | "
            f"Source: {source_ip} | "
            f"Destination: {destination_ip} | "
            f"Protocol: {protocol} | "
            f"Size: {packet_size} bytes\n"
        )


def show_statistics():

    print("\n========== NETWORK TRAFFIC SUMMARY ==========")
    print(f"Total packets captured: {packet_count}")

    for protocol, stats in protocol_stats.items():

        percentage = (
            (stats["packets"] / packet_count) * 100
            if packet_count > 0 else 0
        )

        print(f"\n{protocol}:")
        print(f"  Packets: {stats['packets']}")
        print(f"  Traffic: {stats['bytes']} bytes")
        print(f"  Percentage: {percentage:.2f}%")

    print("\n=============================================")


print("================================")
print("     CODEALPHA NETWORK SNIFFER")
print("================================")
print("Capturing network traffic...")
print("Press CTRL + C to stop.")
print("CSV export enabled: packet_log.csv\n")

sniffer = AsyncSniffer(
    filter="ip",
    prn=analyze_packet,
    store=False
)

try:
    sniffer.start()

    # Keep capturing until interrupted
    while sniffer.running:
        time.sleep(0.2)

except KeyboardInterrupt:
    print("\n\nStopping packet capture...")

finally:
    if sniffer.running:
        sniffer.stop()

    sniffer.join()

    csv_file.close()

    show_statistics()

    print("\nFiles saved:")
    print("1. packet_log.txt")
    print("2. packet_log.csv")
    print("\nSniffer stopped successfully.")
