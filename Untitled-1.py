
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, Raw

packet_count = 0

def analyze_packet(packet):
    global packet_count
    packet_count += 1

    print("\n" + "=" * 55)
    print("          NETWORK PACKET SNIFFER")
    print("=" * 55)

    # Identify IP addresses
    if IP in packet:
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
    elif IPv6 in packet:
        source_ip = packet[IPv6].src
        destination_ip = packet[IPv6].dst
    else:
        source_ip = "Unknown"
        destination_ip = "Unknown"

    # Identify protocol
    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    elif ICMP in packet:
        protocol = "ICMP"
        source_port = "-"
        destination_port = "-"

    else:
        protocol = "Other"
        source_port = "-"
        destination_port = "-"

    # Display packet information
    print("Packet Number:", packet_count)
    print("Source IP:", source_ip)
    print("Destination IP:", destination_ip)
    print("Protocol:", protocol)
    print("Source Port:", source_port)
    print("Destination Port:", destination_port)
    print("Packet Size:", len(packet), "bytes")

    # Display a limited payload preview
    if Raw in packet:
        payload = bytes(packet[Raw].load)
        print("Payload Size:", len(payload), "bytes")
        print("Payload Preview (Hex):",
              payload[:32].hex())
    else:
        print("Payload: No raw payload available")


print("Starting Network Sniffer...")
print("Capturing up to 20 packets...")
print("Press Ctrl+C to stop.")

try:
    sniff(
        filter="ip or ip6",
        prn=analyze_packet,
        count=20,
        store=False
    )

except KeyboardInterrupt:
    print("\nCapture stopped by user.")

except Exception as error:
    print("Error:", error)

finally:
    print("\nTotal Packets Captured:", packet_count)
    print("Network Sniffer Finished.")
