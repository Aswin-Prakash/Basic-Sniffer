from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP


def process_packet(packet):
    print("=" * 80)

    # Packet Length
    print(f"Packet Length : {len(packet)} bytes")

    # Check IP Layer
    if packet.haslayer(IP):
        ip = packet[IP]

        print(f"Source IP     : {ip.src}")
        print(f"Destination IP: {ip.dst}")

        protocol = ip.proto

        if protocol == 6:
            print("Protocol      : TCP")
        elif protocol == 17:
            print("Protocol      : UDP")
        elif protocol == 1:
            print("Protocol      : ICMP")
        else:
            print(f"Protocol      : {protocol}")

    # TCP Information
    if packet.haslayer(TCP):
        tcp = packet[TCP]

        print(f"Source Port   : {tcp.sport}")
        print(f"Destination Port: {tcp.dport}")

    # UDP Information
    elif packet.haslayer(UDP):
        udp = packet[UDP]

        print(f"Source Port   : {udp.sport}")
        print(f"Destination Port: {udp.dport}")

    # Payload
    if packet.payload:
        payload = bytes(packet.payload)

        if payload:
            print("\nPayload (Hex):")
            print(payload.hex())

    print("=" * 80)


print("Starting Packet Sniffer...")
print("Press Ctrl+C to stop.\n")

sniff(prn=process_packet, store=False)