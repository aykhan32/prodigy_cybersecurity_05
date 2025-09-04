from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime
import logging

# Setup logging
logging.basicConfig(filename='packet_log.txt', level=logging.INFO, format='%(message)s')

def log_packet(packet):
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    if IP in packet:
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = "TCP" if TCP in packet else "UDP" if UDP in packet else "ICMP" if ICMP in packet else ip_layer.proto

        log_entry = f"\n[{timestamp}] {src_ip} → {dst_ip} | Protocol: {proto}"

        # TCP/UDP ports
        if TCP in packet or UDP in packet:
            sport = packet.sport
            dport = packet.dport
            log_entry += f" | Ports: {sport} → {dport}"

        # Payload preview
        if Raw in packet:
            payload = packet[Raw].load
            try:
                payload_str = payload.decode(errors='ignore')
                log_entry += f"\nPayload: {payload_str[:100]}..."  # Truncate for readability
            except:
                log_entry += "\nPayload: [Non-decodable binary]"

        print(log_entry)
        logging.info(log_entry)

# Optional filter (e.g., only TCP traffic)
def start_sniffing(interface=None, packet_count=50, filter_expr="ip"):
    print(f"🔍 Starting packet capture on interface: {interface or 'default'}")
    sniff(iface=interface, filter=filter_expr, prn=log_packet, store=False, count=packet_count)

# Run the sniffer
if __name__ == "__main__":
    try:
        # Customize interface and filter if needed
        start_sniffing(interface=None, packet_count=100, filter_expr="ip")
    except KeyboardInterrupt:
        print("\n🛑 Capture stopped by user.")
