import socket
import sys
from scapy.all import ARP, Ether, srp
from datetime import datetime


# --------------------------------------------------------
# NETWORK SCANNER (ARP)
# --------------------------------------------------------
def scan_network(ip_range):
    print("\n[+] Starting Network Scan...")
    print(f"[+] Target Network: {ip_range}\n")

    arp_request = ARP(pdst=ip_range)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp_request

    try:
        answered = srp(packet, timeout=2, verbose=False)[0]
    except PermissionError:
        print("[-] Permission denied! Run with sudo/admin.")
        sys.exit(1)

    devices = []
    for sent, received in answered:
        devices.append({
            "ip": received.psrc,
            "mac": received.hwsrc
        })

    return devices


# --------------------------------------------------------
# PORT SCANNER (TCP)
# --------------------------------------------------------
def scan_ports(target_ip, start_port=1, end_port=1024):
    print(f"\n[+] Starting Port Scan on {target_ip}")
    print(f"[+] Scanning ports {start_port} to {end_port}\n")

    open_ports = []

    for port in range(start_port, end_port + 1):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.4)

        result = sock.connect_ex((target_ip, port))
        if result == 0:
            open_ports.append(port)
            print(f"[OPEN] Port {port}")

        sock.close()

    return open_ports


# --------------------------------------------------------
# MAIN FUNCTION
# --------------------------------------------------------
def main():
    print("=" * 60)
    print("        LOCAL NETWORK & PORT SCANNER")
    print("=" * 60)

    network = input("\nEnter network range (e.g. 192.168.1.0/24): ").strip()

    start_time = datetime.now()

    devices = scan_network(network)

    if not devices:
        print("[-] No devices found.")
        return

    print("\n[+] Devices Found:\n")
    print("ID\tIP Address\t\tMAC Address")
    print("--\t---------------\t-----------------")

    for idx, device in enumerate(devices):
        print(f"{idx}\t{device['ip']}\t\t{device['mac']}")

    try:
        choice = int(input("\nSelect device ID to scan ports: "))
        target_ip = devices[choice]["ip"]
    except (ValueError, IndexError):
        print("[-] Invalid selection.")
        return

    open_ports = scan_ports(target_ip)

    print("\n" + "=" * 60)
    print("SCAN SUMMARY")
    print("=" * 60)
    print(f"Target IP     : {target_ip}")
    print(f"Open Ports    : {open_ports if open_ports else 'None'}")
    print(f"Scan Duration : {datetime.now() - start_time}")
    print("=" * 60)


# --------------------------------------------------------
# ENTRY POINT
# --------------------------------------------------------
if __name__ == "__main__":
    main()