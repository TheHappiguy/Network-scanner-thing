import socket
import subprocess
import sys
from datetime import datetime
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed

class NetworkScanner:
    def __init__(self, network_range, timeout=1, max_workers=100):
        """
        Initialize the network scanner.
        
        Args:
            network_range: CIDR notation (e.g., '192.168.1.0/24')
            timeout: Socket timeout in seconds
            max_workers: Number of concurrent threads
        """
        self.network_range = network_range
        self.timeout = timeout
        self.max_workers = max_workers
        self.active_hosts = []
    
    def parse_network(self):
        """Parse network range and generate IP addresses."""
        try:
            parts = self.network_range.split('/')
            base_ip = parts[0]
            subnet_mask = int(parts[1]) if len(parts) > 1 else 24
            
            # Simple IP generation (supports /24 and /25)
            octets = base_ip.split('.')
            base_num = int(octets[0]) * 256**3 + int(octets[1]) * 256**2 + int(octets[2]) * 256 + int(octets[3])
            
            hosts = 2 ** (32 - subnet_mask)
            for i in range(1, hosts - 1):
                ip_num = base_num + i
                ip = f"{(ip_num >> 24) & 0xFF}.{(ip_num >> 16) & 0xFF}.{(ip_num >> 8) & 0xFF}.{ip_num & 0xFF}"
                yield ip
        except Exception as e:
            print(f"Error parsing network: {e}")
    
    def ping_host(self, ip):
        """Check if a host is alive using ICMP ping."""
        try:
            # Cross-platform ping command
            param = '-n' if sys.platform.startswith('win') else '-c'
            result = subprocess.run(
                ['ping', param, '1', ip],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=self.timeout
            )
            if result.returncode == 0:
                return ip
        except Exception:
            pass
        return None
    
    def port_scan(self, ip, ports=[22, 80, 443, 3389]):
        """Scan common ports on a host."""
        open_ports = []
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                result = sock.connect_ex((ip, port))
                if result == 0:
                    open_ports.append(port)
                sock.close()
            except Exception:
                pass
        return open_ports if open_ports else None
    
    def scan(self, scan_ports=False):
        """Perform the network scan."""
        print(f"\n[*] Starting network scan on {self.network_range}")
        print(f"[*] Scan started at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self.ping_host, ip): ip for ip in self.parse_network()}
            
            for future in as_completed(futures):
                ip = future.result()
                if ip:
                    self.active_hosts.append(ip)
                    print(f"[+] Host found: {ip}")
                    
                    if scan_ports:
                        ports = self.port_scan(ip)
                        if ports:
                            print(f"    ├─ Open ports: {', '.join(map(str, ports))}")
        
        print(f"\n[*] Scan completed at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"[*] Total active hosts found: {len(self.active_hosts)}\n")
        
        return self.active_hosts


def main():
    parser = argparse.ArgumentParser(description='Simple Network Scanner')
    parser.add_argument('network', help='Network range in CIDR notation (e.g., 192.168.1.0/24)')
    parser.add_argument('-p', '--ports', action='store_true', help='Scan for open ports')
    parser.add_argument('-t', '--timeout', type=float, default=1, help='Timeout in seconds (default: 1)')
    parser.add_argument('-w', '--workers', type=int, default=100, help='Number of threads (default: 100)')
    
    args = parser.parse_args()
    
    scanner = NetworkScanner(args.network, timeout=args.timeout, max_workers=args.workers)
    scanner.scan(scan_ports=args.ports)


if __name__ == '__main__':
    main()