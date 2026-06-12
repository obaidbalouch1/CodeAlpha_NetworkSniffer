"""
Windows-compatible Network Sniffer using socket library.
Handles packet capture without WinPcap dependency.
"""

import socket
import struct
import textwrap
import threading
from datetime import datetime
from colorama import Fore, Style
import utils
from logger import PacketLogger


class WindowsNetworkSniffer:
    """
    Windows network sniffer using raw sockets.
    Compatible with Windows without requiring WinPcap.
    """
    
    def __init__(self):
        """Initialize the Windows Network Sniffer."""
        self.packet_count = 0
        self.packets_list = []
        self.logger = PacketLogger()
        self.running = False
        
        # Statistics tracking
        self.stats = {
            'total_packets': 0,
            'total_bytes': 0,
            'tcp_count': 0,
            'udp_count': 0,
            'icmp_count': 0,
            'arp_count': 0,
            'dns_count': 0,
            'ipv4_count': 0,
            'ipv6_count': 0,
            'other_count': 0,
        }
        
        self.capture_filter = None
    
    def get_network_interfaces(self):
        """
        Get list of available network interfaces on Windows.
        
        Returns:
            dict: Dictionary of interface names
        """
        try:
            import socket
            
            # Get hostname and resolve to interfaces
            hostname = socket.gethostname()
            ip_address = socket.gethostbyname(hostname)
            
            # Try to get all interfaces
            interfaces = {}
            try:
                import psutil
                for iface_name, iface_addrs in psutil.net_if_addrs().items():
                    for addr in iface_addrs:
                        if addr.family == socket.AF_INET:
                            interfaces[iface_name] = addr.address
                            break
            except:
                # Fallback
                interfaces = {"Default (IPv4)": ip_address}
            
            return interfaces if interfaces else {"Default (IPv4)": ip_address}
        except Exception as e:
            utils.print_error(f"Failed to get interfaces: {str(e)}")
            return {}
    
    def set_capture_filter(self, filter_string):
        """Set packet capture filter."""
        self.capture_filter = filter_string
    
    def parse_ipv4_packet(self, data):
        """
        Parse IPv4 packet header.
        
        Args:
            data (bytes): IPv4 packet data
            
        Returns:
            tuple: (src_ip, dst_ip, protocol, ttl, payload)
        """
        try:
            version_header_length = data[0]
            header_length = (version_header_length & 15) * 4
            ttl = data[8]
            protocol = data[9]
            src_ip = self.format_ipv4(data[12:16])
            dst_ip = self.format_ipv4(data[16:20])
            payload = data[header_length:]
            return src_ip, dst_ip, protocol, ttl, payload
        except Exception:
            return None, None, None, None, None
    
    def parse_icmp_packet(self, data):
        """
        Parse ICMP packet.
        
        Args:
            data (bytes): ICMP packet data
            
        Returns:
            tuple: (type, code, checksum)
        """
        try:
            icmp_type, code, checksum = struct.unpack('! B B 2x H', data[:4])
            return icmp_type, code, checksum
        except Exception:
            return None, None, None
    
    def parse_tcp_segment(self, data):
        """
        Parse TCP segment.
        
        Args:
            data (bytes): TCP segment data
            
        Returns:
            tuple: (src_port, dst_port, sequence, acknowledgment, flags)
        """
        try:
            (src_port, dst_port, sequence, acknowledgment, offset_reserved_flags) = struct.unpack('! H H L L H', data[:14])
            offset = (offset_reserved_flags >> 12) * 4
            # Guard against bad offset values
            if offset < 20 or offset > len(data):
                offset = 20
            payload = data[offset:]
            return src_port, dst_port, sequence, acknowledgment, payload
        except Exception:
            return None, None, None, None, None
    
    def parse_udp_segment(self, data):
        """
        Parse UDP segment.
        
        Args:
            data (bytes): UDP segment data
            
        Returns:
            tuple: (src_port, dst_port, length, payload)
        """
        try:
            src_port, dst_port, length = struct.unpack('! H H H', data[:6])
            payload = data[8:]
            return src_port, dst_port, length, payload
        except Exception:
            return None, None, None, None
    
    def format_ipv4(self, bytes_addr):
        """Format IPv4 address from bytes."""
        bytes_str = map(str, bytes_addr)
        return '.'.join(bytes_str)
    
    def print_packet_info(self, packet_num, info, protocol):
        """Print formatted packet information."""
        utils.print_packet_separator()
        utils.print_header(f"Packet #{packet_num}", Fore.CYAN)
        
        utils.print_info("Time", utils.format_timestamp())
        utils.print_info("Source IP", info['src_ip'], Fore.GREEN)
        utils.print_info("Destination IP", info['dst_ip'], Fore.RED)
        utils.print_info("Protocol", protocol, Fore.YELLOW)
        
        if info.get('src_port'):
            utils.print_info("Source Port", info['src_port'], Fore.GREEN)
        if info.get('dst_port'):
            utils.print_info("Destination Port", info['dst_port'], Fore.RED)
        
        utils.print_info("TTL", info.get('ttl', 'N/A'))
        utils.print_info("Packet Length", f"{info.get('length', 0)} bytes")
        
        if info.get('payload'):
            print(f"Payload (ASCII)   : {Fore.CYAN}{utils.extract_ascii_payload(info['payload'])}{Style.RESET_ALL}")
            print(f"Payload (Hex)     : {Fore.CYAN}{utils.format_hex_payload(info['payload'])}{Style.RESET_ALL}")
        
        print()
    
    def packet_callback(self, data, addr):
        """
        Process captured packet.
        
        Args:
            data (bytes): Raw packet data
            addr: Source address
        """
        try:
            self.packet_count += 1
            self.stats['total_packets'] += 1
            self.stats['total_bytes'] += len(data)
            
            # Parse IPv4
            src_ip, dst_ip, protocol, ttl, payload = self.parse_ipv4_packet(data)
            
            if src_ip is None:
                return
            
            protocol_name = "Unknown"
            info = {
                'src_ip': src_ip,
                'dst_ip': dst_ip,
                'ttl': ttl,
                'length': len(data),
                'src_port': None,
                'dst_port': None,
                'payload': payload,
            }
            
            self.stats['ipv4_count'] += 1
            
            # Protocol: TCP (6), UDP (17), ICMP (1)
            if protocol == 1:
                protocol_name = "ICMP"
                self.stats['icmp_count'] += 1
            elif protocol == 6:
                protocol_name = "TCP"
                self.stats['tcp_count'] += 1
                src_port, dst_port, seq, ack, tcp_payload = self.parse_tcp_segment(payload)
                if src_port:
                    info['src_port'] = src_port
                    info['dst_port'] = dst_port
                    info['payload'] = tcp_payload
            elif protocol == 17:
                protocol_name = "UDP"
                self.stats['udp_count'] += 1
                src_port, dst_port, length, udp_payload = self.parse_udp_segment(payload)
                if src_port:
                    info['src_port'] = src_port
                    info['dst_port'] = dst_port
                    info['payload'] = udp_payload
                    
                    # Check for DNS (port 53)
                    if src_port == 53 or dst_port == 53:
                        protocol_name = "DNS"
                        self.stats['dns_count'] += 1
            
            # Apply filter if set
            if self.capture_filter and self.capture_filter.lower() not in protocol_name.lower():
                if not (self.capture_filter == "udp port 53" and protocol_name == "DNS"):
                    return
            
            self.print_packet_info(self.packet_count, info, protocol_name)
            
            # Log to CSV
            log_entry = {
                'Packet #': self.packet_count,
                'Time': utils.format_timestamp(),
                'Source IP': src_ip,
                'Destination IP': dst_ip,
                'Protocol': protocol_name,
                'Source Port': info['src_port'] or 'N/A',
                'Destination Port': info['dst_port'] or 'N/A',
                'TTL': ttl,
                'Packet Length': len(data),
                'MAC Source': 'N/A',
                'MAC Destination': 'N/A',
            }
            self.logger.add_packet(log_entry)
        
        except Exception as e:
            utils.print_error(f"Error processing packet: {str(e)}")
    
    def display_statistics(self):
        """Display final capture statistics."""
        print("\n")
        utils.print_header("=" * 51, Fore.CYAN)
        utils.print_header("CAPTURE STATISTICS", Fore.CYAN)
        utils.print_header("=" * 51, Fore.CYAN)
        
        print(f"Total Packets Captured     : {Fore.GREEN}{self.stats['total_packets']}{Style.RESET_ALL}")
        print(f"Total Bytes Captured       : {Fore.GREEN}{utils.bytes_to_human_readable(self.stats['total_bytes'])}{Style.RESET_ALL}")
        print()
        print(f"TCP Packets                : {Fore.YELLOW}{self.stats['tcp_count']}{Style.RESET_ALL}")
        print(f"UDP Packets                : {Fore.YELLOW}{self.stats['udp_count']}{Style.RESET_ALL}")
        print(f"ICMP Packets               : {Fore.YELLOW}{self.stats['icmp_count']}{Style.RESET_ALL}")
        print(f"DNS Packets                : {Fore.YELLOW}{self.stats['dns_count']}{Style.RESET_ALL}")
        print()
        print(f"IPv4 Packets               : {Fore.CYAN}{self.stats['ipv4_count']}{Style.RESET_ALL}")
        print()
        utils.print_header("=" * 51, Fore.CYAN)
    
    def start_sniffing(self, interface_ip):
        """
        Start capturing packets on Windows using raw socket.
        
        Args:
            interface_ip (str): IP address of interface to sniff on
        """
        try:
            self.running = True
            utils.print_info_message(f"Starting packet capture on {interface_ip}...")
            
            # Create raw socket
            if socket.has_ipv6:
                raw_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                raw_socket.bind((interface_ip, 0))
            else:
                raw_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                raw_socket.bind((interface_ip, 0))
            
            raw_socket.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            raw_socket.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            
            utils.print_success("Socket initialized. Capturing packets...")
            
            # Receive packets
            while self.running:
                try:
                    raw_buffer = raw_socket.recvfrom(65535)[0]
                    self.packet_callback(raw_buffer, None)
                except KeyboardInterrupt:
                    break
                except Exception as e:
                    if self.running:
                        utils.print_error(f"Error receiving packet: {str(e)}")
            
            # Cleanup
            raw_socket.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            raw_socket.close()
        
        except PermissionError:
            utils.print_error("Permission denied. Run Command Prompt as Administrator.")
        except Exception as e:
            utils.print_error(f"Error during packet capture: {str(e)}")
        
        finally:
            self.running = False
