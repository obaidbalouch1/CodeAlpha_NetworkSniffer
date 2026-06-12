"""
Utility functions for the Network Sniffer application.
Handles formatting, filtering, and data manipulation.
"""

from colorama import Fore, Style
from datetime import datetime


def format_timestamp():
    """
    Generate a formatted timestamp for packet capture.
    
    Returns:
        str: Current time in HH:MM:SS format
    """
    return datetime.now().strftime("%H:%M:%S")


def format_hex_payload(payload_bytes, max_length=64):
    """
    Convert raw payload bytes to hexadecimal representation.
    
    Args:
        payload_bytes (bytes): Raw packet payload
        max_length (int): Maximum bytes to display
        
    Returns:
        str: Hexadecimal representation with spaces
    """
    if not payload_bytes:
        return "No payload"
    
    # Limit payload display
    limited_payload = payload_bytes[:max_length]
    hex_string = ' '.join(f'{byte:02x}' for byte in limited_payload)
    
    if len(payload_bytes) > max_length:
        hex_string += f" ... ({len(payload_bytes) - max_length} more bytes)"
    
    return hex_string


def extract_ascii_payload(payload_bytes, max_length=64):
    """
    Extract ASCII-readable content from payload bytes.
    
    Args:
        payload_bytes (bytes): Raw packet payload
        max_length (int): Maximum characters to display
        
    Returns:
        str: ASCII representation or "Binary data"
    """
    if not payload_bytes:
        return "No payload"
    
    try:
        # Try to decode as ASCII, replacing non-printable chars
        ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in payload_bytes)
        ascii_str = ascii_str[:max_length]
        
        if len(payload_bytes) > max_length:
            ascii_str += f"... ({len(payload_bytes) - max_length} more bytes)"
        
        return ascii_str if ascii_str.strip() else "Binary data"
    except Exception:
        return "Binary data"


def format_mac_address(mac_bytes):
    """
    Format MAC address from bytes to standard notation.
    
    Args:
        mac_bytes (bytes): 6-byte MAC address
        
    Returns:
        str: MAC address in XX:XX:XX:XX:XX:XX format
    """
    if not mac_bytes:
        return "Unknown"
    
    try:
        return ':'.join(f'{b:02x}' for b in mac_bytes)
    except Exception:
        return "Unknown"


def format_ip_address(ip_obj):
    """
    Format IP address object to string.
    
    Args:
        ip_obj: IP address object from Scapy
        
    Returns:
        str: IP address in dotted notation
    """
    try:
        return str(ip_obj)
    except Exception:
        return "Unknown"


def get_protocol_filter(filter_choice):
    """
    Convert user filter choice to Scapy filter string.
    
    Args:
        filter_choice (int): User's protocol choice (1-6)
        
    Returns:
        str: Scapy filter string
    """
    filters = {
        1: None,           # All packets
        2: "tcp",          # TCP only
        3: "udp",          # UDP only
        4: "icmp",         # ICMP only
        5: "arp",          # ARP only
        6: "udp port 53",  # DNS only
    }
    return filters.get(filter_choice, None)


def print_packet_separator():
    """Print a visual separator between packets."""
    print(f"{Fore.CYAN}{'-' * 51}{Style.RESET_ALL}")


def print_header(text, color=Fore.CYAN):
    """
    Print a colored header.
    
    Args:
        text (str): Header text
        color: Colorama color code
    """
    print(f"{color}{text}{Style.RESET_ALL}")


def print_info(label, value, color=Fore.WHITE):
    """
    Print labeled information with color.
    
    Args:
        label (str): Information label
        value: Information value
        color: Colorama color code
    """
    print(f"{label:<18}: {color}{value}{Style.RESET_ALL}")


def print_error(message):
    """Print error message in red."""
    print(f"{Fore.RED}[ERROR] {message}{Style.RESET_ALL}")


def print_success(message):
    """Print success message in green."""
    print(f"{Fore.GREEN}[SUCCESS] {message}{Style.RESET_ALL}")


def print_warning(message):
    """Print warning message in yellow."""
    print(f"{Fore.YELLOW}[WARNING] {message}{Style.RESET_ALL}")


def print_info_message(message):
    """Print informational message in cyan."""
    print(f"{Fore.CYAN}[INFO] {message}{Style.RESET_ALL}")


def bytes_to_human_readable(bytes_count):
    """
    Convert byte count to human-readable format.
    
    Args:
        bytes_count (int): Number of bytes
        
    Returns:
        str: Human-readable size (B, KB, MB, GB)
    """
    for unit in ['B', 'KB', 'MB', 'GB']:
        if bytes_count < 1024:
            return f"{bytes_count:.2f} {unit}"
        bytes_count /= 1024
    
    return f"{bytes_count:.2f} TB"
