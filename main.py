"""
Network Sniffer - Main Entry Point (CLI Version)

A comprehensive Python-based network packet sniffer for educational and 
cybersecurity learning purposes.

DISCLAIMER:
This tool is intended strictly for authorized network analysis on networks
you own or have explicit permission to monitor. Unauthorized packet capture
may be illegal in your jurisdiction. Use responsibly and ethically.

Required Privileges:
- Linux/macOS: Root privileges (use 'sudo')
- Windows: Administrator privileges (run as Administrator)
"""

import sys
import os
import platform
from pathlib import Path

# Add current directory to path for imports
sys.path.insert(0, str(Path(__file__).parent))

from colorama import init, Fore, Style
import utils
from sniffer import NetworkSniffer
from sniffer_windows import WindowsNetworkSniffer
from logger import PacketLogger


# Initialize colorama for cross-platform colored output
init(autoreset=False)


def print_banner():
    """Display application banner."""
    banner = f"""
    {Fore.CYAN}╔══════════════════════════════════════════════════════╗
    ║       {Fore.GREEN}Network Sniffer - Educational Edition{Fore.CYAN}         ║
    ║            {Fore.YELLOW}Cybersecurity Learning Tool{Fore.CYAN}              ║
    ╚══════════════════════════════════════════════════════╝{Style.RESET_ALL}
    
    {Fore.YELLOW}⚠️  DISCLAIMER:{Style.RESET_ALL}
    This tool captures network traffic. Unauthorized packet capture
    may be illegal. Only use on networks you own or have explicit
    permission to monitor.
    
    {Fore.YELLOW}Required Privileges:{Style.RESET_ALL}
    - Linux/macOS: Run with 'sudo'
    - Windows: Run Command Prompt as Administrator
    
    """
    print(banner)


def select_interface(sniffer):
    """
    Display available interfaces and get user selection.
    
    Args:
        sniffer: Sniffer instance
        
    Returns:
        str: Selected interface name or None
    """
    interfaces = sniffer.get_network_interfaces()
    
    if not interfaces:
        utils.print_error("No network interfaces found!")
        return None
    
    print(f"{Fore.CYAN}Available Network Interfaces:{Style.RESET_ALL}")
    print()
    
    interface_list = list(interfaces.keys())
    for idx, iface in enumerate(interface_list, 1):
        print(f"  {idx}. {iface}")
    
    print()
    
    while True:
        try:
            choice = input(f"{Fore.CYAN}Select interface (1-{len(interface_list)}): {Style.RESET_ALL}").strip()
            choice_idx = int(choice) - 1
            
            if 0 <= choice_idx < len(interface_list):
                selected = interface_list[choice_idx]
                selected_ip = interfaces[selected]
                utils.print_success(f"Selected interface: {selected}")
                return selected_ip
            else:
                utils.print_error("Invalid selection. Please try again.")
        
        except ValueError:
            utils.print_error("Invalid input. Please enter a number.")
        except KeyboardInterrupt:
            print()
            utils.print_warning("Interrupted by user.")
            return None


def select_filter():
    """
    Display filter options and get user selection.
    
    Returns:
        str: Scapy filter string or None
    """
    filters = {
        1: ("All Packets", None),
        2: ("TCP only", "tcp"),
        3: ("UDP only", "udp"),
        4: ("ICMP only", "icmp"),
        5: ("ARP only", "arp"),
        6: ("DNS only", "udp port 53"),
    }
    
    print(f"\n{Fore.CYAN}Packet Filter Options:{Style.RESET_ALL}")
    print()
    
    for key, (name, _) in filters.items():
        print(f"  {key}. {name}")
    
    print()
    
    while True:
        try:
            choice = input(f"{Fore.CYAN}Select filter (1-6, default=1): {Style.RESET_ALL}").strip()
            
            if not choice:
                choice = "1"
            
            choice_int = int(choice)
            
            if choice_int in filters:
                filter_name, filter_string = filters[choice_int]
                utils.print_success(f"Selected filter: {filter_name}")
                return filter_string
            else:
                utils.print_error("Invalid selection. Please try again.")
        
        except ValueError:
            utils.print_error("Invalid input. Please enter a number.")
        except KeyboardInterrupt:
            print()
            utils.print_warning("Interrupted by user.")
            return None


def ask_save_pcap():
    """
    Ask user if they want to save packets to PCAP file.
    
    Returns:
        bool: True if user wants to save
    """
    while True:
        response = input(f"\n{Fore.CYAN}Save captured packets to PCAP file? (y/n): {Style.RESET_ALL}").strip().lower()
        
        if response in ['y', 'yes']:
            return True
        elif response in ['n', 'no']:
            return False
        else:
            utils.print_error("Please enter 'y' or 'n'.")


def ask_save_csv():
    """
    Ask user if they want to export packets to CSV file.
    
    Returns:
        bool: True if user wants to save
    """
    while True:
        response = input(f"{Fore.CYAN}Export packet summary to CSV file? (y/n): {Style.RESET_ALL}").strip().lower()
        
        if response in ['y', 'yes']:
            return True
        elif response in ['n', 'no']:
            return False
        else:
            utils.print_error("Please enter 'y' or 'n'.")


def handle_interruption(sniffer):
    """
    Handle user interruption (Ctrl+C) and show options.
    
    Args:
        sniffer: Sniffer instance
    """
    print()
    utils.print_warning("Packet capture stopped by user.")
    
    # Display statistics
    sniffer.display_statistics()
    
    # Ask about saving data
    if sniffer.packet_count > 0:
        # CSV file
        if ask_save_csv():
            csv_path = sniffer.logger.save_csv()
            if csv_path.startswith("Error"):
                utils.print_error(csv_path)
            else:
                utils.print_success(f"CSV exported to: {csv_path}")


def main():
    """Main application entry point."""
    print_banner()
    
    # Select appropriate sniffer for OS
    os_type = platform.system()
    
    if os_type == "Windows":
        utils.print_info_message(f"Detected OS: {os_type} - Using Windows Raw Socket Sniffer")
        sniffer = WindowsNetworkSniffer()
    else:
        utils.print_info_message(f"Detected OS: {os_type} - Using Scapy Sniffer")
        sniffer = NetworkSniffer()
    
    try:
        # Select network interface
        interface = select_interface(sniffer)
        if not interface:
            return
        
        # Select filter
        filter_choice = select_filter()
        if filter_choice is not None:
            sniffer.set_capture_filter(filter_choice)
        
        # Display capture start message
        utils.print_info_message(f"Starting packet capture on interface")
        utils.print_info_message("Press Ctrl+C to stop capture")
        print()
        
        # Start packet capture
        sniffer.start_sniffing(interface)
        
    except KeyboardInterrupt:
        # Handle Ctrl+C gracefully
        handle_interruption(sniffer)
    
    except Exception as e:
        utils.print_error(f"Unexpected error: {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
    
    finally:
        print()
        utils.print_success("Network Sniffer closed.")


if __name__ == "__main__":
    main()
