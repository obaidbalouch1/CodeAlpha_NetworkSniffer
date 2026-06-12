"""
Logging functionality for the Network Sniffer application.
Handles PCAP file saving and CSV log generation.
"""

import os
from datetime import datetime
import csv
from pathlib import Path


class PacketLogger:
    """
    Handles packet logging to PCAP and CSV formats.
    """
    
    def __init__(self):
        """Initialize logger with directory paths."""
        self.packets_dir = Path("packets")
        self.logs_dir = Path("logs")
        
        # Create directories if they don't exist
        self.packets_dir.mkdir(exist_ok=True)
        self.logs_dir.mkdir(exist_ok=True)
        
        self.packets = []
        self.csv_file = None
        self.csv_writer = None
    
    def get_pcap_filename(self):
        """
        Generate PCAP filename with timestamp.
        
        Returns:
            Path: Path object for PCAP file
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"capture_{timestamp}.pcap"
        return self.packets_dir / filename
    
    def get_csv_filename(self):
        """
        Generate CSV filename with timestamp.
        
        Returns:
            Path: Path object for CSV file
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"packets_{timestamp}.csv"
        return self.logs_dir / filename
    
    def add_packet(self, packet_data):
        """
        Add packet data to in-memory list.
        
        Args:
            packet_data (dict): Packet information dictionary
        """
        self.packets.append(packet_data)
    
    def save_pcap(self, packets_scapy):
        """
        Save captured packets to PCAP file using Scapy.
        
        Args:
            packets_scapy (list): List of Scapy packet objects
            
        Returns:
            str: Path to saved file or error message
        """
        try:
            from scapy.all import wrpcap
            
            if not packets_scapy:
                return "No packets to save"
            
            filename = self.get_pcap_filename()
            wrpcap(str(filename), packets_scapy)
            return str(filename)
        except Exception as e:
            return f"Error saving PCAP: {str(e)}"
    
    def save_csv(self):
        """
        Export captured packet summaries to CSV file.
        
        Returns:
            str: Path to saved file or error message
        """
        try:
            if not self.packets:
                return "No packets to export"
            
            filename = self.get_csv_filename()
            
            # Get all unique keys from packets
            fieldnames = set()
            for packet in self.packets:
                fieldnames.update(packet.keys())
            
            fieldnames = sorted(list(fieldnames))
            
            # Write CSV
            with open(filename, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(self.packets)
            
            return str(filename)
        except Exception as e:
            return f"Error saving CSV: {str(e)}"
    
    def create_csv_file(self, filename):
        """
        Create and initialize CSV file for streaming writes.
        
        Args:
            filename (str): Path to CSV file
            
        Returns:
            bool: True if successful
        """
        try:
            self.csv_file = open(filename, 'w', newline='', encoding='utf-8')
            fieldnames = [
                'Packet #', 'Time', 'Source IP', 'Destination IP',
                'Protocol', 'Source Port', 'Destination Port',
                'TTL', 'Packet Length', 'MAC Source', 'MAC Destination'
            ]
            self.csv_writer = csv.DictWriter(self.csv_file, fieldnames=fieldnames)
            self.csv_writer.writeheader()
            return True
        except Exception as e:
            print(f"Error creating CSV file: {str(e)}")
            return False
    
    def write_csv_row(self, packet_data):
        """
        Write a single packet row to CSV file.
        
        Args:
            packet_data (dict): Packet information
        """
        try:
            if self.csv_writer:
                self.csv_writer.writerow(packet_data)
                self.csv_file.flush()
        except Exception as e:
            print(f"Error writing to CSV: {str(e)}")
    
    def close_csv_file(self):
        """Close the CSV file."""
        if self.csv_file:
            self.csv_file.close()
            self.csv_file = None
            self.csv_writer = None
