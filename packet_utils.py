#!/usr/bin/env python3
"""
packet_utils.py
Packet structure and serialization/deserialization utilities for SRFT
TCP-like header format with sequence numbers, ACKs, flags, and checksum
"""

import struct
from constants import *

class SRFTPacket:
    """
    SRFT Packet Structure (TCP-like header):
    - Sequence number (4 bytes): 0-based index of first payload byte
    - Acknowledgement number (4 bytes): next expected sequence number
    - Flags (1 byte): SYN=0x01, ACK=0x02, FIN=0x04, DATA=0x00
    - Checksum (2 bytes): 16-bit checksum for payload integrity
    - Payload (variable, up to MAX_PAYLOAD_SIZE bytes)
    
    Total header size: 11 bytes
    """
    
    HEADER_SIZE = 11  # seq(4) + ack(4) + flags(1) + checksum(2)
    PACKET_FORMAT = "!IIBH"  # Network byte order: 2 ints, 1 byte, 1 unsigned short
    
    # Flags (mutually exclusive or combinable)
    FLAG_SYN = 0x01   # Synchronization (connection initiation)
    FLAG_ACK = 0x02   # Acknowledgement
    FLAG_FIN = 0x04   # Finish (connection termination)
    FLAG_DATA = 0x00  # Regular data packet
    
    def __init__(self, seq_num=0, ack_num=0, flags=FLAG_DATA, payload=b""):
        """
        Initialize SRFT packet
        
        Args:
            seq_num: Sequence number (32-bit)
            ack_num: Acknowledgement number (32-bit)
            flags: Control flags (1 byte)
            payload: Packet payload data
        """
        self.seq_num = seq_num
        self.ack_num = ack_num
        self.flags = flags
        self.payload = payload
        self.checksum = 0
    
    def set_payload(self, data):
        """
        Set payload and calculate checksum
        
        Args:
            data: Payload bytes
        """
        if not isinstance(data, bytes):
            raise TypeError("Payload must be bytes")
        if len(data) > MAX_PAYLOAD_SIZE:
            raise ValueError(f"Payload too large: {len(data)} > {MAX_PAYLOAD_SIZE}")
        
        self.payload = data
        self.checksum = self._calculate_checksum(data)
    
    @staticmethod
    def _calculate_checksum(data):
        """
        Calculate 16-bit checksum for payload data
        Uses one's complement sum (like TCP/IP checksum)
        
        Args:
            data: Bytes to checksum
            
        Returns:
            16-bit checksum value
        """
        if not data:
            return 0
        
        checksum = 0
        
        # Sum all 16-bit words
        for i in range(0, len(data), 2):
            if i + 1 < len(data):
                # Two bytes available
                word = struct.unpack('!H', data[i:i+2])[0]
                checksum += word
            else:
                # Only one byte remaining (odd length)
                byte = struct.unpack('!B', data[i:i+1])[0]
                checksum += byte << 8  # Place in upper byte
        
        # Handle carry-over (one's complement arithmetic)
        while checksum >> 16:
            checksum = (checksum & 0xFFFF) + (checksum >> 16)
        
        # One's complement (flip bits)
        checksum = ~checksum & 0xFFFF
        
        return checksum
    
    def verify_checksum(self):
        """
        Verify if payload checksum matches stored checksum
        
        Returns:
            True if checksum is valid, False otherwise
        """
        if not self.payload:
            return True  # Empty payload is always valid
        
        calculated = self._calculate_checksum(self.payload)
        return calculated == self.checksum
    
    def serialize(self):
        """
        Serialize packet to bytes (header + payload)
        
        Returns:
            Complete packet as bytes
        """
        header = struct.pack(self.PACKET_FORMAT,
            self.seq_num,
            self.ack_num,
            self.flags,
            self.checksum
        )
        return header + self.payload
    
    @staticmethod
    def deserialize(data):
        """
        Deserialize packet from bytes
        
        Args:
            data: Raw packet bytes (header + optional payload)
            
        Returns:
            SRFTPacket object
            
        Raises:
            ValueError: If packet is too short
        """
        if len(data) < SRFTPacket.HEADER_SIZE:
            raise ValueError(f"Packet too short: {len(data)} < {SRFTPacket.HEADER_SIZE}")
        
        # Parse header
        header = data[:SRFTPacket.HEADER_SIZE]
        seq_num, ack_num, flags, checksum = struct.unpack(SRFTPacket.PACKET_FORMAT, header)
        
        # Extract payload
        payload = data[SRFTPacket.HEADER_SIZE:]
        
        # Create packet object
        packet = SRFTPacket(seq_num, ack_num, flags, payload)
        packet.checksum = checksum
        
        return packet
    
    def is_syn(self):
        """Check if SYN flag is set"""
        return (self.flags & self.FLAG_SYN) != 0
    
    def is_ack(self):
        """Check if ACK flag is set"""
        return (self.flags & self.FLAG_ACK) != 0
    
    def is_fin(self):
        """Check if FIN flag is set"""
        return (self.flags & self.FLAG_FIN) != 0
    
    def is_data(self):
        """Check if this is a data packet (no special flag)"""
        return self.flags == self.FLAG_DATA
    
    def get_payload_size(self):
        """Get payload size"""
        return len(self.payload)
    
    def __repr__(self):
        """String representation for debugging"""
        flags_str = ""
        if self.is_syn():
            flags_str += "SYN "
        if self.is_ack():
            flags_str += "ACK "
        if self.is_fin():
            flags_str += "FIN "
        if self.is_data() and not flags_str:
            flags_str = "DATA"
        
        return (f"SRFTPacket(seq={self.seq_num}, ack={self.ack_num}, "
                f"flags={flags_str.strip()}, len={len(self.payload)}, "
                f"checksum=0x{self.checksum:04x})")


class SlidingWindowBuffer:
    """
    Sliding window buffer for handling out-of-order packet reception
    and preventing buffer overflow.
    
    Features:
    - Stores received packets in sequence order
    - Detects missing packets
    - Provides contiguous data delivery
    - Configurable window size to prevent memory overflow
    """
    
    def __init__(self, window_size=100):
        """
        Initialize sliding window buffer
        
        Args:
            window_size: Maximum number of packets to buffer (default: 100)
        """
        self.window_size = window_size
        self.packets = {}  # seq_num -> SRFTPacket mapping
        self.expected_seq = 0
        self.overflow_count = 0
    
    def add_packet(self, packet):
        """
        Add a packet to the buffer
        
        Args:
            packet: SRFTPacket to add
            
        Returns:
            tuple: (success: bool, is_duplicate: bool, is_out_of_order: bool)
        """
        seq = packet.seq_num
        
        # Check for duplicate
        if seq in self.packets:
            return False, True, False
        
        # Check for out-of-order
        is_ooo = seq > self.expected_seq
        
        # Check for buffer overflow
        if len(self.packets) >= self.window_size:
            self.overflow_count += 1
            return False, False, is_ooo
        
        # Add packet to buffer
        self.packets[seq] = packet
        return True, False, is_ooo
    
    def get_contiguous_data(self):
        """
        Get all contiguous packets starting from expected_seq
        
        Returns:
            list: List of contiguous SRFTPacket objects
        """
        contiguous = []
        while self.expected_seq in self.packets:
            contiguous.append(self.packets[self.expected_seq])
            del self.packets[self.expected_seq]
            self.expected_seq += 1
        
        return contiguous
    
    def get_highest_contiguous_seq(self):
        """
        Get the highest contiguous sequence number
        
        Returns:
            int: Highest contiguous sequence number (or -1 if no packets)
        """
        seq = self.expected_seq - 1
        while seq + 1 in self.packets:
            seq += 1
        return seq
    
    def has_packets(self):
        """Check if buffer has any packets"""
        return len(self.packets) > 0
    
    def get_buffer_size(self):
        """Get current buffer size"""
        return len(self.packets)
    
    def get_missing_sequences(self):
        """
        Get list of missing sequence numbers before first gap
        
        Returns:
            list: Sequence numbers that are missing
        """
        missing = []
        seq = self.expected_seq
        
        # Find first contiguous block and identify gaps
        max_seq = max(self.packets.keys()) if self.packets else self.expected_seq
        
        for i in range(self.expected_seq, max_seq + 1):
            if i not in self.packets:
                missing.append(i)
            elif missing and i in self.packets:
                # Stop after first gap is filled
                break
        
        return missing
    
    def clear(self):
        """Clear all packets from buffer"""
        self.packets.clear()
        self.overflow_count = 0
    
    def __repr__(self):
        """String representation"""
        return (f"SlidingWindowBuffer(expected_seq={self.expected_seq}, "
                f"buffered_packets={len(self.packets)}, "
                f"overflow_count={self.overflow_count})")
