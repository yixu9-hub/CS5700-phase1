#!/usr/bin/env python3
"""
SRFT_UDPServer.py
Secure Reliable File Transfer - UDP Server
Implements TCP-like features: sequence numbers, acknowledgements, 
checksums, and timeout-based retransmission
"""

import socket
import struct
import sys
import os
import time
from datetime import datetime, timedelta
import threading
from collections import defaultdict

from constants import *
from packet_utils import SRFTPacket

class SRFTServer:
    """
    SRFT Server with file transfer capabilities
    - Handles file requests from clients
    - Chunks files and sends with sequence numbers
    - Implements cumulative acknowledgement
    - Implements timeout-based retransmission
    """
    
    def __init__(self, server_ip, server_port):
        self.server_ip = server_ip
        self.server_port = server_port
        self.socket = None
        
        # Transfer statistics
        self.packets_sent = 0
        self.packets_retransmitted = 0
        self.acks_received = 0
        self.file_name = ""
        self.file_size = 0
        self.start_time = None
        self.end_time = None
        
        # ACK tracking for cumulative acknowledgement
        self.last_ack_received = -1
        self.pending_acks = set()  # Track which packets are pending ACK
        self.packet_timestamps = {}  # Track when each packet was sent for timeout
    
    def create_socket(self):
        """Create a raw socket for sending/receiving IP packets"""
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
            self.socket.bind((self.server_ip, self.server_port))
            
            # Allow socket to reuse address
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            
            if hasattr(socket, 'IP_HDRINCL'):
                self.socket.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            
            # Increase receive buffer
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4194304)
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4194304)
            
            print(f"[SERVER] Socket created: {self.server_ip}:{self.server_port}")
            print(f"[SERVER] Using SOCK_RAW (course requirement)")
        except Exception as e:
            print(f"[ERROR] Socket creation failed: {e}")
            sys.exit(1)
    
    @staticmethod
    def _calculate_checksum(data):
        """Calculate IP header checksum"""
        checksum = 0
        for i in range(0, len(data), 2):
            if i + 1 < len(data):
                checksum += struct.unpack('!H', data[i:i+2])[0]
            else:
                checksum += struct.unpack('!B', data[i:i+1])[0]
        while checksum >> 16:
            checksum = (checksum & 0xFFFF) + (checksum >> 16)
        return ~checksum & 0xFFFF
    
    def build_ip_header(self, destination_ip, payload_length):
        """Build IP header for UDP packet"""
        ip_header = struct.pack('!BBHHHBBH4s4s',
            (IP_VERSION << 4) + IP_HEADER_LENGTH,
            0,
            IP_HEADER_SIZE + UDP_HEADER_SIZE + payload_length,
            0, 0, IP_TTL, PROTOCOL_UDP, 0,
            socket.inet_aton(self.server_ip),
            socket.inet_aton(destination_ip)
        )
        checksum = self._calculate_checksum(ip_header)
        ip_header = struct.pack('!BBHHHBBH4s4s',
            (IP_VERSION << 4) + IP_HEADER_LENGTH,
            0,
            IP_HEADER_SIZE + UDP_HEADER_SIZE + payload_length,
            0, 0, IP_TTL, PROTOCOL_UDP, checksum,
            socket.inet_aton(self.server_ip),
            socket.inet_aton(destination_ip)
        )
        return ip_header
    
    def build_udp_header(self, destination_port, payload_len):
        """Build UDP header"""
        return struct.pack('!HHHH',
            self.server_port, destination_port,
            UDP_HEADER_SIZE + payload_len, 0
        )
    def send_packet(self, packet, destination_ip, destination_port):
        """Send SRFT packet with IP and UDP headers (SOCK_RAW)"""
        try:
            payload = packet.serialize()
            ip_header = self.build_ip_header(destination_ip, len(payload))
            udp_header = self.build_udp_header(destination_port, len(payload))
            complete_packet = ip_header + udp_header + payload
            self.socket.sendto(complete_packet, (destination_ip, destination_port))
            self.packets_sent += 1
            if packet.seq_num is not None:
                self.packet_timestamps[packet.seq_num] = time.time()
            return True
        except Exception as e:
            print(f"[ERROR] Failed to send packet: {e}")
            return False
    
    def send_file_chunked(self, client_ip, client_port, filename):
        """
        Send file to client in chunks with sequence numbers and retransmission
        
        Args:
            client_ip: Client IP address
            client_port: Client UDP port
            filename: Path to file to send
        """
        if not os.path.exists(filename):
            print(f"[ERROR] File '{filename}' not found")
            return
        
        self.file_name = filename
        self.file_size = os.path.getsize(filename)
        self.start_time = time.time()
        
        print(f"\n{'='*60}")
        print(f"[TRANSFER] Starting file transfer")
        print(f"  File: {filename}")
        print(f"  Size: {self.file_size} bytes")
        print(f"  Destination: {client_ip}:{client_port}")
        print(f"  Chunk size: {PAYLOAD_SIZE} bytes")
        print(f"{'='*60}")
        
        # Read entire file
        with open(filename, 'rb') as f:
            file_data = f.read()
        
        # Calculate packets needed
        total_packets = (len(file_data) + PAYLOAD_SIZE - 1) // PAYLOAD_SIZE
        print(f"[TRANSFER] Total packets to send: {total_packets}")
        
        # Send data packets with sequence numbers and retransmission
        seq_num = 0
        packets_to_send = {}  # Dictionary: seq_num -> (packet, last_send_time)
        last_ack_received = -1
        retransmission_count = defaultdict(int)
        
        # Create all packets first
        offset = 0
        while offset < len(file_data):
            chunk_end = min(offset + PAYLOAD_SIZE, len(file_data))
            chunk = file_data[offset:chunk_end]
            
            packet = SRFTPacket(seq_num=seq_num, ack_num=0, flags=SRFTPacket.FLAG_DATA)
            packet.set_payload(chunk)
            packets_to_send[seq_num] = packet
            
            offset = chunk_end
            seq_num += 1
        
        # Send packets with timeout-based retransmission
        print(f"\n[TRANSFER] Initiating packet transmission...")
        max_retry = MAX_RETRIES
        packets_acked = set()  # Track which packets have been ACKed
        transfer_completed = False
        
        while len(packets_acked) < len(packets_to_send):
            # Only send packets inside the active sender window
            current_time = time.time()
            window_start = last_ack_received + 1
            window_end = min(window_start + WINDOW_SIZE, len(packets_to_send))

            for seq in range(window_start, window_end):
                if seq in packets_acked:
                    continue
                
                # Check if packet needs to be sent or retransmitted
                if seq not in self.packet_timestamps or \
                   (current_time - self.packet_timestamps[seq] > RETRANSMIT_TIMEOUT and 
                    retransmission_count[seq] < max_retry):
                    
                    packet = packets_to_send[seq]
                    was_sent_before = seq in self.packet_timestamps
                    if self.send_packet(packet, client_ip, client_port):
                        if was_sent_before:
                            retransmission_count[seq] += 1
                            self.packets_retransmitted += 1
                            if ENABLE_LOGGING:
                                print(f"[RETX] Seq {seq}: Retransmission #{retransmission_count[seq]}")
                        else:
                            if ENABLE_LOGGING:
                                print(f"[SEND] Seq {seq}: Sent {len(packet.payload)} bytes (offset: {seq * PAYLOAD_SIZE})")
                    else:
                        print(f"[ERROR] Failed to send packet {seq}")
                        break
                    
                    self.packet_timestamps[seq] = current_time
            
            # Try to receive ACKs (non-blocking), draining all queued ACK packets
            self.socket.settimeout(0.01)
            while True:
                try:
                    data, (src_ip, src_port) = self.socket.recvfrom(4096)
                    if len(data) < IP_HEADER_SIZE:
                        continue

                    ip_version_ihl = data[0]
                    ip_header_len = (ip_version_ihl & 0x0F) * 4

                    if len(data) < ip_header_len + UDP_HEADER_SIZE:
                        continue

                    udp_header = data[ip_header_len:ip_header_len + UDP_HEADER_SIZE]
                    udp_src_port, udp_dst_port, udp_len, udp_checksum = struct.unpack('!HHHH', udp_header)
                    if udp_src_port != client_port or udp_dst_port != self.server_port:
                        continue

                    try:
                        srft_data = data[ip_header_len + UDP_HEADER_SIZE:]
                        ack_packet = SRFTPacket.deserialize(srft_data)

                        if not ack_packet.is_ack():
                            continue

                        # Cumulative ACK: all packets up to ack_num are received
                        ack_num = ack_packet.ack_num
                        for i in range(last_ack_received + 1, ack_num + 1):
                            if i < len(packets_to_send):
                                packets_acked.add(i)

                        if ack_num > last_ack_received:
                            last_ack_received = ack_num
                            self.acks_received += 1
                            if ENABLE_LOGGING:
                                print(f"[ACK] Cumulative ACK received for packets 0-{ack_num} "
                                      f"({len(packets_acked)}/{len(packets_to_send)} received)")
                    except Exception:
                        continue
                except socket.timeout:
                    break
            
            # Check if max retries exceeded for any packet
            if any(retransmission_count[seq] >= max_retry for seq in packets_to_send if seq not in packets_acked):
                print("[ERROR] Max retries exceeded for some packets")
                break

            if len(packets_acked) == len(packets_to_send):
                transfer_completed = True
                break
            
            time.sleep(0.001)  # Small sleep to avoid busy waiting
        
        # Only send FIN when all data packets are acknowledged
        if transfer_completed:
            fin_packet = SRFTPacket(seq_num=seq_num, ack_num=0, flags=SRFTPacket.FLAG_FIN)
            self.send_packet(fin_packet, client_ip, client_port)
            print(f"[FIN] Sent FIN packet (seq={seq_num})")
        else:
            print(f"[ERROR] Transfer incomplete: acknowledged {len(packets_acked)}/{len(packets_to_send)} packets")
        
        self.end_time = time.time()
        print(f"\n[TRANSFER] File transfer completed")
        self._print_statistics()
    
    def _print_statistics(self):
        """Print transfer statistics"""
        if not self.end_time:
            return
        
        duration = self.end_time - self.start_time
        hours, remainder = divmod(int(duration), 3600)
        minutes, seconds = divmod(remainder, 60)
        
        throughput = self.file_size / duration if duration > 0 else 0
        
        print(f"\n{'='*60}")
        print("TRANSFER STATISTICS")
        print(f"{'='*60}")
        print(f"File transferred: {self.file_name}")
        print(f"File size: {self.file_size} bytes")
        print(f"Total packets sent: {self.packets_sent}")
        print(f"Retransmitted packets: {self.packets_retransmitted}")
        print(f"ACKs received: {self.acks_received}")
        print(f"Duration: {hours:02d}:{minutes:02d}:{seconds:02d}")
        print(f"Throughput: {throughput:.2f} bytes/sec")
        print(f"{'='*60}")
        
        # Generate report file
        self._generate_report_file(hours, minutes, seconds)
    
    def _generate_report_file(self, hours, minutes, seconds):
        """
        Generate server-side report file with transfer statistics
        
        Args:
            hours: Duration hours
            minutes: Duration minutes
            seconds: Duration seconds
        """
        report_filename = f"server_report_{os.path.basename(self.file_name)}_{int(time.time())}.txt"
        
        try:
            with open(report_filename, 'w') as f:
                f.write("="*60 + "\n")
                f.write("SRFT SERVER TRANSFER REPORT\n")
                f.write("="*60 + "\n\n")
                f.write(f"Name of the transferred file: {self.file_name}\n")
                f.write(f"Size of the transferred file: {self.file_size} bytes\n")
                f.write(f"The number of packets sent from the server: {self.packets_sent}\n")
                f.write(f"The number of retransmitted packets from the server: {self.packets_retransmitted}\n")
                f.write(f"The number of packets received from the client: {self.acks_received}\n")
                f.write(f"The time duration of the file transfer (hh:min:ss): {hours:02d}:{minutes:02d}:{seconds:02d}\n")
                f.write("="*60 + "\n")
            
            print(f"[REPORT] Server report saved to: {report_filename}")
        except Exception as e:
            print(f"[ERROR] Failed to generate report file: {e}")
    
    def handle_client_request(self):
        """
        Listen for file requests from clients using SYN handshake
        """
        print(f"\n[SERVER] Listening on {self.server_ip}:{self.server_port}")
        print("[SERVER] Waiting for file requests...")
        print("[SERVER] Debug: Receiving packets and parsing...")
        self.socket.settimeout(30)
        
        try:
            packet_count = 0
            while True:
                try:
                    data, (client_ip, client_port) = self.socket.recvfrom(4096)
                    packet_count += 1
                    
                    # With SOCK_RAW, data includes IP header. Skip it to get UDP+SRFT data
                    if len(data) < IP_HEADER_SIZE:
                        continue
                    
                    # Parse IP header to verify it's valid
                    ip_version_ihl = data[0]
                    ip_header_len = (ip_version_ihl & 0x0F) * 4
                    
                    print(f"\n[DEBUG] Raw packet: first 4 bytes = {data[:4].hex()}")
                    print(f"[DEBUG] ip_version_ihl=0x{ip_version_ihl:02x}, calculated ip_header_len={ip_header_len}")
                    
                    # Print UDP header too
                    udp_start = ip_header_len
                    if len(data) >= udp_start + UDP_HEADER_SIZE:
                        udp_header = data[udp_start:udp_start+UDP_HEADER_SIZE]
                        print(f"[DEBUG] UDP header ({UDP_HEADER_SIZE} bytes): {udp_header.hex()}")
                        src_port, dst_port, udp_len, udp_chk = struct.unpack('!HHHH', udp_header)
                        print(f"[DEBUG] UDP: src={src_port}, dst={dst_port}, len={udp_len}, chk={udp_chk}")
                    else:
                        src_port = 0
                        dst_port = 0
                    
                    # UDP starts after IP header
                    if len(data) < ip_header_len + UDP_HEADER_SIZE:
                        continue
                    
                    # Get SRFT data (skip IP and UDP headers)
                    srft_data = data[ip_header_len + UDP_HEADER_SIZE:]
                    
                    if len(srft_data) < SRFTPacket.HEADER_SIZE:
                        continue
                    
                    print(f"[DEBUG] SRFT data (first 20 bytes): {srft_data[:20].hex()}")
                    print(f"\n[DEBUG] Received {packet_count}: {len(data)} bytes (IP+UDP+SRFT)")
                    
                    try:
                        packet = SRFTPacket.deserialize(srft_data)
                        print(f"[DEBUG] Parsed packet: seq={packet.seq_num}, flags=0x{packet.flags:02x}, payload_len={len(packet.payload)}")
                        
                        if packet.is_syn():
                            # Extract filename from payload
                            filename = packet.payload.decode('utf-8', errors='ignore').strip()
                            print(f"\n[REQUEST] Received file request: {filename}")
                            reply_port = src_port if src_port else client_port
                            print(f"[REQUEST] From: {client_ip}:{reply_port}")
                            
                            # Send file to client
                            self.send_file_chunked(client_ip, reply_port, filename)
                        else:
                            print(f"[DEBUG] Non-SYN packet (flags=0x{packet.flags:02x})")
                    
                    except Exception as e:
                        print(f"[ERROR] Failed to process request: {e}")
                
                except socket.timeout:
                    print(f"[DEBUG] Timeout (received {packet_count} packets so far)")
                    continue
                except Exception as e:
                    print(f"[ERROR] Receive error: {e}")
                    continue
        
        except KeyboardInterrupt:
            print("\n[SERVER] Shutting down...")
        finally:
            self.close()
    
    def close(self):
        """Close the socket"""
        if self.socket:
            self.socket.close()
            print("[SERVER] Socket closed")
    
    def run(self):
        """Main server loop"""
        self.create_socket()
        self.handle_client_request()

def main():
    server_ip = sys.argv[1] if len(sys.argv) > 1 else SERVER_IP
    server = SRFTServer(server_ip, SERVER_PORT)
    server.run()

if __name__ == "__main__":
    main()
