#!/usr/bin/env python3
"""
SRFT_UDPClient.py
Secure Reliable File Transfer - UDP Client
Implements TCP-like features for file reception: sequence numbers,
checksum verification, duplicate detection, and out-of-order handling
"""

import socket
import struct
import sys
import os
import time
from collections import defaultdict

from constants import *
from packet_utils import SRFTPacket, SlidingWindowBuffer

class SRFTClient:
    """
    SRFT Client with file download capabilities
    - Requests files from server via SYN handshake
    - Receives data packets with sequence numbers
    - Detects corruption via checksum verification
    - Detects duplicates using sequence numbers
    - Detects out-of-order packets
    - Sends cumulative ACKs
    """
    
    def __init__(self, server_ip, server_port, client_port):
        self.server_ip = server_ip
        self.server_port = server_port
        self.client_port = client_port
        self.socket = None
        
        # Statistics
        self.packets_received = 0
        self.packets_corrupted = 0
        self.duplicate_packets = 0
        self.out_of_order_packets = 0
        self.start_time = None
        self.end_time = None
        self.file_size = 0
        
        # Sequence tracking for proper packet handling
        self.expected_seq_number = 0
        self.last_ack_sent = -1
        self.received_packets = {}  # seq_num -> SRFTPacket
        
        # Sliding window buffer for out-of-order packet handling
        # For 10MB file with 472-byte payload: ~22k packets needed
        self.packet_buffer = SlidingWindowBuffer(window_size=50000)
    
    def create_socket(self):
        """Create a raw socket for sending/receiving IP packets"""
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
            self.socket.bind(("127.0.0.1", self.client_port))
            
            # Allow socket to reuse address
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            
            # IMPORTANT: For SOCK_RAW on Windows, IP_HDRINCL means:
            # - When sending: WE must include the IP header
            # - When receiving: OS includes the IP header in received data
            if hasattr(socket, 'IP_HDRINCL'):
                self.socket.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            
            # Increase receive buffer
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4194304)
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4194304)
            
            print(f"[CLIENT] Socket created: port {self.client_port}")
            print(f"[CLIENT] Using SOCK_RAW (course requirement)")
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
            socket.inet_aton("127.0.0.1"),
            socket.inet_aton(destination_ip)
        )
        checksum = self._calculate_checksum(ip_header)
        ip_header = struct.pack('!BBHHHBBH4s4s',
            (IP_VERSION << 4) + IP_HEADER_LENGTH,
            0,
            IP_HEADER_SIZE + UDP_HEADER_SIZE + payload_length,
            0, 0, IP_TTL, PROTOCOL_UDP, checksum,
            socket.inet_aton("127.0.0.1"),
            socket.inet_aton(destination_ip)
        )
        return ip_header
    
    def build_udp_header(self, destination_port, payload_len):
        """Build UDP header"""
        return struct.pack('!HHHH',
            self.client_port, destination_port,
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
            return True
        except Exception as e:
            print(f"[ERROR] Failed to send packet: {e}")
            return False
    
    def request_file(self, filename):
        """
        Request file from server
        
        Args:
            filename: Name/path of file to request
        """
        if not filename:
            print("[ERROR] Filename is required")
            return
        
        self.start_time = time.time()
        output_filename = f"received_{os.path.basename(filename)}"
        
        print(f"\n{'='*60}")
        print(f"[REQUEST] File download initiated")
        print(f"  Remote file: {filename}")
        print(f"  Server: {self.server_ip}:{self.server_port}")
        print(f"  Output file: {output_filename}")
        print(f"{'='*60}")
        
        try:
            # Send SYN packet with filename to request file
            syn_packet = SRFTPacket(seq_num=0, ack_num=0, flags=SRFTPacket.FLAG_SYN)
            syn_packet.set_payload(filename.encode('utf-8'))
            
            print(f"\n[DEBUG] Creating SYN packet:")
            print(f"  seq_num=0, ack_num=0, flags=0x{SRFTPacket.FLAG_SYN:02x}")
            print(f"  payload_size={len(syn_packet.payload)} bytes")
            print(f"  checksum=0x{syn_packet.checksum:04x}")
            
            if not self.send_packet(syn_packet, self.server_ip, self.server_port):
                print("[ERROR] Failed to send file request")
                return
            
            print(f"[SEND] SYN packet sent to server at {self.server_ip}:{self.server_port}")
            
            # Set timeout for receiving
            self.socket.settimeout(TIMEOUT)
            
            # Receive file packets
            print("\n[RECEIVE] Waiting for data packets...\n")
            
            consecutive_timeouts = 0
            max_consecutive_timeouts = 30  # Allow up to 30 consecutive timeouts (~60 seconds with 2s timeout)
            last_ack_time = time.time()
            ack_interval = ACK_INTERVAL
            
            while True:
                try:
                    data, (server_ip, server_port) = self.socket.recvfrom(4096)
                    consecutive_timeouts = 0  # Reset on successful receive
                    
                    # With SOCK_RAW, data includes IP header. Skip it to get UDP+SRFT data
                    if len(data) < IP_HEADER_SIZE:
                        continue
                    
                    # Parse IP header to find UDP data
                    ip_version_ihl = data[0]
                    ip_header_len = (ip_version_ihl & 0x0F) * 4
                    
                    # UDP starts after IP header
                    if len(data) < ip_header_len + UDP_HEADER_SIZE:
                        continue

                    udp_header = data[ip_header_len:ip_header_len + UDP_HEADER_SIZE]
                    src_port, dst_port, udp_len, udp_checksum = struct.unpack('!HHHH', udp_header)

                    # With raw sockets, ignore packets not sent from server to this client
                    if src_port != self.server_port or dst_port != self.client_port:
                        continue
                    
                    # Get SRFT data (skip IP and UDP headers)
                    srft_data = data[ip_header_len + UDP_HEADER_SIZE:]
                    
                    if len(srft_data) < SRFTPacket.HEADER_SIZE:
                        continue
                    
                    try:
                        packet = SRFTPacket.deserialize(srft_data)

                        # Ignore control packets that originated from this client and were seen again on the raw socket
                        if packet.is_ack() or packet.is_syn():
                            continue

                        self.packets_received += 1
                        if ENABLE_LOGGING:
                            print(f"[DEBUG] Parsed packet: seq={packet.seq_num}, flags=0x{packet.flags:02x}")
                        
                        # Check for FIN (end of transmission)
                        if packet.is_fin():
                            print(f"\n[FIN] FIN packet received (seq={packet.seq_num})")
                            # Send final ACK and keep sending for a bit to ensure server receives it
                            self._send_cumulative_ack()
                            time.sleep(0.5)  # Brief wait for server to finish
                            break
                        
                        # Verify checksum
                        if not packet.verify_checksum() and len(packet.payload) > 0:
                            print(f"[CORRUPT] Seq {packet.seq_num}: Checksum verification failed")
                            self.packets_corrupted += 1
                            continue
                        
                        seq = packet.seq_num

                        self.packet_buffer.expected_seq = self.last_ack_sent + 1
                        
                        # Detect duplicates using buffer
                        success, is_dup, is_ooo = self.packet_buffer.add_packet(packet)
                        
                        if is_dup:
                            self.duplicate_packets += 1
                            if ENABLE_LOGGING:
                                print(f"[DUP] Seq {seq}: Duplicate packet (ignored)")
                            if self._send_cumulative_ack(force_send=True):
                                last_ack_time = time.time()
                            continue
                        
                        if not success:
                            if self.packet_buffer.overflow_count > 0:
                                print(f"[BUFFER] Warning: Packet buffer may be full (seq={seq})")
                            continue
                        
                        if is_ooo:
                            self.out_of_order_packets += 1
                            if ENABLE_LOGGING:
                                print(f"[OOO] Seq {seq}: Out-of-order (expected {self.expected_seq_number})")
                        
                        # Store packet
                        self.received_packets[seq] = packet
                        if ENABLE_LOGGING:
                            print(f"[RECV] Seq {seq}: Received {len(packet.payload)} bytes (total offset: {seq * PAYLOAD_SIZE})")
                        
                        # Send batched cumulative ACK for highest contiguous sequence
                        if self._send_cumulative_ack(min_advance=ACK_BATCH_SIZE):
                            last_ack_time = time.time()
                        
                    except Exception as e:
                        print(f"[ERROR] Failed to deserialize packet: {e}")
                        continue
                
                except socket.timeout:
                    # Timeout - continue waiting, don't give up immediately
                    consecutive_timeouts += 1
                    # Send periodic ACK keepalive to let server know we're still alive
                    if (time.time() - last_ack_time) > ack_interval:
                        if self._send_cumulative_ack(force_send=True):
                            last_ack_time = time.time()
                    if consecutive_timeouts >= max_consecutive_timeouts:
                        print(f"[TIMEOUT] No packets for {consecutive_timeouts * TIMEOUT:.0f} seconds, giving up")
                        break
                    continue
                except Exception as e:
                    print(f"[ERROR] Receive error: {e}")
                    break
            
            # Write received packets to file in order
            self._write_file(output_filename)
            self.end_time = time.time()
            self._print_statistics(output_filename)
            
        except Exception as e:
            print(f"[ERROR] File transfer failed: {e}")
        finally:
            self.close()
    
    def _send_cumulative_ack(self, force_send=False, min_advance=1):
        """
        Send cumulative ACK for the highest contiguous sequence number
        force_send=True will send ACK even if no new contiguous packets (for periodic keepalive)
        """
        # Find the highest contiguous sequence starting from 0
        highest_contiguous = -1
        seq = 0
        while seq in self.received_packets:
            highest_contiguous = seq
            seq += 1

        # Before any in-order packet is received, there is nothing valid to ACK yet.
        # Avoid packing ack_num=-1 into the unsigned SRFT header.
        if highest_contiguous < 0:
            return False
        
        # Send ACK if: (1) new packets to ACK, or (2) forced periodic ACK for keepalive
        ack_advanced = highest_contiguous - self.last_ack_sent
        if force_send or ack_advanced >= min_advance:
            ack_packet = SRFTPacket(seq_num=0, ack_num=highest_contiguous, flags=SRFTPacket.FLAG_ACK)
            
            if self.send_packet(ack_packet, self.server_ip, self.server_port):
                self.last_ack_sent = highest_contiguous
                if ENABLE_LOGGING and highest_contiguous >= 0:
                    print(f"[ACK] Cumulative ACK sent for packets 0-{highest_contiguous}")
                return True
        return False
    
    def _write_file(self, output_filename):
        """
        Write received packets to file in order
        
        Args:
            output_filename: Output file path
        """
        if not self.received_packets:
            print("[WARNING] No packets received, cannot write file")
            return
        
        print(f"\n[WRITE] Writing {len(self.received_packets)} packets to file...")
        
        try:
            with open(output_filename, 'wb') as f:
                # Write packets in order
                for seq in sorted(self.received_packets.keys()):
                    f.write(self.received_packets[seq].payload)
            
            # Calculate file size
            self.file_size = os.path.getsize(output_filename)
            print(f"[WRITE] File written successfully: {output_filename}")
            print(f"[WRITE] File size: {self.file_size} bytes")
            
        except Exception as e:
            print(f"[ERROR] Failed to write file: {e}")
    
    def _print_statistics(self, filename):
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
        print(f"File downloaded: {filename}")
        print(f"File size: {self.file_size} bytes")
        print(f"Total packets received: {self.packets_received}")
        print(f"Corrupted packets (bad checksum): {self.packets_corrupted}")
        print(f"Duplicate packets: {self.duplicate_packets}")
        print(f"Out-of-order packets: {self.out_of_order_packets}")
        print(f"Unique packets assembled: {len(self.received_packets)}")
        print(f"Duration: {hours:02d}:{minutes:02d}:{seconds:02d}")
        print(f"Throughput: {throughput:.2f} bytes/sec")
        print(f"{'='*60}")
        
        # Generate report file
        self._generate_report_file(filename, hours, minutes, seconds)
    
    def _generate_report_file(self, filename, hours, minutes, seconds):
        """
        Generate client-side report file with transfer statistics
        
        Args:
            filename: Downloaded file name
            hours: Duration hours
            minutes: Duration minutes
            seconds: Duration seconds
        """
        report_filename = f"client_report_{os.path.basename(filename)}_{int(time.time())}.txt"
        
        try:
            with open(report_filename, 'w') as f:
                f.write("="*60 + "\n")
                f.write("SRFT CLIENT TRANSFER REPORT\n")
                f.write("="*60 + "\n\n")
                f.write(f"Name of the transferred file: {filename}\n")
                f.write(f"Size of the transferred file: {self.file_size} bytes\n")
                f.write(f"The number of packets received from the server: {self.packets_received}\n")
                f.write(f"Corrupted packets detected: {self.packets_corrupted}\n")
                f.write(f"Duplicate packets detected: {self.duplicate_packets}\n")
                f.write(f"Out-of-order packets detected: {self.out_of_order_packets}\n")
                f.write(f"Unique packets reassembled: {len(self.received_packets)}\n")
                f.write(f"The time duration of the file transfer (hh:min:ss): {hours:02d}:{minutes:02d}:{seconds:02d}\n")
                f.write("="*60 + "\n")
            
            print(f"[REPORT] Client report saved to: {report_filename}")
        except Exception as e:
            print(f"[ERROR] Failed to generate report file: {e}")
    
    def close(self):
        """Close the socket"""
        if self.socket:
            self.socket.close()
            print("\n[CLIENT] Socket closed")

def main():
    if len(sys.argv) < 2:
        print("Usage: python SRFT_UDPClient.py <filename> [server_ip] [server_port]")
        sys.exit(1)
    
    filename = sys.argv[1]
    server_ip = sys.argv[2] if len(sys.argv) > 2 else SERVER_IP
    server_port = int(sys.argv[3]) if len(sys.argv) > 3 else SERVER_PORT
    
    client = SRFTClient(server_ip, server_port, CLIENT_PORT)
    client.create_socket()
    client.request_file(filename)

if __name__ == "__main__":
    main()
