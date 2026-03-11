# Constants for SRFT (Secure Reliable File Transfer with TCP-like Features)

# Network Configuration
SERVER_IP = "127.0.0.1"
SERVER_PORT = 12345
CLIENT_PORT = 12346
BUFFER_SIZE = 1024

# Packet Structure Configuration
IP_HEADER_SIZE = 20        # IP header size in bytes
UDP_HEADER_SIZE = 8        # UDP header size in bytes
SRFT_HEADER_SIZE = 11      # SRFT packet header: seq(4) + ack(4) + flags(1) + checksum(2)
PACKET_HEADER_SIZE = IP_HEADER_SIZE + UDP_HEADER_SIZE  # 28 bytes

# Payload Configuration
MAX_PAYLOAD_SIZE = 512 - PACKET_HEADER_SIZE - SRFT_HEADER_SIZE  # ~473 bytes
PAYLOAD_SIZE = 472  # Slightly conservative for padding
CHUNK_SIZE = PAYLOAD_SIZE  # File transfer chunk size

MAX_PACKET_SIZE = 512

# Timeout Configuration (in seconds)
TIMEOUT = 2.0
MAX_RETRIES = 5
RETRANSMIT_TIMEOUT = 2.0  # Fixed timeout interval for retransmission

# Sequence and Acknowledgement
WINDOW_SIZE = 512
ACK_BATCH_SIZE = 16
ACK_INTERVAL = 0.05
MAX_SEQUENCE_NUMBER = 2**32 - 1  # 32-bit sequence numbers

# Protocol Constants
IP_VERSION = 4
IP_HEADER_LENGTH = 5  # in 32-bit words
IP_TTL = 64
PROTOCOL_UDP = 17

# SRFT Packet Flags
FLAG_SYN = 0x01   # Synchronization (connection initiation)
FLAG_ACK = 0x02   # Acknowledgement
FLAG_FIN = 0x04   # Finish (connection termination)
FLAG_DATA = 0x00  # Regular data packet (no special flag)

# File Transfer Configuration
ENABLE_CHECKSUM = True
DETECT_DUPLICATES = True
DETECT_OUT_OF_ORDER = True
ENABLE_LOGGING = False
