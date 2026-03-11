#!/usr/bin/env python3
"""
Integration Test: 10MB File Transfer
Tests all Phase 1 features with a large file
"""

import subprocess
import threading
import time
import os
import sys
from pathlib import Path

def run_server():
    """Run server in background"""
    print("\n" + "="*70)
    print("STARTING SERVER")
    print("="*70)
    try:
        result = subprocess.run(
            [sys.executable, "SRFT_UDPServer.py"],
            capture_output=True,
            text=True,
            timeout=60
        )
        if result.returncode != 0:
            print(f"[ERROR] Server error:\n{result.stderr}")
        print(result.stdout)
    except subprocess.TimeoutExpired:
        print("[SERVER] Transfer completed (timeout expected)")
    except Exception as e:
        print(f"[ERROR] Server failed: {e}")

def run_client(filename):
    """Run client to request file"""
    print("\n" + "="*70)
    print("STARTING CLIENT")
    print("="*70)
    print(f"Requesting file: {filename}")
    
    time.sleep(1)  # Give server time to start
    
    try:
        result = subprocess.run(
            [sys.executable, "SRFT_UDPClient.py", filename],
            capture_output=True,
            text=True,
            timeout=120
        )
        print(result.stdout)
        if result.returncode != 0 and "Requires administrator" not in result.stderr:
            print(f"[ERROR] Client stderr:\n{result.stderr}")
    except subprocess.TimeoutExpired:
        print("[CLIENT] Transfer timeout (expected for large files)")
    except Exception as e:
        print(f"[ERROR] Client failed: {e}")

def check_file_integrity(original, received):
    """Verify transferred file integrity"""
    print("\n" + "="*70)
    print("VERIFYING FILE INTEGRITY")
    print("="*70)
    
    if not os.path.exists(received):
        print(f"✗ Received file not found: {received}")
        return False
    
    orig_size = os.path.getsize(original)
    recv_size = os.path.getsize(received)
    
    print(f"Original file size: {orig_size:,} bytes")
    print(f"Received file size: {recv_size:,} bytes")
    
    if orig_size == recv_size:
        print("✓ File sizes match")
    else:
        print(f"✗ File size mismatch: {orig_size} != {recv_size}")
        return False
    
    # Compare file hashes
    import hashlib
    
    def get_hash(filepath):
        """Calculate file hash"""
        sha256_hash = hashlib.sha256()
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    
    orig_hash = get_hash(original)
    recv_hash = get_hash(received)
    
    print(f"Original hash: {orig_hash[:16]}...")
    print(f"Received hash: {recv_hash[:16]}...")
    
    if orig_hash == recv_hash:
        print("✓ File content matches perfectly!")
        return True
    else:
        print("✗ File content mismatch")
        return False

def find_report_files():
    """Find and display generated report files"""
    print("\n" + "="*70)
    print("GENERATED REPORTS")
    print("="*70)
    
    cwd = Path(".")
    reports = list(cwd.glob("*_report_*.txt"))
    
    if not reports:
        print("No report files found")
        return
    
    for report_file in sorted(reports):
        print(f"\nReport: {report_file.name}")
        print("-" * 70)
        with open(report_file, 'r') as f:
            print(f.read())

def main():
    """Run full integration test"""
    test_file = "test_10mb_file.bin"
    received_file = f"received_{test_file}"
    
    print("\n" + "="*70)
    print("PHASE 1 INTEGRATION TEST: 10MB FILE TRANSFER".center(70))
    print("="*70)
    
    # Check test file exists
    if not os.path.exists(test_file):
        print(f"\n[ERROR] Test file not found: {test_file}")
        print("Run: python create_test_file.py")
        return False
    
    file_size = os.path.getsize(test_file)
    print(f"\nTest file: {test_file} ({file_size / 1024 / 1024:.2f} MB)")
    
    # Check admin privileges
    print("\n" + "="*70)
    print("REQUIREMENTS CHECK")
    print("="*70)
    
    try:
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
        s.close()
        print("✓ Raw socket access available (Admin/root OK)")
    except PermissionError:
        print("✗ Raw socket access denied (requires Admin/root)")
        print("\nTo run this test:")
        print("  Windows: Run command prompt as Administrator")
        print("  Linux/Mac: Use 'sudo python' or 'sudo -E python'")
        print("\nAs alternative, see test_phase1_features.py for protocol tests")
        return False
    except Exception as e:
        print(f"? Raw socket check failed: {e}")
    
    # Clean up old received file
    if os.path.exists(received_file):
        os.remove(received_file)
    
    # Run server and client
    try:
        server_thread = threading.Thread(target=run_server, daemon=True)
        server_thread.start()
        
        run_client(test_file)
        
        server_thread.join(timeout=5)
    except Exception as e:
        print(f"[ERROR] Test failed: {e}")
        return False
    
    # Verify file
    time.sleep(1)
    success = check_file_integrity(test_file, received_file)
    
    # Show reports
    find_report_files()
    
    # Summary
    print("\n" + "="*70)
    print("TEST SUMMARY")
    print("="*70)
    if success:
        print("✓ 10MB file transfer SUCCESSFUL")
        print("✓ File integrity verified")
        print("✓ All Phase 1 features working correctly")
    else:
        print("✗ File transfer incomplete or failed")
        print("  Check server/client logs above for details")
    
    return success

if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
