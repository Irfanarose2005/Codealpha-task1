#!/usr/bin/env python3
"""
CodeAlpha Internship - Task 1: Basic Network Sniffer
Uses only built-in 'socket' library - no installation needed!
Run as Administrator on Windows.
"""

import socket
import struct
import textwrap
import os

TAB = '    '

def main():
    print("=" * 60)
    print("   CodeAlpha - Basic Network Sniffer")
    print("   Task 1 | Cybersecurity Internship")
    print("=" * 60)
    print("Starting packet capture... Press Ctrl+C to stop.\n")

    # Create raw socket
    try:
        # Windows raw socket
        conn = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        conn.bind((get_local_ip(), 0))
        conn.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        conn.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
    except PermissionError:
        print("[!] ERROR: Run PowerShell as Administrator!")
        print("    Right-click PowerShell → Run as Administrator")
        return
    except Exception as e:
        print(f"[!] Error: {e}")
        return

    packet_count = 0
    try:
        while True:
            raw_data, addr = conn.recvfrom(65535)
            packet_count += 1

            # Parse IP Header
            ip_header = parse_ip_header(raw_data)
            if not ip_header:
                continue

            proto     = ip_header['protocol_name']
            src_ip    = ip_header['src_ip']
            dst_ip    = ip_header['dst_ip']
            ttl       = ip_header['ttl']
            ip_length = ip_header['total_length']
            ihl       = ip_header['ihl']

            print(f"\n{'─'*55}")
            print(f"  Packet #{packet_count}")
            print(f"  Protocol   : {proto}")
            print(f"  Source IP  : {src_ip}")
            print(f"  Dest IP    : {dst_ip}")
            print(f"  TTL        : {ttl}  |  Size: {ip_length} bytes")

            # Transport layer
            transport_data = raw_data[ihl:]

            if proto == 'TCP':
                tcp = parse_tcp(transport_data)
                if tcp:
                    print(f"  Src Port   : {tcp['src_port']}")
                    print(f"  Dst Port   : {tcp['dst_port']}")
                    print(f"  Flags      : {tcp['flags']}")
                    payload = tcp['payload']
                    if payload:
                        print(f"  Payload    : {format_payload(payload)}")

            elif proto == 'UDP':
                udp = parse_udp(transport_data)
                if udp:
                    print(f"  Src Port   : {udp['src_port']}")
                    print(f"  Dst Port   : {udp['dst_port']}")
                    print(f"  Length     : {udp['length']} bytes")
                    payload = udp['payload']
                    if payload:
                        print(f"  Payload    : {format_payload(payload)}")

            elif proto == 'ICMP':
                icmp = parse_icmp(transport_data)
                if icmp:
                    print(f"  ICMP Type  : {icmp['type_name']}")
                    print(f"  ICMP Code  : {icmp['code']}")

    except KeyboardInterrupt:
        print(f"\n\n{'='*55}")
        print(f"  Capture stopped. Total packets: {packet_count}")
        print(f"{'='*55}")
    finally:
        conn.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        conn.close()


def get_local_ip():
    """Get local machine IP address."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "0.0.0.0"


def parse_ip_header(data):
    """Parse IP header fields."""
    try:
        ip_header = data[:20]
        fields = struct.unpack('!BBHHHBBH4s4s', ip_header)

        version_ihl = fields[0]
        ihl         = (version_ihl & 0xF) * 4
        total_length= fields[2]
        protocol    = fields[6]
        ttl         = fields[5]
        src_ip      = socket.inet_ntoa(fields[8])
        dst_ip      = socket.inet_ntoa(fields[9])

        proto_map = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}
        protocol_name = proto_map.get(protocol, f'OTHER({protocol})')

        return {
            'ihl': ihl,
            'total_length': total_length,
            'protocol': protocol,
            'protocol_name': protocol_name,
            'ttl': ttl,
            'src_ip': src_ip,
            'dst_ip': dst_ip,
        }
    except:
        return None


def parse_tcp(data):
    """Parse TCP header."""
    try:
        tcp_header = data[:20]
        fields = struct.unpack('!HHLLBBHHH', tcp_header)
        src_port   = fields[0]
        dst_port   = fields[1]
        offset     = (fields[4] >> 4) * 4
        flag_byte  = fields[5]

        flags = []
        if flag_byte & 0x02: flags.append('SYN')
        if flag_byte & 0x10: flags.append('ACK')
        if flag_byte & 0x01: flags.append('FIN')
        if flag_byte & 0x04: flags.append('RST')
        if flag_byte & 0x08: flags.append('PSH')

        payload = data[offset:]
        return {
            'src_port': src_port,
            'dst_port': dst_port,
            'flags': ' | '.join(flags) if flags else 'None',
            'payload': payload
        }
    except:
        return None


def parse_udp(data):
    """Parse UDP header."""
    try:
        fields = struct.unpack('!HHHH', data[:8])
        return {
            'src_port': fields[0],
            'dst_port': fields[1],
            'length':   fields[2],
            'payload':  data[8:]
        }
    except:
        return None


def parse_icmp(data):
    """Parse ICMP header."""
    try:
        fields = struct.unpack('!BBH', data[:4])
        icmp_type = fields[0]
        type_map = {
            0:  'Echo Reply',
            8:  'Echo Request',
            3:  'Destination Unreachable',
            11: 'Time Exceeded'
        }
        return {
            'type': icmp_type,
            'type_name': type_map.get(icmp_type, f'Type {icmp_type}'),
            'code': fields[1]
        }
    except:
        return None


def format_payload(data, limit=80):
    """Show payload as text or hex."""
    try:
        text = data.decode('utf-8', errors='strict').strip()
        text = ' '.join(text.split())
        return text[:limit] + ('...' if len(text) > limit else '')
    except:
        hex_str = data.hex()
        return hex_str[:limit] + ('...' if len(hex_str) > limit else '')


if __name__ == "__main__":
    main()