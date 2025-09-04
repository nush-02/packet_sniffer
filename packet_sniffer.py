import socket
import struct
import textwrap

TAB_1 = '\t  '
TAB_2 = '\t\t  '
TAB_3 = '\t\t\t  '
TAB_4 = '\t\t\t\t  '

DATA_TAB_1 = '\t '
DATA_TAB_2 = '\t\t '
DATA_TAB_3 = '\t\t\t '
DATA_TAB_4 = '\t\t\t\t '


HOST = socket.gethostbyname(socket.gethostname())

def main():
    conn = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    conn.bind((HOST,0))

    # Enable IP headers + promiscuous mode (Windows requirement)
    conn.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    SIO_RCVALL = 0x98000001
    conn.ioctl(SIO_RCVALL, 1)
    
    while True:
        raw_data, addr = conn.recvfrom(65536)
        version, header_length, ttl, proto, src, dest, data = ipv4_packet(raw_data)
        print("\nIPv4 Packet:")
        print(TAB_1 + "Version: {}, Header Length: {}, TTL: {}".format(version, header_length, ttl))
        print(TAB_1 + "Protocol: {}, Source: {}, Target: {}".format(proto, src, dest))

        # ICMP
        if proto == 1:
           icmp_type, code, checksum, data = icmp_packet(data)
           print(TAB_1 + 'ICMP Packet:')
           print(TAB_2 + 'Type: {}, Code: {}, Checksum: {}'.format(icmp_type, code, checksum))
           print(TAB_2 + 'Data:')
           print(format_multi_line(DATA_TAB_3, data))

        # TCP
        elif proto == 6:
            src_port, dest_port, sequence, ack, flag_urg, flag_ack, flag_psh, flag_rst, flag_syn, flag_fin, data = tcp_segment(data) 
            print(TAB_1 + 'TCP Segment:')
            print(TAB_2 + 'Source Port: {}, Destination Port: {}'.format(src_port, dest_port))
            print(TAB_2 + 'Sequence: {}, Acknowledgement: {}'.format(sequence, ack))
            print(TAB_2 + 'Flags:')
            print(TAB_3 + 'URG: {}, ACK: {}, PSH: {}, RST: {}, SYN: {}, FIN: {}'.format(flag_urg, flag_ack, flag_psh, flag_rst, flag_syn, flag_fin))
            print(TAB_2 + 'Data:')
            print(format_multi_line(DATA_TAB_3, data))

        # UDP
        elif proto == 17:
            src_port, dest_port, length, data = udp_segment(data)
            print(TAB_1 + 'UDP Segment:')
            print(TAB_2 + 'Source Port: {}, Destination Port: {}, Length: {}'.format(src_port, dest_port, length))
            print(TAB_2 + 'Data:')
            print(format_multi_line(DATA_TAB_3, data))
        
        # Other
        else:
            print(TAB_1 + 'Data:')
            print(format_multi_line(DATA_TAB_2, data))
    
    # else:
    #     print('Data:')
    #     print(format_multi_line(DATA_TAB_1, data))


# Unpack IPv4 frame
def ipv4_packet(data):
    version_header_length = data[0]
    version = version_header_length >> 4
    header_length = (version_header_length & 15) * 4
    ttl, proto,src, target = struct.unpack('! 8x B B 2x 4s 4s',data[:20]) # 6s = 6 characters, H = small unsigned int
    src = ipv4(src)
    target = ipv4(target)
    return version, header_length, ttl, proto, src, target, data[header_length:]

#Return properly formatted IPv4 address
def ipv4(addr):
    return '.'.join(map(str, addr))

# Unpack ICMP packet
def icmp_packet(data):
    icmp_type, code, checksum = struct.unpack('! B B H', data[:4])
    return icmp_type, code, checksum, data[4:]

# Unpack TCP packet
def tcp_segment(data):
    (src_port, dest_port, sequence, ack, offset_reserved_flags) = struct.unpack('! H H L L H', data[:14])
    offset = (offset_reserved_flags >> 12) * 4
    flag_urg = (offset_reserved_flags & 32) >> 5
    flag_ack = (offset_reserved_flags & 16) >> 4
    flag_psh = (offset_reserved_flags & 8) >> 3
    flag_rst = (offset_reserved_flags & 4) >> 2
    flag_syn = (offset_reserved_flags & 2) >> 1
    flag_fin = offset_reserved_flags & 1
    return src_port, dest_port, sequence, ack, flag_urg, flag_ack, flag_psh, flag_rst, flag_syn, flag_fin, data[offset:]

# Unpack udp packet
def udp_segment(data):
    src_port, dest_port, size = struct.unpack('! H H 2x H', data[:8])
    return src_port, dest_port, size, data[8:]

def format_multi_line(prefix, string, size=80):
    if isinstance(string, bytes):
        string = ''.join(r'\x{:02x}'.format(byte) for byte in string)
    else:
        string = str(string)
    
    width = size - len(prefix)
    lines = textwrap.wrap(string, width)

    return '\n'.join([prefix + line for line in lines])

main()