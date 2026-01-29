#!/usr/bin/env python3
import struct
import socket
import sys
import statistics
from collections import defaultdict, namedtuple

#data structures

Fragment = namedtuple("Fragment", ["timestamp", "offset_bytes"])

class Datagram:
    def __init__(self, token, ip_id, src_ip, dst_ip, protocol, ttl):
        self.token = token       
        self.ip_id = ip_id
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.protocol = protocol   # 17 or 1
        self.ttl = ttl             # TTL used by the source
        self.fragments = []   
        self.response_timestamp = None
        self.responder_ip = None   # router/destination
        self.response_type = None  # inter or dest

    def add_fragment(self, timestamp, offset_bytes):
        self.fragments.append(Fragment(timestamp, offset_bytes))

    def add_response(self, timestamp, responder_ip, response_type):
        if self.response_timestamp is None:
            self.response_timestamp = timestamp
            self.responder_ip = responder_ip
            self.response_type = response_type

    def rtts(self):
        if self.response_timestamp is None:
            return []
        return [self.response_timestamp - fragment.timestamp for fragment in self.fragments]


#pcap helper

def parse_pcap_packets(filename):
    #Yield (timestamp, raw_packet_bytes) for each packet 
    with open(filename, "rb") as file:
        global_header = file.read(24)
        if len(global_header) < 24:
            raise ValueError("File too short for pcap global header")

        magic_number = struct.unpack("<I", global_header[:4])[0]

        if magic_number in (0xa1b2c3d4, 0xd4c3b2a1):
            timestamp_divisor = 1_000_000.0
        elif magic_number in (0xa1b23c4d, 0x4d3cb2a1):
            timestamp_divisor = 1_000_000_000.0
        else:
            raise ValueError(f"Unsupported pcap magic {magic_number:08x}")

        packet_header_format = "<IIII"

        while True:
            packet_header = file.read(16)
            if len(packet_header) < 16:
                break

            timestamp_seconds, timestamp_fraction, included_length, original_length = struct.unpack(packet_header_format, packet_header)
            packet_data = file.read(included_length)
            if len(packet_data) < included_length:
                break

            timestamp = timestamp_seconds + timestamp_fraction / timestamp_divisor
            yield timestamp, packet_data

#helpers

def find_ipv4_offset(packet: bytes):
    # Ethernet II (+ VLAN)
    if len(packet) >= 14:
        ether_type = struct.unpack("!H", packet[12:14])[0]
        offset = 14

        while ether_type in (0x8100, 0x88A8) and len(packet) >= offset + 4:
            ether_type = struct.unpack("!H", packet[offset + 2:offset + 4])[0]
            offset += 4

        if ether_type == 0x0800 and len(packet) >= offset + 20:
            return offset

    # Linux SLL
    if len(packet) >= 16:
        sll_protocol = struct.unpack("!H", packet[14:16])[0]
        if sll_protocol == 0x0800 and len(packet) >= 16 + 20:
            return 16

    # Raw IP
    if len(packet) >= 20 and (packet[0] >> 4) == 4:
        return 0

    return None


def parse_ipv4_header(data, offset=0):
    if len(data) - offset < 20:
        return None

    first_byte = data[offset]
    version = first_byte >> 4
    internet_header_length = first_byte & 0x0F
    if version != 4 or internet_header_length < 5:
        return None

    ip_header_length_bytes = internet_header_length * 4
    if len(data) - offset < ip_header_length_bytes:
        return None

    total_length = struct.unpack("!H", data[offset+2:offset+4])[0]
    identification = struct.unpack("!H", data[offset+4:offset+6])[0]
    flags_fragment = struct.unpack("!H", data[offset+6:offset+8])[0]
    flags = flags_fragment >> 13
    fragment_offset_units = flags_fragment & 0x1FFF
    ttl = data[offset+8]
    protocol = data[offset+9]
    src_ip = socket.inet_ntoa(data[offset+12:offset+16])
    dst_ip = socket.inet_ntoa(data[offset+16:offset+20])

    return {
        "ihl_bytes": ip_header_length_bytes,
        "total_length": total_length,
        "identification": identification,
        "flags": flags,
        "frag_offset": fragment_offset_units,  # in units of 8 bytes
        "ttl": ttl,
        "protocol": protocol,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
    }


def parse_udp_header(data, offset):
    if len(data) - offset < 8:
        return None
    src_port, dst_port, length, checksum = struct.unpack("!HHHH", data[offset:offset+8])
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "length": length,
        "checksum": checksum,
    }


def parse_icmp_header(data, offset):
    if len(data) - offset < 8:
        return None
    icmp_type, icmp_code, checksum, rest = struct.unpack("!BBHI", data[offset:offset+8])
    return {
        "type": icmp_type,
        "code": icmp_code,
        "checksum": checksum,
        "rest": rest,
    }


def parse_icmp_echo_id_seq(data, offset):
    if len(data) - offset < 8:
        return None
    _, _, _, icmp_identifier, icmp_sequence = struct.unpack("!BBHHH", data[offset:offset+8])
    return icmp_identifier, icmp_sequence

#traceroute analysis

def analyze_trace(filename):
    datagrams = {}
    ip_id_to_datagrams = defaultdict(list)
    protocol_values = set()

    source_ip = None
    dest_ip = None

    # Fragment groups
    fragment_groups = defaultdict(set)

    #R2
    probe_counts_by_ttl = defaultdict(int)
    
    for timestamp, raw_packet in parse_pcap_packets(filename):
        ip_offset = find_ipv4_offset(raw_packet)
        if ip_offset is None:
            continue

        ip_header = parse_ipv4_header(raw_packet, ip_offset)
        if ip_header is None:
            continue

        protocol_values.add(ip_header["protocol"])

        fragment_offset_units = ip_header["frag_offset"]
        offset_bytes = fragment_offset_units * 8
        more_fragments_flag = ip_header["flags"] & 0x1

        if more_fragments_flag == 1 or offset_bytes > 0:
            fragment_key = (
                ip_header["src_ip"],
                ip_header["dst_ip"],
                ip_header["protocol"],
                ip_header["identification"],
            )
            fragment_groups[fragment_key].add(offset_bytes)

        if source_ip is None and ip_header["protocol"] in (1, 17):
            source_ip = ip_header["src_ip"]
            dest_ip = ip_header["dst_ip"]

        if source_ip is None:
            continue

        ip_protocol = ip_header["protocol"]
        ip_source = ip_header["src_ip"]
        ip_destination = ip_header["dst_ip"]

        ip_payload_offset = ip_offset + ip_header["ihl_bytes"]

        # probe packets
        if ip_source == source_ip:
            if ip_protocol == 17:  # UDP probes
                udp_header = parse_udp_header(raw_packet, ip_payload_offset) if fragment_offset_units == 0 else None

                if fragment_offset_units == 0 and udp_header:
                    src_port = udp_header["src_port"]
                    token = ("UDP", src_port)
                    if token not in datagrams:
                        datagram = Datagram(token, ip_header["identification"], ip_source, ip_destination,
                                      ip_protocol, ip_header["ttl"])
                        datagrams[token] = datagram
                        ip_id_to_datagrams[ip_header["identification"]].append(datagram)
                    datagrams[token].add_fragment(timestamp, offset_bytes)
                    #R2
                    probe_counts_by_ttl[ip_header["ttl"]] += 1
                else:
                    # non-first fragment of UDP probe
                    for datagram in ip_id_to_datagrams[ip_header["identification"]]:
                        if datagram.protocol == 17:
                            datagram.add_fragment(timestamp, offset_bytes)
                            break

            elif ip_protocol == 1:  # ICMP Echo probes
                if fragment_offset_units == 0:
                    icmp_header = parse_icmp_header(raw_packet, ip_payload_offset)
                    if icmp_header and icmp_header["type"] == 8:
                        icmp_identifier, icmp_sequence = parse_icmp_echo_id_seq(raw_packet, ip_payload_offset)
                        token = ("ICMP", icmp_identifier, icmp_sequence)
                        if token not in datagrams:
                            datagram = Datagram(token, ip_header["identification"], ip_source, ip_destination,
                                          ip_protocol, ip_header["ttl"])
                            datagrams[token] = datagram
                            ip_id_to_datagrams[ip_header["identification"]].append(datagram)
                        datagrams[token].add_fragment(timestamp, offset_bytes)
                        #R2
                        probe_counts_by_ttl[ip_header["ttl"]] += 1
                else:
                    for datagram in ip_id_to_datagrams[ip_header["identification"]]:
                        if datagram.protocol == 1:
                            datagram.add_fragment(timestamp, offset_bytes)
                            break

        # in ICMP responses
        elif ip_destination == source_ip and ip_protocol == 1:
            icmp_header = parse_icmp_header(raw_packet, ip_payload_offset)
            if icmp_header is None:
                continue

            icmp_type = icmp_header["type"]

            # TTL Exceede
            if icmp_type == 11:
                inner_start = ip_payload_offset + 8
                inner_ip_header = parse_ipv4_header(raw_packet, inner_start)
                if inner_ip_header is None:
                    continue

                inner_protocol = inner_ip_header["protocol"]
                inner_ip_payload_offset = inner_start + inner_ip_header["ihl_bytes"]

                if inner_protocol == 17:
                    udp_header = parse_udp_header(raw_packet, inner_ip_payload_offset)
                    if udp_header is None:
                        continue
                    src_port = udp_header["src_port"]
                    token = ("UDP", src_port)
                elif inner_protocol == 1:
                    echo = parse_icmp_echo_id_seq(raw_packet, inner_ip_payload_offset)
                    if echo is None:
                        continue
                    icmp_identifier, icmp_sequence = echo
                    token = ("ICMP", icmp_identifier, icmp_sequence)
                else:
                    continue

                datagram = datagrams.get(token)
                if datagram:
                    datagram.add_response(timestamp, ip_source, "INTERMEDIATE")

            # Destination unreachable
            elif icmp_type == 3:
                inner_start = ip_payload_offset + 8
                inner_ip_header = parse_ipv4_header(raw_packet, inner_start)
                if inner_ip_header is None or inner_ip_header["protocol"] != 17:
                    continue
                inner_ip_payload_offset = inner_start + inner_ip_header["ihl_bytes"]
                udp_header = parse_udp_header(raw_packet, inner_ip_payload_offset)
                if udp_header is None:
                    continue
                src_port = udp_header["src_port"]
                token = ("UDP", src_port)
                datagram = datagrams.get(token)
                if datagram:
                    datagram.add_response(timestamp, ip_source, "DEST")

            # Echo reply
            elif icmp_type == 0:
                echo = parse_icmp_echo_id_seq(raw_packet, ip_payload_offset)
                if echo is None:
                    continue
                icmp_identifier, icmp_sequence = echo
                token = ("ICMP", icmp_identifier, icmp_sequence)
                datagram = datagrams.get(token)
                if datagram:
                    datagram.add_response(timestamp, ip_source, "DEST")

    # Router order

    if source_ip is None or dest_ip is None:
        print("Could not detect traceroute source/destination in the trace.")
        return

    intermediate_routers = {}
    for datagram in datagrams.values():
        if datagram.response_type == "INTERMEDIATE":
            hop = datagram.ttl
            router_ip = datagram.responder_ip
            if router_ip not in intermediate_routers or hop < intermediate_routers[router_ip]:
                intermediate_routers[router_ip] = hop

    ordered_routers = sorted(intermediate_routers.items(), key=lambda x: x[1])

    proto_name_map = {
        1: "ICMP",
        6: "TCP",
        17: "UDP",
    }

    # Fragmentation

    fragment_results = []
    for (src_ip, dst_ip, protocol, identification), offsets in fragment_groups.items():
        if src_ip != source_ip:
            continue
        if not offsets:
            continue
        unique_offsets = sorted(offsets)
        fragment_results.append((identification, len(unique_offsets), max(unique_offsets)))

    # RTT stats

    router_rtts = defaultdict(list)
    dest_rtts = []

    for datagram in datagrams.values():
        rtts = datagram.rtts()
        if not rtts:
            continue
        if datagram.response_type == "INTERMEDIATE":
            router_rtts[datagram.responder_ip].extend(rtts)
        elif datagram.response_type == "DEST" and datagram.responder_ip == dest_ip:
            dest_rtts.extend(rtts)

    # print

    print(f"The IP address of the source node: {source_ip}")
    print(f"The IP address of ultimate destination node: {dest_ip}")
    print("The IP addresses of the intermediate destination nodes:")

    for index, (router_ip, hop) in enumerate(ordered_routers, start=1):
        print(f"router {index}: {router_ip}, (hop = {hop})")

    print()
    print("The values in the protocol field of IP headers:")
    for protocol_value in sorted(protocol_values):
        print(f"{protocol_value}: {proto_name_map.get(protocol_value, 'Unknown')}")
    print()

    # Fragmentation print

    if fragment_results:
        for identification, fragment_count, last_offset in sorted(fragment_results):
            print(f"The number of fragments created from the original datagram {identification} is: {fragment_count}")
            print()
            print(f"The offset of the last fragment is: {last_offset}")
            print()
    else:
        print("The number of fragments created from the original datagram is: 0")
        print("The offset of the last fragment is: 0")
        print()


    # Probes per TTL (for R2)
    print("Number of probes per TTL:")
    for ttl in sorted(probe_counts_by_ttl):
        print(f"TTL {ttl}: {probe_counts_by_ttl[ttl]} probes")
    print()


    # RTTprin
    def format_milliseconds(seconds_value): return round(seconds_value * 1000)

    for router_ip, hop in ordered_routers:
        rtts = router_rtts.get(router_ip, [])
        if rtts:
            average_rtt = format_milliseconds(statistics.mean(rtts))
            standard_deviation = format_milliseconds(statistics.stdev(rtts)) if len(rtts) > 1 else 0
            print(f"The avg RTT between {source_ip} and {router_ip} is: {average_rtt} ms, the s.d. is: {standard_deviation} ms")

    if dest_rtts:
        average_rtt = format_milliseconds(statistics.mean(dest_rtts))
        standard_deviation = format_milliseconds(statistics.stdev(dest_rtts)) if len(dest_rtts) > 1 else 0
        print(f"The avg RTT between {source_ip} and {dest_ip} is: {average_rtt} ms, the s.d. is: {standard_deviation} ms")



#main method
def main():
    if len(sys.argv) != 2:
        print("Usage: python3 p3.py trace.pcap")
        sys.exit(1)
    filename = sys.argv[1]
    analyze_trace(filename)


if __name__ == "__main__":
    main()