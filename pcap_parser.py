#!/usr/bin/env python3
"""
pcap_parser.py
Usage:
  python3 pcap_parser.py -r all_traffic.pcap -o output_dir

Outputs:
  output_dir/urls.csv
  output_dir/dns.csv
  output_dir/top_talkers.csv
  output_dir/protocol_counts.csv
"""
import argparse
import os
from collections import Counter, defaultdict
import pyshark
import csv

def parse_pcap(pcap_file, out_dir, display_limit=None):
    os.makedirs(out_dir, exist_ok=True)

    urls_path = os.path.join(out_dir, "urls.csv")
    dns_path = os.path.join(out_dir, "dns.csv")
    top_talkers_path = os.path.join(out_dir, "top_talkers.csv")
    proto_counts_path = os.path.join(out_dir, "protocol_counts.csv")

    pkt_count = 0
    proto_counter = Counter()
    ip_pkt_counter = Counter()
    ip_byte_counter = Counter()
    # For HTTP URLs
    url_rows = []
    # For DNS queries
    dns_rows = []

    cap = pyshark.FileCapture(pcap_file, keep_packets=False)

    print(f"[+] Parsing {pcap_file} ... (this can take a while)")

    try:
        for pkt in cap:
            pkt_count += 1
            # limit (optional)
            if display_limit and pkt_count > display_limit:
                break

            # protocol counting (use highest_layer if present)
            proto = getattr(pkt, "highest_layer", None) or "UNKNOWN"
            proto_counter[proto] += 1

            # IP layer info
            src = None
            dst = None
            length = 0
            if hasattr(pkt, 'ip'):
                src = pkt.ip.src
                dst = pkt.ip.dst
                # packet length: try frame.len or ip.len
                if hasattr(pkt, 'frame_info') and hasattr(pkt.frame_info, 'len'):
                    try:
                        length = int(pkt.frame_info.len)
                    except:
                        length = 0
                elif hasattr(pkt.ip, 'len'):
                    try:
                        length = int(pkt.ip.len)
                    except:
                        length = 0
            elif hasattr(pkt, 'ipv6'):
                src = pkt.ipv6.src
                dst = pkt.ipv6.dst
                if hasattr(pkt, 'frame_info') and hasattr(pkt.frame_info, 'len'):
                    try:
                        length = int(pkt.frame_info.len)
                    except:
                        length = 0

            if src:
                ip_pkt_counter[src] += 1
                ip_byte_counter[src] += length
            if dst:
                ip_pkt_counter[dst] += 0  # ensure key exists

            # HTTP: collect host + uri for http.request
            if 'HTTP' in pkt:
                try:
                    if hasattr(pkt.http, 'request_method') and pkt.http.request_method:
                        host = getattr(pkt.http, 'host', '')
                        uri = getattr(pkt.http, 'request_uri', '')
                        time = pkt.sniff_time.isoformat()
                        url_rows.append((time, src or "", dst or "", host or "", uri or ""))
                except Exception:
                    pass

            # DNS: collect queries and answers
            if 'DNS' in pkt:
                try:
                    # multiple queries possible; iterate
                    qname = getattr(pkt.dns, 'qry_name', None)
                    qtype = getattr(pkt.dns, 'qry_type', '')
                    # answers (may be multiple)
                    answers = []
                    # pkt.dns contains fields like a, a1, etc. Use response field where available
                    if hasattr(pkt.dns, 'a'):
                        answers.append(pkt.dns.a)
                    # also look for "dns.a" attributes in layer
                    # pyshark gives arrays via get_multiple_layers sometimes; to be robust, search all fields
                    for f in pkt.dns.field_names:
                        if f.startswith('a') and getattr(pkt.dns, f, None):
                            answers.append(getattr(pkt.dns, f))
                    time = pkt.sniff_time.isoformat()
                    dns_rows.append((time, src or "", dst or "", qname or "", qtype or "", "|".join(answers)))
                except Exception:
                    pass

    finally:
        cap.close()

    # Write CSVs
    with open(urls_path, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(["timestamp","src_ip","dst_ip","http_host","http_uri"])
        w.writerows(url_rows)

    with open(dns_path, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(["timestamp","src_ip","dst_ip","query_name","query_type","answer_ips"])
        w.writerows(dns_rows)

    # Top talkers: sort by packet_count and byte_count
    top_by_pkts = sorted(ip_pkt_counter.items(), key=lambda x: x[1], reverse=True)
    top_by_bytes = sorted(ip_byte_counter.items(), key=lambda x: x[1], reverse=True)
    # Write a combined file with both metrics
    with open(top_talkers_path, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(["ip","packet_count","byte_count"])
        # unify keys
        keys = set([k for k,_ in top_by_pkts]) | set([k for k,_ in top_by_bytes])
        for ip in sorted(keys, key=lambda k: ip_pkt_counter[k], reverse=True):
            w.writerow([ip, ip_pkt_counter.get(ip,0), ip_byte_counter.get(ip,0)])

    with open(proto_counts_path, 'w', newline='') as f:
        w = csv.writer(f)
        w.writerow(["protocol","packet_count"])
        for proto, cnt in proto_counter.most_common():
            w.writerow([proto, cnt])

    print("[+] Done. Outputs in:", out_dir)
    print(f"  - URLs: {urls_path}")
    print(f"  - DNS: {dns_path}")
    print(f"  - Top talkers: {top_talkers_path}")
    print(f"  - Protocol counts: {proto_counts_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Parse pcap for URLs, DNS, top talkers, protocol counts")
    parser.add_argument('-r','--read', required=True, help="PCAP file to parse")
    parser.add_argument('-o','--outdir', default="pcap_outputs", help="Output directory")
    parser.add_argument('-n','--limit', type=int, default=None, help="Optional limit number of packets to parse (for testing)")
    args = parser.parse_args()
    parse_pcap(args.read, args.outdir, display_limit=args.limit)
