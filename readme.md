# Overview

This repository implements an ARP-based Man-in-the-Middle (MitM) and selective DNS spoofing using Scapy. It includes:
-   `arp_spoof.py` --- bidirectional ARP poisoning tool (MitM).
-   `DNS-Spoofer/dns_spoof.py` + `DNS-Spoofer/config.json` --- selective DNS spoofer (blacklist/whitelist).
-   `Web/simple_http_server.py` --- single-file HTTP server with combined + JSONL logging.
-   `pcap_parser.py` --- parse PCAPs into CSVs: `urls.csv`, `dns.csv`, `protocol_counts.csv`, `top_talkers.csv`.
-   `pcap_files/`, `evidence/`, `CSV_Results/` --- example captures, screenshots and outputs.

# Repository layout
    Assignment2/
    ├─ arp_spoof.py
    ├─ DNS-Spoofer/
    │  ├─ dns_spoof.py
    │  └─ config.json
    ├─ Web/
    │  ├─ simple_http_server.py
    │  ├─ honey.html
    │  └─ badhoney.html
    ├─ pcap_parser.py
    ├─ pcap_files/
    ├─ CSV_Results/
    ├─ evidence/
    ├─ report.pdf
    └─ requirements.txt

# Installation
``` {.bash language="bash"}
# create venv and install
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# system dependency for pcap parsing (pyshark)
sudo apt-get update
sudo apt-get install -y tshark
```

# Quick usage
## 0. Prepare environment
-   Set up network interfaces: attacker, victim, server (e.g., using VirtualBox host-only adapters).
-   Configure IPs and routing so attacker can see traffic between victim and server.
-   Adjust `config.json` in `DNS-Spoofer/` with target domains and IPs.
-   Victim should use web server's DNS/web server (e.g., via DHCP or manual config).
-   Ensure `iptables` is functional on attacker machine.
## 1. Start the fake web server (attacker)

Serve the file you want the victim to see (e.g., `badhoney.html`).

``` {.bash language="bash"}
cd Web
sudo python3 simple_http_server.py --file badhoney.html
```

## 2. Enable ARP MitM (attacker)

Place attacker between victim (victim's ip) and server (server's ip).

``` {.bash language="bash"}
sudo python3 arp_spoof.py -t {victim_ip} -g {server_ip} -i eth0 -v
# keep running in foreground (restores ARP on exit)
```

## 3. Run DNS spoofer (attacker)

By default the spoofer adds iptables DNAT rules for DNS on the interface.

``` {.bash language="bash"}
cd DNS-Spoofer
sudo python3 dns_spoof.py -i eth0 -c config.json -v
# use --no-iptables to skip automatic iptables changes
```
## 4. Capture traffic (attacker)

Collect evidence for deliverables.

``` {.bash language="bash"}
sudo tcpdump -i eth0 -w pcap_files/all_traffic.pcap
```

## 5. Parse PCAPs

Produce CSV outputs for analysis.

``` {.bash language="bash"}
python3 pcap_parser.py -r pcap_files/all_traffic.pcap -o CSV_Results
```

# DNS-Spoofer: config.json details

Example:

    {
      "mode": "blacklist",
      "domains": ["lilian-hive.com","www.lilian-hive.com"],
      "attacker_ip": "{attacker_ip}",
      "upstream_dns": "{server_ip}",
      "forward_non_target": false,
      "log_file": "dns_spoof.log"
    }

-   `mode`: `blacklist` = spoof only listed domains (and subdomains).
-   `whitelist` = spoof everything except listed.
-   `domains`: target list (normalized by script).
-   `attacker_ip`: IP returned in forged A records (defaults used by script).
-   `upstream_dns`: used only when `forward_non_target=true` to relay real answers.
-   `forward_non_target`: if true, non-target queries are forwarded and responses relayed.
-   `log_file`: spoofer runtime log.


# Troubleshooting

-   Run all scripts as `root` (sudo) because raw sockets and iptables changes are required.
-   If the lab has no Internet, set `upstream_dns` to a reachable internal resolver or keep `forward_non_target=false`.
-   Flush the victim DNS/browser cache between trials (systemd-resolved flush-caches or browser restart).
-   Verify interface names: use `ip link` and replace `eth0` if necessary.
-   If pyshark fails, ensure `tshark` is installed and accessible.

# Cleanup

Stop scripts (they attempt cleanup on SIGINT). If iptables rules remain:

``` {.bash language="bash"}
# reverse rules added by spoofer (example)
sudo iptables -t nat -D PREROUTING -i eth0 -p udp --dport 53 -j DNAT --to-destination {attacker_ip}
sudo iptables -t nat -D PREROUTING -i eth0 -p tcp --dport 53 -j DNAT --to-destination {attacker_ip}
```