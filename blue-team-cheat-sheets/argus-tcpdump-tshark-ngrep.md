# argus tcpdump tshark ngrep

{% hint style="info" %}
Source: _Hands-on Network Forensics Workshop Cheat Sheet_, Swedish Armed Forces (SWE.MIL.CERT), 27th Annual FIRST Conference, Berlin, 14-19 June 2015.
{% endhint %}

A one-page command reference for flow analysis (Argus), packet capture (tcpdump), session reconstruction (tcpflow), protocol analysis (tshark) and payload searching (ngrep).

## Argus

### ra

```
ra [options] [-- filter-expression]
```

| Option                      | Meaning                                                                                                                                          |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `-n`                        | Suppress port number to service conversion                                                                                                       |
| `-r [- \| <file file ...>]` | Read data from the files in the order given on the command line. `-` denotes stdin (default)                                                     |
| `-R <dir dir ...>`          | Recursively descend the directories and process all regular files found                                                                          |
| `-w <file>`                 | Append matching data to file, in Argus file format. An output file of `-` writes the records to stdout, so you can chain `ra*` commands together |

### racluster

```
racluster [-m aggregation-objects] [options] [-- filter-expression]
```

Supported aggregation objects:

| Object         | Meaning                                         |
| -------------- | ----------------------------------------------- |
| `saddr/[l\|m]` | Source IP addr/\[cidr len \| m.a.s.k]           |
| `daddr/[l\|m]` | Destination IP addr/\[cidr len \| m.a.s.k]      |
| `proto`        | Transaction protocol                            |
| `sport`        | Source port number. Implies use of `proto`      |
| `dport`        | Destination port number. Implies use of `proto` |

### rasort

```
rasort [-m sort-fields] [options] [-- filter-expression]
```

Supported sort fields:

| Field          | Meaning                                             |
| -------------- | --------------------------------------------------- |
| `stime`        | Record start time (default)                         |
| `dur`          | Record total duration                               |
| `saddr[/cidr]` | Source IP address, with optional CIDR for IPv4      |
| `daddr[/cidr]` | Destination IP address, with optional CIDR for IPv4 |
| `sport`        | Source port number                                  |
| `dport`        | Destination port number                             |
| `bytes`        | Total transaction bytes                             |
| `sbytes`       | src -> dst transaction bytes                        |
| `dbytes`       | dst -> src transaction bytes                        |
| `pkts`         | Total transaction packet count                      |
| `spkts`        | src -> dst packet count                             |
| `dpkts`        | dst -> src packet count                             |

### rafilteraddr

```
rafilteraddr [-f address.file] [-v] [options] [-- filter-expression]
```

| Option | Meaning                                                                |
| ------ | ---------------------------------------------------------------------- |
| `-v`   | Invert the logic and print flows that don't match any of the addresses |

### Argus examples

List all flows to or from the class C network 217.195.49.0/24 in chronological order (by start time):

```bash
racluster -R * -w - -- net 217.195.49.0/24 | rasort -m stime -n
```

List all flows to or from 192.168.0.53 where the remote IP is not in `ip_whitelist.txt`, sorted by bytes sent from the server:

```bash
rafilteraddr -R * -v -f /usr/local/etc/ip_whitelist.txt -w - -- host 192.168.0.53 | racluster -w - | rasort -m dbytes -n
```

## tcpdump

```
tcpdump [ -n ] [ -c count ] [ -i interface ] [ -r file ] [ -w file ] [ filter-expression ]
```

| Option | Meaning                                                               |
| ------ | --------------------------------------------------------------------- |
| `-c`   | Exit after receiving count packets                                    |
| `-i`   | Sniff packets from interface                                          |
| `-n`   | Don't convert addresses (host addresses, port numbers, etc.) to names |
| `-r`   | Read packets from file                                                |
| `-w`   | Write the raw packets to file rather than parsing and printing them   |

### tcpdump examples

```bash
# Sniff and print DNS packets to stdout
tcpdump -i eth0 -n port 53

# Capture 100 packets from eth0 to sniffed.pcap
tcpdump -i eth0 -c 100 -w sniffed.pcap

# Filter a PCAP so it only contains traffic to/from 217.195.49.146
tcpdump -r snort.log.1426118407 -w /var/tmp/217.195.49.146.pcap host 217.195.49.146
```

## tcpflow

```
tcpflow [-BcC] [-AH] [-b max_bytes] [-i iface] [-r file1.pcap] [expression]
```

| Option | Meaning                                                                    |
| ------ | -------------------------------------------------------------------------- |
| `-B`   | Force binary output even when printing to console with `-C` or `-c`        |
| `-b`   | Capture no more than max\_bytes bytes per flow                             |
| `-c`   | Console print (stdout), without storing any captured data to files         |
| `-C`   | Console print without the packet source and destination details            |
| `-AH`  | Perform HTTP post-processing ("after" processing) to extract HTTP payloads |
| `-i`   | Capture packets from the network interface named iface                     |
| `-r`   | Read from PCAP file                                                        |

### tcpflow example

```bash
# Extract the contents of POP3 sessions (TCP 110)
tcpflow -r emails.pcap port 110
```

## tshark

```
tshark [ -c <packet count> ] [ -e <field> ] [ -n ] [ -q ] [ -r <infile> ]
       [ -R <read (display) filter> ] [ -T fields ] [ -w <outfile>|- ] [ -x ]
       [ -z <statistics> ]
```

| Option                       | Meaning                                                                                                      |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `-c <packet count>`          | Set the maximum number of packets to read                                                                    |
| `-e <field>`                 | Add a field to the list of fields to display if `-T fields` is selected                                      |
| `-n`                         | Disable network object name resolution (hostnames, TCP and UDP port names)                                   |
| `-q`                         | Don't print packet information. Useful with `-z` when you only want the statistics                           |
| `-r <infile>`                | Read packet data from infile                                                                                 |
| `-R <read (display) filter>` | Apply the specified filter                                                                                   |
| `-T fields`                  | Set the output format. Prints the values of fields specified with `-e`                                       |
| `-w <outfile> \| -`          | Write raw packet data to outfile, or to stdout if outfile is `-`                                             |
| `-x`                         | Print a hex and ASCII dump of the packet data after the summary or details                                   |
| `-z <statistics>`            | Collect statistics and display them after reading the capture file. Use `-q` if you only want the statistics |

{% hint style="warning" %}
In current Wireshark releases, single-pass display filters use `-Y`. The `-R` option is now a read filter for two-pass analysis and needs `-2`.
{% endhint %}

### tshark examples

```bash
# Print client IP and HTTP URI for all HTTP requests containing "index.html"
tshark -r dump.pcap -R "http.request.uri contains index.html" -T fields -e ip.src -e http.request.uri

# Generate a HOSTS file (like /etc/hosts) from DNS lookups in a PCAP file
tshark -r dump.pcap -q -z hosts > hosts.txt

# Print Protocol Hierarchy Statistics (PHS) for all traffic in dump.pcap
tshark -r dump.pcap -q -z io,phs
```

## ngrep

```
ngrep <-iqvx> <-IO pcap_dump> <-n num> <match expression> <bpf filter>
```

| Option           | Meaning                                                               |
| ---------------- | --------------------------------------------------------------------- |
| `-i`             | Ignore case for the regex expression                                  |
| `-q`             | Be quiet: only output packet headers and their payloads (if relevant) |
| `-v`             | Invert the match: only display packets that don't match               |
| `-x`             | Dump packet contents as hexadecimal as well as ASCII                  |
| `-I pcap_dump`   | Input pcap file into ngrep                                            |
| `-O pcap_dump`   | Output matched packets to a pcap file                                 |
| `-n num`         | Match only num packets total, then exit                               |
| match expression | An extended regular expression                                        |
| bpf filter       | A filter that specifies which packets will be dumped                  |

### ngrep examples

```bash
# Search a PCAP file for packets containing the email address "user@internet.se"
ngrep -I dump.pcap -q user@internet.se

# Search for DNS requests (to port 53) for "pwned.se"
ngrep -I snort.log.1428364808 -q -i pwned.se dst port 53
```

## Workshop lab environment

<details>

<summary>Security Onion lab setup used in the original workshop</summary>

Unzip the VirtualBox machine from `Hands-on_Network_Forensics.zip` to your local drive, start VirtualBox and run the Security Onion VM.

| Service           | URL                       | Credentials                 |
| ----------------- | ------------------------- | --------------------------- |
| Security Onion VM |                           | user / password             |
| ELSA              | https://127.0.0.1/elsa/   | user / password             |
| Squert            | https://127.0.0.1/squert/ | user / password             |
| Snorby            | https://127.0.0.1:444/    | user@internet.se / password |
| Xplico            | https://127.0.0.1:9876/   | xplico / xplico             |

| Data             | Path                                             |
| ---------------- | ------------------------------------------------ |
| PCAP files       | `/nsm/sensor_data/securityonion_eth1/dailylogs/` |
| Argus files      | `/nsm/sensor_data/securityonion_eth1/argus/`     |
| Bro-IDS logs     | `/nsm/bro/logs/`                                 |
| ip\_whitelist.py | `/usr/local/bin/ip_whitelist.py`                 |

Lab network:

```
                         [INTERNET]
                             |
                      Default Gateway
                        192.168.0.1
                             |
                           [TAP] ---> Security Onion
                             |
   +-------------------+-----+-------------+----------------+
   |                   |                   |                |
Hommer-xubuntu   PASSWORD-NED-XP      www.pwned.se      Krustys-PC
192.168.0.51     192.168.0.53         192.168.0.2       192.168.0.54
```

</details>
