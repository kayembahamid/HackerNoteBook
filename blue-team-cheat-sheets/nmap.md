# nmap

{% hint style="info" %}
Sources: _Professor Messer's Quick Reference Guide to Nmap_ (SNC-201, © 2007 Professor Messer, LLC, [professormesser.com](http://www.professormesser.com/)); _Nmap Cheat Sheet v1.0 Pocket Reference Guide_, SANS Institute.
{% endhint %}

{% hint style="warning" %}
The Professor Messer guide dates from 2007. A few options have since been renamed or removed in current Nmap: `-sP` is now `-sn`, `-P0`/`-PN`/`-PD` are now `-Pn`, `-sR` and `--interactive` were removed, and `-sV` now covers RPC detection.
{% endhint %}

## Base syntax

```bash
nmap [ScanType] [Options] {targets}
```

## Target specification

| Format                      | Example               |
| --------------------------- | --------------------- |
| IPv4 address                | `192.168.1.1`         |
| IPv6 address                | `AABB:CCDD::FF%eth0`  |
| Host name                   | `www.target.tgt`      |
| IP address range            | `192.168.0-255.0-255` |
| CIDR block                  | `192.168.0.0/16`      |
| List of targets from a file | `-iL <filename>`      |

## Scan option summary

| Scan name              | Command | Requires privileged access | Identifies TCP ports | Identifies UDP ports |
| ---------------------- | ------- | -------------------------- | -------------------- | -------------------- |
| TCP SYN Scan           | `-sS`   | Yes                        | Yes                  | No                   |
| TCP connect() Scan     | `-sT`   | No                         | Yes                  | No                   |
| FIN Stealth Scan       | `-sF`   | Yes                        | Yes                  | No                   |
| Xmas Tree Stealth Scan | `-sX`   | Yes                        | Yes                  | No                   |
| Null Stealth Scan      | `-sN`   | Yes                        | Yes                  | No                   |
| Ping Scan              | `-sP`   | No                         | No                   | No                   |
| Version Detection      | `-sV`   | No                         | No                   | No                   |
| UDP Scan               | `-sU`   | Yes                        | No                   | Yes                  |
| IP Protocol Scan       | `-sO`   | Yes                        | No                   | No                   |
| ACK Scan               | `-sA`   | Yes                        | Yes                  | No                   |
| Window Scan            | `-sW`   | Yes                        | Yes                  | No                   |
| RPC Scan               | `-sR`   | No                         | No                   | No                   |
| List Scan              | `-sL`   | No                         | No                   | No                   |
| Idlescan               | `-sI`   | Yes                        | Yes                  | No                   |
| FTP Bounce Attack      | `-b`    | No                         | Yes                  | No                   |

## Identifying open ports with Nmap

What each scan sends to an **open** port:

| Scan                      | Exchange                                                                                                                            |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| TCP SYN (`-sS`)           | SYN + port X -> SYN/ACK <- RST ->                                                                                                   |
| TCP connect() (`-sT`)     | SYN + port X -> SYN/ACK <- ACK -> RST -> (full handshake)                                                                           |
| TCP FIN (`-sF`)           | FIN + port X -> (no response)                                                                                                       |
| TCP Xmas tree (`-sX`)     | FIN, URG, PUSH + port X -> (no response)                                                                                            |
| TCP Null (`-sN`)          | 00000000 (no flags) + port X -> (no response)                                                                                       |
| TCP Ping (`-sP`)          | ICMP Echo Request -> ICMP Echo Reply <-                                                                                             |
| Version detection (`-sV`) | Identifies open ports with a TCP SYN scan, then queries the port with a customised signature (for example HTTP GET -> HTTP data <-) |
| UDP (`-sU`)               | UDP + port X -> UDP + port X data <-                                                                                                |
| IP protocol (`-sO`)       | IP protocol 0xXX ->                                                                                                                 |
| TCP ACK (`-sA`)           | TCP ACK + port X -> RST <-                                                                                                          |
| TCP Window (`-sW`)        | TCP ACK + port X -> RST + WIN (non-zero) <-                                                                                         |

### Idlescan (`-sI <zombie host:[probeport]>`)

1. Nmap sends a SYN/ACK to the zombie workstation to induce a RST in return. This RST frame contains the initial IPID that Nmap remembers for later.
2. Nmap sends a SYN frame to the destination address, but spoofs the IP address so the SYN appears to come from the zombie workstation.
3. Nmap repeats the original SYN/ACK probe of the zombie. If the IPID has incremented, the port that was spoofed in the original SYN frame is open on the destination device.

### FTP bounce attack (`-b <ftp_relay_host>`)

* A **closed** port results in the FTP server telling the source that it can't build the connection (`425 Can't Build Data Connection`).
* An **open** port completes the transfer over the specified connection (`226 Transfer Complete`).

## Ping and probing options

| Option                               | Command                          |
| ------------------------------------ | -------------------------------- |
| ICMP Echo Request ping               | `-PE`, `-PI`                     |
| TCP ACK ping                         | `-PA[portlist]`, `-PT[portlist]` |
| TCP SYN ping                         | `-PS[portlist]`                  |
| UDP ping                             | `-PU[portlist]`                  |
| ICMP Timestamp ping                  | `-PP`                            |
| ICMP Address Mask (netmask) ping     | `-PM`                            |
| Default probe (TCP 80, 445 and ICMP) | `-PB`                            |
| Don't ping (assume all hosts are up) | `-P0`, `-PN`, `-PD`, `-Pn`       |
| Require reverse DNS                  | `-R`                             |
| Disable reverse DNS                  | `-n`                             |
| Specify DNS servers                  | `--dns-servers`                  |

## Host and port options

| Option                           | Command                         |
| -------------------------------- | ------------------------------- |
| Exclude targets                  | `--exclude <host1[,host2],...>` |
| Exclude targets in file          | `--excludefile <exclude_file>`  |
| Read targets from file           | `-iL <inputfilename>`           |
| Pick random numbers for targets  | `-iR <num_hosts>`               |
| Randomize hosts                  | `--randomize_hosts`, `-rH`      |
| No random ports (scan linearly)  | `-r`                            |
| Source port                      | `--source-port <portnumber>`    |
| Specify protocol or port numbers | `-p <port_range>`               |
| Fast scan mode                   | `-F`                            |
| Create decoys                    | `-D <decoy1[,decoy2][,ME],...>` |
| Source address                   | `-S <IP_address>`               |
| Interface                        | `-e <interface>`                |
| List interfaces                  | `--iflist`                      |

### Target ports

| Option                  | Meaning                                                     |
| ----------------------- | ----------------------------------------------------------- |
| (none)                  | No port range specified scans the 1,000 most popular ports  |
| `-F`                    | Scan the 100 most popular ports                             |
| `-p<port1>-<port2>`     | Port range                                                  |
| `-p<port1>,<port2>,...` | Port list                                                   |
| `-pU:53,U:110,T20-445`  | Mix TCP and UDP                                             |
| `-r`                    | Scan linearly (do not randomise ports)                      |
| `--top-ports <n>`       | Scan the n most popular ports                               |
| `-p-65535`              | Leaving off the initial port makes Nmap start at port 1     |
| `-p0-`                  | Leaving off the end port makes Nmap scan through port 65535 |
| `-p-`                   | Scan ports 1-65535                                          |

## Operating system fingerprinting

| Option                              | Command                     |
| ----------------------------------- | --------------------------- |
| OS fingerprinting                   | `-O`                        |
| Limit system scanning               | `--osscan-limit`            |
| More guessing flexibility           | `--osscan-guess`, `--fuzzy` |
| Additional, advanced and aggressive | `-A`                        |

## Version detection

| Option                        | Command               |
| ----------------------------- | --------------------- |
| Version scan                  | `-sV`                 |
| Don't exclude any ports       | `--allports`          |
| Set version intensity         | `--version-intensity` |
| Enable version scanning light | `--version-light`     |
| Enable version scan all       | `--version-all`       |

## Tuning and timing options

| Option                          | Command                                |
| ------------------------------- | -------------------------------------- |
| Time to live                    | `--ttl`                                |
| Use fragmented IP packets       | `-f`, `-ff`                            |
| Maximum transmission unit       | `--mtu <databytes>`                    |
| Data length                     | `--data-length <databytes>`            |
| Host timeout                    | `--host-timeout <milliseconds>`        |
| Initial round trip timeout      | `--initial-rtt-timeout <milliseconds>` |
| Minimum round trip timeout      | `--min-rtt-timeout <milliseconds>`     |
| Maximum round trip timeout      | `--max-rtt-timeout <milliseconds>`     |
| Maximum parallel hosts per scan | `--max-hostgroup <number>`             |
| Minimum parallel hosts per scan | `--min-hostgroup <number>`             |
| Maximum parallel port scans     | `--max-parallelism <number>`           |
| Minimum parallel port scans     | `--min-parallelism <number>`           |
| Minimum delay between probes    | `--scan-delay <milliseconds>`          |
| Maximum delay between probes    | `--max-scan-delay`                     |
| Timing policies                 | `--timing`, `-T<0\|1\|2\|3\|4\|5>`     |

### Aggregate timing options

| Template         | Behaviour                                                                     |
| ---------------- | ----------------------------------------------------------------------------- |
| `-T0` Paranoid   | Very slow, used for IDS evasion                                               |
| `-T1` Sneaky     | Quite slow, used for IDS evasion                                              |
| `-T2` Polite     | Slows down to consume less bandwidth, runs about 10 times slower than default |
| `-T3` Normal     | Default. A dynamic timing model based on target responsiveness                |
| `-T4` Aggressive | Assumes a fast and reliable network and may overwhelm targets                 |
| `-T5` Insane     | Very aggressive. Will likely overwhelm targets or miss open ports             |

### Fine-grained timing options

| Option                                                         | Meaning                                            |
| -------------------------------------------------------------- | -------------------------------------------------- |
| `--min-hostgroup/max-hostgroup <size>`                         | Parallel host scan group sizes                     |
| `--min-parallelism/max-parallelism <numprobes>`                | Probe parallelisation                              |
| `--min-rtt-timeout/max-rtt-timeout/initial-rtt-timeout <time>` | Specifies probe round trip time                    |
| `--max-retries <tries>`                                        | Caps the number of port scan probe retransmissions |
| `--host-timeout <time>`                                        | Give up on a target after this long                |
| `--scan-delay/--max-scan-delay <time>`                         | Adjust delay between probes                        |
| `--min-rate <number>`                                          | Send packets no slower than number per second      |
| `--max-rate <number>`                                          | Send packets no faster than number per second      |

## Real-time information options

| Option                                                        | Command            |
| ------------------------------------------------------------- | ------------------ |
| Verbose mode                                                  | `--verbose`, `-v`  |
| Version trace                                                 | `--version-trace`  |
| Packet trace                                                  | `--packet-trace`   |
| Debug mode                                                    | `--debug`, `-d`    |
| Interactive mode                                              | `--interactive`    |
| Noninteractive mode                                           | `--noninteractive` |
| Display reason Nmap thinks a port is open, closed or filtered | `--reason`         |

## Run-time interactions

| Key           | Action                             |
| ------------- | ---------------------------------- |
| `?`           | Display run-time help              |
| `v` / `V`     | Increase / decrease verbosity      |
| `d` / `D`     | Increase / decrease debugging      |
| `p` / `P`     | Increase / decrease packet tracing |
| Any other key | Print status                       |

## Logging and output options

| Option                                              | Command                  |
| --------------------------------------------------- | ------------------------ |
| Normal format                                       | `-oN <logfilename>`      |
| XML format                                          | `-oX <logfilename>`      |
| Grepable format                                     | `-oG <logfilename>`      |
| All formats (Nmap, grepable and XML using basename) | `-oA <basefilename>`     |
| Script kiddie format                                | `-oS <logfilename>`      |
| Resume scan                                         | `--resume <logfilename>` |
| Append output                                       | `--append-output`        |

## Miscellaneous options

| Option                                                                                                    | Command                      |
| --------------------------------------------------------------------------------------------------------- | ---------------------------- |
| Quick reference screen                                                                                    | `--help`, `-h`               |
| Nmap version                                                                                              | `--version`, `-V`            |
| Data directory                                                                                            | `--datadir <directory_name>` |
| Quash argument vector                                                                                     | `-q`                         |
| Define custom scan flags (URG ACK PSH RST SYN FIN in any order)                                           | `--scanflags <flagval>`      |
| (Uriel) Maimon scan                                                                                       | `-sM`                        |
| IPv6 support                                                                                              | `-6`                         |
| Send bad TCP or UDP checksum                                                                              | `--badsum`                   |
| Disable reverse IP address lookups                                                                        | `-n`                         |
| Use several features, including OS detection, version detection, script scanning (default) and traceroute | `-A`                         |

## Nmap Scripting Engine (NSE)

| Option                                                    | Meaning                                     |
| --------------------------------------------------------- | ------------------------------------------- |
| `-sC`                                                     | Run default scripts                         |
| `--script=<ScriptName>\|<ScriptCategory>\|<ScriptDir>...` | Run individual scripts or groups of scripts |
| `--script-args=<Name1=Value1,...>`                        | Use the list of script arguments            |
| `--script-updatedb`                                       | Update the script database                  |

### Script categories

| Category    | Purpose                                                                                                              |
| ----------- | -------------------------------------------------------------------------------------------------------------------- |
| `auth`      | Use credentials or bypass authentication on target hosts                                                             |
| `broadcast` | Discover hosts not included on the command line by broadcasting on the local network                                 |
| `brute`     | Attempt to guess passwords on target systems, for a variety of protocols including HTTP, SNMP, IAX, MySQL, VNC, etc. |
| `default`   | Scripts run automatically when `-sC` or `-A` are used                                                                |
| `discovery` | Learn more about target hosts through public sources of information, SNMP, directory services and more               |
| `dos`       | May cause denial of service conditions in target hosts                                                               |
| `exploit`   | Attempt to exploit target systems                                                                                    |
| `external`  | Interact with third-party systems not included in the target list                                                    |
| `fuzzer`    | Send unexpected input in network protocol fields                                                                     |
| `intrusive` | May crash the target, consume excessive resources, or otherwise impact target machines in a malicious fashion        |
| `malware`   | Look for signs of malware infection on the target hosts                                                              |
| `safe`      | Designed not to impact the target in a negative fashion                                                              |
| `version`   | Measure the version of software or protocol spoken by target hosts                                                   |
| `vuln`      | Measure whether target systems have a known vulnerability                                                            |

### Notable scripts

A full list of NSE scripts is available at [nmap.org/nsedoc](http://nmap.org/nsedoc/).

```bash
# dns-zone-transfer: attempts to pull a zone file (AXFR) from a DNS server
nmap --script dns-zone-transfer.nse --script-args dns-zone-transfer.domain=<domain> -p53 <hosts>

# http-robots.txt: harvests robots.txt files from discovered web servers
nmap --script http-robots.txt <hosts>

# smb-brute: attempts to find valid username and password combinations via automated guessing
nmap --script smb-brute.nse -p445 <hosts>

# smb-psexec: attempts to run a series of programs on the target using credentials provided as script args
nmap --script smb-psexec.nse --script-args=smbuser=<username>,smbpass=<password>[,config=<config>] -p445 <hosts>
```
