# snort

{% hint style="info" %}
Sources: _Snort Rule Cheat Sheet_ created by Dave Werden (2/8/2013); Snort expressions and command line options reference (from the Snort man page).
{% endhint %}

Snort is an open source network intrusion detection system, capable of real-time traffic analysis and packet logging on IP networks. It performs protocol analysis and content searching/matching, and can detect a variety of attacks and probes such as buffer overflows, stealth port scans, CGI attacks, SMB probes and OS fingerprinting attempts. Snort uses a flexible rules language to describe traffic it should collect or pass, a detection engine with a modular plugin architecture, and modular real-time alerting with plugins for syslog, ASCII text files, UNIX sockets or XML.

## Rule format

```
header (body;)
```

Example:

```
alert udp 10.10.10.10 any -> 10.10.10.11 53 (msg:"We got the DNS traffic"; content:"|07|foundit|03|com"; nocase; reference:url,someintel.google.com; classtype:attempted-recon; sid:5000000; rev:1;)
```

## Header format

```
Action  Proto  SRC  SRC_Port  Direction  DST  DST_Port
```

### Actions

| Action     | Function                                                                  |
| ---------- | ------------------------------------------------------------------------- |
| `alert`    | Alerts and logs the event                                                 |
| `log`      | Logs the event                                                            |
| `pass`     | Ignores the event                                                         |
| `drop`     | Drops the packet and logs the event                                       |
| `reject`   | TCP reset of the session, or ICMP Type 3 Code 3 for UDP traffic, and logs |
| `sdrop`    | Drops the packet without logging                                          |
| `activate` | Alerts, then turns on a `dynamic` rule                                    |
| `dynamic`  | Stays idle until activated by an `activate` rule, then acts as a log rule |

### Protocols

| Proto  | Covers         |
| ------ | -------------- |
| `ip`   | All IP traffic |
| `tcp`  | TCP            |
| `udp`  | UDP            |
| `icmp` | ICMP           |

### Direction

| Direction | Meaning             |
| --------- | ------------------- |
| `->`      | From SRC to DST     |
| `<>`      | In either direction |

### Source and destination addresses

| Format                        | Meaning            |
| ----------------------------- | ------------------ |
| `A.B.C.D`                     | Single IP address  |
| `A.B.C.D/XX`                  | CIDR block         |
| `[A.B.C.D, A.B.C.E, A.B.C.G]` | Match ANY, not all |

## Basic body options

| Option        | Meaning                                                                                                                                                                                  |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `msg:`        | ASCII text printed in the alert or log. Must be in quotes, e.g. `msg:"Yet another Scan";`                                                                                                |
| `reference:`  | Links to documentation for rules in the Snort rule set. CVE example: `reference:cve,CVE-1999-0105;` URL example: `reference:url,someintel.google.com;`                                   |
| `sid:`        | Snort ID number. <100 reserved, 100-1,000,000 (now 2,000,000) used for packaged rules, above that are custom                                                                             |
| `rev:`        | Revision of the Snort rule (or set)                                                                                                                                                      |
| `classtype:`  | A named class of attack. Built-in classes are associated with a priority. Example: `classtype:attempted-recon;`                                                                          |
| `priority:`   | Level of concern: 1 is really bad, 2 not so bad, 3 informational, etc.                                                                                                                   |
| `content:`    | Searches the entire packet payload for an ASCII string or a "binary" (hex between pipes) match                                                                                           |
| `isdataat:`   | Verifies that a certain number of bytes is present. Can be made relative to the previous content match by adding `relative`                                                              |
| `uricontent:` | Same as content, but applies specifically to URIs                                                                                                                                        |
| `urilen:`     | Specifies a particular URI length, or range of lengths. Requires the HTTP preprocessor                                                                                                   |
| `flow:`       | Describes the state of the session and directionality: `to_server`, `from_server`, `to_client`, `from_client`, `only_stream`, `no_stream`, `stateless`, `established`                    |
| `ipopts:`     | Presence of IP header option fields: `eol` end of list, `lsrr` loose source routing, `rr` record route, `satid` stream ID, `sec` security, `ssrr` strict source routing, `ts` time stamp |
| `dsize:`      | Size, or size range, of the packet payload                                                                                                                                               |
| `flags:`      | Presence of TCP flags (see below)                                                                                                                                                        |
| `ttl:`        | A particular time to live value in the IP header, a decimal number between 0 and 255                                                                                                     |
| `tag:`        | Logs a series of packets rather than just one. Think of it as a trigger. Largely replaces the `activate`/`dynamic` pair (see below)                                                      |

### TCP `flags:` values

| Value | Flag                              |
| ----- | --------------------------------- |
| `A`   | ACK                               |
| `F`   | FIN                               |
| `P`   | Push                              |
| `R`   | Reset                             |
| `S`   | SYN                               |
| `U`   | Urgent data                       |
| `0`   | No flags (used in Nmap null scan) |
| `1`   | Reserved bit 1 (ECN)              |
| `2`   | Reserved bit 2 (CWR)              |
| `+`   | Multiple flags                    |
| `*`   | Any flag                          |
| `!`   | Not that flag                     |

### `tag:` parameters

| Parameter | Meaning                                                                                                                                                 |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `session` | Logs all packets in the session that triggered the rule                                                                                                 |
| `host`    | Logs all packets to/from the host whose IP triggered the rule. Captures all traffic, not just that session, which is good for capturing botnet activity |
| `count`   | How much to log, a decimal number                                                                                                                       |
| `packets` | Logs that many packets                                                                                                                                  |
| `seconds` | Logs all packets for the session or host for that number of seconds                                                                                     |
| `src`     | Only logs packets from the source                                                                                                                       |
| `dst`     | Only logs packets from the destination                                                                                                                  |

## Content modifiers

| Modifier    | Function                                                                                                                                                                |
| ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `nocase;`   | Makes the previous content match case insensitive. Use in most cases to allow for vendor implementation variations. Do **not** use when matching Base64 or URL encoding |
| `rawbytes;` | Ignores preprocessor interpretation of payload contents and looks for a raw packet payload match                                                                        |
| `offset:`   | Starts searching after a number of bytes from the beginning of the payload. Example: `offset:3;`                                                                        |
| `depth:`    | Only looks for the content match from the beginning of the payload up to the specified byte number                                                                      |
| `distance:` | Starts searching a number of bytes after the end of the last content match. Example: `distance:12;`                                                                     |
| `within:`   | Only looks for the content match from the end of the last content match through the specified number of bytes                                                           |

## Filter expressions

| Expression                    | True if                                                                                  |
| ----------------------------- | ---------------------------------------------------------------------------------------- |
| `decnet dst host`             | The DECNET destination address is host                                                   |
| `decnet src host`             | The DECNET source address is host, which may be an address of the form `10.123`          |
| `decnet host host`            | Either the DECNET source or destination address is host                                  |
| `dst host host`               | The IP destination field of the packet is host, which may be either an address or a name |
| `dst net net`                 | The IP destination address of the packet has a network number of net                     |
| `dst port port`               | The packet is ip/tcp or ip/udp and has a destination port value of port                  |
| `ether broadcast`             | The packet is an Ethernet broadcast packet                                               |
| `ether multicast`             | The packet is an Ethernet multicast packet                                               |
| `ether dst ehost`             | The Ethernet destination address is ehost                                                |
| `ether host ehost`            | Either the Ethernet source or destination address is ehost                               |
| `ether proto protocol`        | The packet is of ether type protocol                                                     |
| `ether src ehost`             | The Ethernet source address is ehost                                                     |
| `expr relop expr`             | The relation holds, where relop is one of `>`, `<`, `>=`, `<=`, `=`, `!=`                |
| `gateway host`                | The packet used host as a gateway                                                        |
| `greater length`              | The packet has a length greater than or equal to length                                  |
| `host host`                   | Either the IP source or destination of the packet is host                                |
| `ip broadcast`                | The packet is an IP broadcast packet                                                     |
| `ip multicast`                | The packet is an IP multicast packet                                                     |
| `ip proto protocol`           | The packet is an IP packet of protocol type protocol                                     |
| `ip`, `arp`, `rarp`, `decnet` | Abbreviations for `ether proto p` where p is one of these protocols                      |
| `lat`, `moprc`, `mopdl`       | Abbreviations for `ether proto p` where p is one of these protocols                      |
| `less length`                 | The packet has a length less than or equal to length                                     |
| `net net`                     | Either the IP source or destination address has a network number of net                  |
| `net net/len`                 | The IP address matches net with a netmask len bits wide                                  |
| `net net mask mask`           | The IP address matches net with the specific netmask                                     |
| `port port`                   | Either the source or destination port of the packet is port                              |
| `src host host`               | The IP source field of the packet is host                                                |
| `src net net`                 | The IP source address of the packet has a network number of net                          |
| `src port port`               | The packet has a source port value of port                                               |
| `tcp`, `udp`, `icmp`          | Abbreviations for `ip proto p` where p is one of these protocols                         |

## Command line options

| Option                                          | Meaning                                                                                                                                           |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-?`, `--help`                                  | Show the program usage statement and exit                                                                                                         |
| `-A alert-mode`                                 | Alert using the specified alert-mode                                                                                                              |
| `-B address-conversion-mask`                    | Convert all IP addresses in home-net to addresses specified by address-conversion-mask                                                            |
| `-b`                                            | Log packets in a tcpdump(1) formatted file                                                                                                        |
| `-C`                                            | Print the character data from the packet payload only (no hex)                                                                                    |
| `-c config-file`                                | Use the rules located in file config-file                                                                                                         |
| `-D`                                            | Run Snort in daemon mode                                                                                                                          |
| `-d`                                            | Dump the application layer data when displaying packets in verbose or packet logging mode                                                         |
| `-E`                                            | _Win32 only._ Log alerts to the Windows Event Log                                                                                                 |
| `-e`                                            | Display/log the link layer packet headers                                                                                                         |
| `-F bpf-file`                                   | Read BPF filters from bpf-file                                                                                                                    |
| `-f`                                            | Activate PCAP line buffering                                                                                                                      |
| `-G id`, `--logid id`                           | Use id as a base event ID when logging events                                                                                                     |
| `-g group`                                      | Change the group/GID Snort runs under to group after initialisation                                                                               |
| `-H`                                            | Force hash tables to be deterministic instead of using a random number generator for the seed and scale                                           |
| `-h home-net`                                   | Set the "home network" to home-net                                                                                                                |
| `-I`                                            | Print out the receiving interface name in alerts                                                                                                  |
| `-i interface`                                  | Sniff packets on interface                                                                                                                        |
| `-K logging-mode`                               | Select a packet logging mode                                                                                                                      |
| `-k checksum-mode`                              | Tune the internal checksum verification functionality with checksum-mode                                                                          |
| `-L binary-log-file`                            | Set the filename of the binary log file to binary-log-file                                                                                        |
| `-l log-dir`                                    | Set the output logging directory to log-dir                                                                                                       |
| `-M`                                            | Log console messages to syslog when not running in daemon mode                                                                                    |
| `-m umask`                                      | Set the file mode creation mask to umask                                                                                                          |
| `-N`                                            | Turn off packet logging                                                                                                                           |
| `-n packet-count`                               | Process packet-count packets and exit                                                                                                             |
| `-O`                                            | Obfuscate the IP addresses when in ASCII packet dump mode                                                                                         |
| `-P snap-length`, `--snaplen snap-length`       | Set the packet snaplen to snap-length                                                                                                             |
| `-p`                                            | Turn off promiscuous mode sniffing                                                                                                                |
| `-Q`                                            | Enable inline mode operation                                                                                                                      |
| `-q`                                            | Quiet operation                                                                                                                                   |
| `-R name`                                       | Use name as a suffix to the Snort pidfile                                                                                                         |
| `-r tcpdump-file`, `--pcap-single=tcpdump-file` | Read the tcpdump-formatted file tcpdump-file                                                                                                      |
| `-S variable=value`                             | Set variable name "variable" to value "value"                                                                                                     |
| `-s`                                            | Send alert messages to syslog                                                                                                                     |
| `-T`                                            | Start up in self-test mode, checking all the supplied command line switches and rules files and indicating whether everything is ready to proceed |
| `-t chroot`                                     | Change Snort's root directory to chroot after initialisation                                                                                      |
| `--alert-before-pass`                           | Process alert, drop, sdrop or reject before pass                                                                                                  |
| `--treat-drop-as-alert`                         | Convert drop, sdrop and reject rules into alert rules during startup                                                                              |
| `--conf-error-out`                              | Same as `-x`                                                                                                                                      |
| `--create-pidfile`                              | Create PID file, even when not in daemon mode                                                                                                     |
| `--cs-dir <dir>`                                | Use a control socket and create the socket in dir                                                                                                 |
| `--daq <type>`                                  | Select packet acquisition module (default is pcap)                                                                                                |
| `--daq-dir <dir>`                               | Tell Snort where to find the desired DAQ                                                                                                          |
| `--daq-list [<dir>]`                            | List packet acquisition modules available in dir                                                                                                  |
| `--daq-mode <mode>`                             | Select the DAQ operating mode                                                                                                                     |
| `--daq-var <name=value>`                        | Specify an extra DAQ configuration variable                                                                                                       |
| `--dump-dynamic-rules directory`                | Create stub rule files from all loaded dynamic detection rules libraries                                                                          |
| `--dynamic-detection-lib file`                  | Load a dynamic detection rules shared library specified by file                                                                                   |
| `--dynamic-detection-lib-dir directory`         | Load all dynamic detection rules shared libraries from directory                                                                                  |
| `--dynamic-engine-lib file`                     | Load a dynamic detection engine shared library specified by file                                                                                  |
| `--dynamic-engine-lib-dir directory`            | Load all dynamic detection engine shared libraries from directory                                                                                 |
| `--dynamic-preprocessor-lib file`               | Load a dynamic preprocessor shared library specified by file                                                                                      |
| `--dynamic-preprocessor-lib-dir directory`      | Load all dynamic preprocessor shared libraries from directory                                                                                     |
| `--enable-inline-test`                          | Enable inline-test mode operation                                                                                                                 |
| `--exit-check=count`                            | Signal termination after count callbacks from `DAQ_Acquire()`, showing the time it takes from signalling until `DAQ_Stop()` is called             |
| `--no-interface-pidfile`                        | Do not include the interface name in the Snort PID file                                                                                           |
| `--nolock-pidfile`                              | Do not try to lock the Snort PID file                                                                                                             |
| `--pcap-dir=directory`                          | A directory to recurse to look for pcaps                                                                                                          |
| `--pcap-file=file`                              | File that contains a list of pcaps to read                                                                                                        |
| `--pcap-filter=filter`                          | Shell style filter to apply when getting pcaps from file or directory                                                                             |
| `--pcap-list="list"`                            | A space separated list of pcaps to read                                                                                                           |
| `--pcap-no-filter`                              | Reset to use no filter when getting pcaps from file or directory                                                                                  |
| `--pcap-reset`                                  | If reading multiple pcaps, reset Snort to post-configuration state before reading the next pcap                                                   |
| `--pcap-show`                                   | Print a line saying which pcap is currently being read                                                                                            |
| `--perfmon-file pathname`                       | Same as `-Z`                                                                                                                                      |
| `--pid-path directory`                          | Specify the directory for the Snort PID file                                                                                                      |
| `--process-all-events`                          | Process all triggered events, not just the first                                                                                                  |
| `--require-rule-sid`                            | Require an SID for every rule so that thresholding works correctly for all rules                                                                  |
| `-V`, `--version`                               | Show version number and exit                                                                                                                      |

{% hint style="warning" %}
Corrected from the original sheets: the `activate`/`dynamic` action descriptions, `dsize` (it measures the payload, not the whole packet), the classtype name `attempted-recon`, and several command line option descriptions that were misaligned in the source table, have been matched to the Snort 2.9 man page.
{% endhint %}

See also the Snort configuration notes in [Compiler's Notes](file:///2406217/notes/compilers-notes.md).
