# ipv4 tcp udp icmp headers

{% hint style="info" %}
Sources: IP/TCP Header Cheat Sheet produced by Chris Davis, and the SANS _TCP/IP and tcpdump Pocket Reference Guide_ (July 2010). All RFCs can be found at [rfc-editor.org](http://www.rfc-editor.org/).
{% endhint %}

## Worked example: decoding an IPv4/TCP packet

Each block represents 1 byte (8 bits) and double-wide blocks count as 2 bytes. Everything before the destination IP address is the IP header, and everything after it is the TCP header.

The same packet as a hex dump:

```
45 00 00 28 eb 66 40 00 40 06 b4 ab    <- IP header (20 bytes)
0a 0a 0a 80 d0 6d b5 c6                <- source / destination IP
b9 50 00 50 6c e5 9f 79 61 d8 31 a9    <- TCP header starts at b9 50
50 11 75 40 9a d8 00 00
```

| Hex           | Field                   | Value in this example        |
| ------------- | ----------------------- | ---------------------------- |
| `4`           | IP version              | IPv4                         |
| `5`           | IHL (IP header length)  | 5 x 4 = 20 bytes             |
| `00`          | Type of Service         | No prioritising              |
| `00 28`       | Total length            | 40 bytes                     |
| `eb 66`       | IP ID                   | 60262                        |
| `40 00`       | Flags / fragment offset | Don't Fragment set, offset 0 |
| `40`          | TTL                     | 64                           |
| `06`          | Protocol                | TCP                          |
| `b4 ab`       | Header checksum         |                              |
| `0a 0a 0a 80` | Source IP               | 10.10.10.128                 |
| `d0 6d b5 c6` | Destination IP          | 208.109.181.198              |
| `b9 50`       | Source port             | 47440                        |
| `00 50`       | Destination port        | 80                           |
| `6c e5 9f 79` | Sequence number         | 1826987897                   |
| `61 d8 31 a9` | Acknowledgement number  | 1641558441                   |
| `5` (of `50`) | TCP header length       | 5 x 4 = 20 bytes             |
| `11`          | TCP flags               | ACK + FIN                    |
| `75 40`       | Window size             | 30016                        |
| `9a d8`       | TCP checksum            |                              |
| `00 00`       | Urgent pointer          | Not used                     |

### Field notes

1. **IP version.** The first four bits (1 hex character) represent either IPv4 or IPv6. **IHL** is the IP header length and makes up the second 4 bits (1 nibble) of block 1. An IHL of 5 means the IP header is 20 bytes (5 x 4). If the IHL is 6, the IP options field will be 4 bytes long, after the IP checksum.
2. **TOS** stands for Type of Service and is used to prioritise traffic. Here `00` means no prioritising.
3. **Packet length** is the size of the entire packet, so the router knows how much buffer space to allocate. `00 28` in hex is 40 bytes.
4. **IPID** is simply the identifier for the packet, so the receiving end knows how to organise the data.
5. **Fragmentation** shows how the packet is fragmented. `4`000 is Don't Fragment, `2` is More Fragments, `8` is reserved and `0` is the last fragment.
6. **TTL** is Time To Live. `40` in hex is a TTL of 64.
7. **Protocol (encoding)** is the protocol carried by the packet. `06` means TCP. Other values: `01` ICMP, `11` UDP, `02` IGMP, `09` IGRP, `2f` GRE, `32` ESP, `33` AH, `39` SKIP, `58` EIGRP, `59` OSPF, `73` L2TP.
8. **Checksum** of the IP header, used to validate that the header has not been changed.
9. **Source IP address.**
10. **Destination IP address.**
11. **Source port.**
12. **Destination port.**
13. **TCP sequence number**, used by the transport layer to order data.
14. **Acknowledgement number**, used to acknowledge receipt of data.
15. **TCP/HL** is the TCP header length. `50` in hex is read as `5` (ignore the 0), so the TCP header is 5 x 4 = 20 bytes.
16. **TCP flags** take 2 hex characters (8 bits). The bits are aligned `| C | E | U | A | P | R | S | F |` (CWR, ECN-Echo, URG, ACK, PSH, RST, SYN, FIN). Here the value is `11` hex (17 decimal), which is `| 0 | 0 | 0 | 1 | 0 | 0 | 0 | 1 |`, so the **ACK** and **FIN** flags are set.
17. **Window size** is the number of bytes that can be sent to the destination before an ACK is expected.
18. **TCP checksum** validates the integrity of the TCP header.
19. **Urgent pointer** identifies the location of urgent data in the packet. Usually `00 00`.
20. **TCP options** are shown as 4 bytes in the diagram but can be 0 to 40 bytes. The field often does not exist and depends on the TCP/HL (see 15). Because the TCP header length here is only 20 bytes, the header ends after the urgent pointer and there are no options; that position would start the payload.

TCP option kinds:

| Kind | Option               |
| ---: | -------------------- |
|    0 | End of options       |
|    1 | No operation (pad)   |
|    2 | Maximum segment size |
|    3 | Window scale         |
|    4 | Selective ACK ok     |
|    8 | Timestamp            |

## IPv4 header (RFC 791)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version|  IHL  |Type of Service|          Total Length         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Identification        |Flags|     Fragment Offset     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Time to Live |    Protocol   |        Header Checksum        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         Source Address                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Destination Address                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Options (optional)                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### IP header contents

**Version** : `4` = IP version 4

**Internet Header Length** : Number of 32-bit words in the IP header. Minimum value = 5 (20 bytes), maximum value = 15 (60 bytes).

**Type of Service (PreDTRCx)** / Differentiated Services

| Bits                 | Meaning                  |
| -------------------- | ------------------------ |
| Precedence (000-111) | Priority                 |
| D                    | 1 = minimise delay       |
| T                    | 1 = maximise throughput  |
| R                    | 1 = maximise reliability |
| C                    | 1 = minimise cost        |
| x                    | Reserved, set to 0       |

When Differentiated Services / ECN is used, the last two bits are ECN: `1` = ECN capable, `1` = congestion experienced.

**Total Length** : Number of bytes in the packet. Maximum length = 65,535.

**Flags (xDM)**

| Bit | Meaning            |
| --- | ------------------ |
| x   | Reserved, set to 0 |
| D   | 1 = Don't Fragment |
| M   | 1 = More Fragments |

**Fragment Offset** : Position of this fragment in the original datagram, in units of 8 bytes.

**Protocol**

| Value | Protocol | Value | Protocol |
| ----: | -------- | ----: | -------- |
|     1 | ICMP     |    50 | ESP      |
|     2 | IGMP     |    51 | AH       |
|     6 | TCP      |    57 | SKIP     |
|     9 | IGRP     |    88 | EIGRP    |
|    17 | UDP      |    89 | OSPF     |
|    47 | GRE      |   115 | L2TP     |

**Header Checksum** : Covers the IP header only.

**Addressing**

| First octet (NET\_ID) | Class                  |
| --------------------- | ---------------------- |
| 0-127                 | Class A                |
| 128-191               | Class B                |
| 192-223               | Class C                |
| 224-239               | Class D (multicast)    |
| 240-255               | Class E (experimental) |

| HOST\_ID | Meaning                        |
| -------- | ------------------------------ |
| 0        | Network value; broadcast (old) |
| 255      | Broadcast                      |

RFC 1918 private addresses: `10.0.0.0-10.255.255.255`, `172.16.0.0-172.31.255.255`, `192.168.0.0-192.168.255.255`.

**Options** (0-40 bytes, padded to a 4-byte boundary)

| Value | Option              |
| ----: | ------------------- |
|     0 | End of options list |
|     1 | No operation (pad)  |
|     7 | Record route        |
|    68 | Timestamp           |
|   131 | Loose source route  |
|   137 | Strict source route |

## TCP header (RFC 793)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Source Port          |        Destination Port       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Sequence Number                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Acknowledgment Number                     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Offset|       |C|E|U|A|P|R|S|F|                               |
|(Header|Reservd|W|C|R|C|S|S|Y|I|             Window            |
|Length)|       |R|E|G|K|H|T|N|N|                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|            Checksum           |         Urgent Pointer        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Options (optional)                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### TCP header contents

**Offset** : Number of 32-bit words in the TCP header. Minimum value = 5.

**Reserved** : 4 bits, set to 0.

**Flags (CEUAPRSF)**

| Flag     | Meaning                                                              |
| -------- | -------------------------------------------------------------------- |
| CWR      | 1 = sender has cut congestion window in half (ECN, else 0)           |
| ECN-Echo | 1 = receiver cuts congestion window in half (ECN, else 0)            |
| U (URG)  | 1 = consult urgent pointer, notify server application of urgent data |
| A (ACK)  | 1 = consult acknowledgement field                                    |
| P (PSH)  | 1 = push data                                                        |
| R (RST)  | 1 = reset connection                                                 |
| S (SYN)  | 1 = synchronise sequence numbers                                     |
| F (FIN)  | 1 = no more data; finish connection                                  |

**Checksum** : Covers the pseudo-header and the entire TCP segment.

**Urgent Pointer** : Offset pointer to urgent data.

**Options**: `0` end of options list, `1` no operation (pad), `2` maximum segment size, `3` window scale, `4` selective ACK ok, `8` timestamp.

### Common TCP well-known server ports

| Port | Service     | Port | Service      |
| ---: | ----------- | ---: | ------------ |
|    7 | echo        |  110 | pop3         |
|   19 | chargen     |  111 | sunrpc       |
|   20 | ftp-data    |  119 | nntp         |
|   21 | ftp-control |  139 | netbios-ssn  |
|   22 | ssh         |  143 | imap         |
|   23 | telnet      |  179 | bgp          |
|   25 | smtp        |  389 | ldap         |
|   53 | domain      |  443 | https (ssl)  |
|   79 | finger      |  445 | microsoft-ds |
|   80 | http        | 1080 | socks        |

## UDP header (RFC 768)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Source Port          |        Destination Port       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|             Length            |            Checksum           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

**Length** : Number of bytes in the entire datagram including the header. Minimum value = 8.

**Checksum** : Covers the pseudo-header and the entire UDP datagram.

### Common UDP well-known server ports

| Port | Service       |  Port | Service     |
| ---: | ------------- | ----: | ----------- |
|    7 | echo          |   138 | netbios-dgm |
|   19 | chargen       |   161 | snmp        |
|   37 | time          |   162 | snmp-trap   |
|   53 | domain        |   500 | isakmp      |
|   67 | bootps (DHCP) |   514 | syslog      |
|   68 | bootpc (DHCP) |   520 | rip         |
|   69 | tftp          | 33434 | traceroute  |
|  137 | netbios-ns    |       |             |

## ICMP header (RFC 792)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Type     |      Code     |            Checksum           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|             Other message-specific information...             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### ICMP types and codes

Code = 0 unless otherwise specified.

| Type | Name                    | Codes                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ---: | ----------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|    0 | Echo Reply              |                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
|    3 | Destination Unreachable | <p>0 Net Unreachable<br>1 Host Unreachable<br>2 Protocol Unreachable<br>3 Port Unreachable<br>4 Fragmentation Needed &#x26; DF Set<br>5 Source Route Failed<br>6 Destination Network Unknown<br>7 Destination Host Unknown<br>8 Source Host Isolated<br>9 Network Administratively Prohibited<br>10 Host Administratively Prohibited<br>11 Network Unreachable for TOS<br>12 Host Unreachable for TOS<br>13 Communication Administratively Prohibited</p> |
|    4 | Source Quench           |                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
|    5 | Redirect                | <p>0 Redirect Datagram for the Network<br>1 Redirect Datagram for the Host<br>2 Redirect Datagram for the TOS &#x26; Network<br>3 Redirect Datagram for the TOS &#x26; Host</p>                                                                                                                                                                                                                                                                           |
|    8 | Echo                    |                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
|    9 | Router Advertisement    |                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
|   10 | Router Selection        |                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
|   11 | Time Exceeded           | <p>0 Time to Live exceeded in Transit<br>1 Fragment Reassembly Time Exceeded</p>                                                                                                                                                                                                                                                                                                                                                                          |
|   12 | Parameter Problem       | <p>0 Pointer indicates the error<br>1 Missing a Required Option<br>2 Bad Length</p>                                                                                                                                                                                                                                                                                                                                                                       |
|   13 | Timestamp               |                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
|   14 | Timestamp Reply         |                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
|   15 | Information Request     |                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
|   16 | Information Reply       |                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
|   17 | Address Mask Request    |                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
|   18 | Address Mask Reply      |                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
|   30 | Traceroute              |                                                                                                                                                                                                                                                                                                                                                                                                                                                           |

### PING (Echo / Echo Reply)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Type (8 or 0) |    Code (0)   |            Checksum           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           Identifier          |        Sequence Number        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                            Data...                            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

## DNS header

```
 0  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|               LENGTH (TCP ONLY)               |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                      ID                       |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|QR|   Opcode  |AA|TC|RD|RA|   Z    |   RCODE   |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    QDCOUNT                    |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    ANCOUNT                    |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    NSCOUNT                    |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    ARCOUNT                    |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|               Question Section                |
|                Answer Section                 |
|               Authority Section               |
|        Additional Information Section         |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
```

### DNS parameters

| Field                 | Values                                                                                                                        |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| QR (Query/Response)   | 0 Query, 1 Response                                                                                                           |
| Opcode                | 0 Standard query (QUERY), 1 Inverse query (IQUERY), 2 Server status request (STATUS)                                          |
| AA                    | 1 = Authoritative Answer                                                                                                      |
| TC                    | 1 = TrunCation                                                                                                                |
| RD                    | 1 = Recursion Desired                                                                                                         |
| RA                    | 1 = Recursion Available                                                                                                       |
| Z                     | Reserved; set to 0                                                                                                            |
| RCODE (response code) | 0 No error, 1 Format error, 2 Server failure, 3 Non-existent domain (NXDOMAIN), 4 Query type not implemented, 5 Query refused |
| QDCOUNT               | No. of entries in Question section                                                                                            |
| ANCOUNT               | No. of resource records in Answer section                                                                                     |
| NSCOUNT               | No. of name server resource records in Authority section                                                                      |
| ARCOUNT               | No. of resource records in Additional Information section                                                                     |

## ARP (Ethernet and IPv4)

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      Hardware Address Type    |     Protocol Address Type     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  H/w Addr Len | Prot. Addr Len|           Operation           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Source Hardware Address                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Source Hardware Addr (cont.) |    Source Protocol Address    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Source Protocol Addr (cont.) |    Target Hardware Address    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                Target Hardware Address (cont.)                |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Target Protocol Address                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### ARP parameters

| Field                   | Values                     |
| ----------------------- | -------------------------- |
| Hardware Address Type   | 1 Ethernet, 6 IEEE 802 LAN |
| Protocol Address Type   | 2048 IPv4 (0x0800)         |
| Hardware Address Length | 6 for Ethernet/IEEE 802    |
| Protocol Address Length | 4 for IPv4                 |
| Operation               | 1 Request, 2 Reply         |

## tcpdump usage

```
tcpdump [-aenStvx] [-F file] [-i int] [-r file] [-s snaplen] [-w file] ['filter_expression']
```

| Option | Meaning                            |
| ------ | ---------------------------------- |
| `-e`   | Display data link header           |
| `-F`   | Filter expression in file          |
| `-i`   | Listen on int interface            |
| `-n`   | Don't resolve IP addresses         |
| `-r`   | Read packets from file             |
| `-s`   | Get snaplen bytes from each packet |
| `-S`   | Use absolute TCP sequence numbers  |
| `-t`   | Don't print timestamp              |
| `-v`   | Verbose mode                       |
| `-w`   | Write packets to file              |
| `-x`   | Display in hex                     |
| `-X`   | Display in hex and ASCII           |

See also [tcpdump](file:///2406217/blue-team-tools/tcpdump.md) and [Berkeley Packet Filters](file:///2406217/blue-team-tools/berkeley-packet-filters.md).

## Acronyms

| Acronym | Meaning                                                            |
| ------- | ------------------------------------------------------------------ |
| AH      | Authentication Header (RFC 2402)                                   |
| ARP     | Address Resolution Protocol (RFC 826)                              |
| BGP     | Border Gateway Protocol (RFC 1771)                                 |
| CWR     | Congestion Window Reduced (RFC 2481)                               |
| DF      | Don't Fragment bit (IP)                                            |
| DHCP    | Dynamic Host Configuration Protocol (RFC 2131)                     |
| DNS     | Domain Name System (RFC 1035)                                      |
| ECN     | Explicit Congestion Notification (RFC 3168)                        |
| EIGRP   | Extended IGRP (Cisco)                                              |
| ESP     | Encapsulating Security Payload (RFC 2406)                          |
| FTP     | File Transfer Protocol (RFC 959)                                   |
| GRE     | Generic Routing Encapsulation (RFC 2784)                           |
| HTTP    | Hypertext Transfer Protocol (RFC 1945)                             |
| ICMP    | Internet Control Message Protocol (RFC 792)                        |
| IGMP    | Internet Group Management Protocol (RFC 2236)                      |
| IGRP    | Interior Gateway Routing Protocol (Cisco)                          |
| IMAP    | Internet Message Access Protocol (RFC 2060)                        |
| IP      | Internet Protocol (RFC 791)                                        |
| ISAKMP  | Internet Security Association & Key Management Protocol (RFC 2408) |
| L2TP    | Layer 2 Tunneling Protocol (RFC 2661)                              |
| LDAP    | Lightweight Directory Access Protocol (RFC 2251)                   |
| NNTP    | Network News Transfer Protocol (RFC 977)                           |
| OSPF    | Open Shortest Path First (RFC 1583)                                |
| POP3    | Post Office Protocol v3 (RFC 1460)                                 |
| RFC     | Request for Comments                                               |
| RIP     | Routing Information Protocol (RFC 2453)                            |
| SKIP    | Simple Key-Management for Internet Protocols                       |
| SMTP    | Simple Mail Transfer Protocol (RFC 821)                            |
| SNMP    | Simple Network Management Protocol (RFC 1157)                      |
| SSH     | Secure Shell                                                       |
| SSL     | Secure Sockets Layer (Netscape)                                    |
| TCP     | Transmission Control Protocol (RFC 793)                            |
| TFTP    | Trivial File Transfer Protocol (RFC 1350)                          |
| TOS     | Type of Service field (IP)                                         |
| UDP     | User Datagram Protocol (RFC 768)                                   |
