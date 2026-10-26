# osi model

{% hint style="info" %}
Sources: CCNA Cheat Sheet, _Internetworking Essentials_ (Internetwork Training, 2010), and an OSI layer reference table.
{% endhint %}

## OSI model vs. TCP/IP model

|  # | OSI layer    | What it does                                                                                                                                  | PDU     | TCP/IP layer        |
| -: | ------------ | --------------------------------------------------------------------------------------------------------------------------------------------- | ------- | ------------------- |
|  7 | Application  | Identifying and establishing the availability of the intended communication partner and whether there are sufficient resources                | Data    | Process/Application |
|  6 | Presentation | Data translation, encryption, code formatting                                                                                                 | Data    | Process/Application |
|  5 | Session      | Setting up, managing and tearing down sessions. Keeps application data separate                                                               | Data    | Process/Application |
|  4 | Transport    | Provides end-to-end transport services. Establishes logical connections between hosts. Connection-oriented or connectionless data transfer    | Segment | Host-to-Host        |
|  3 | Network      | Manages logical addressing and path determination                                                                                             | Packet  | Internet            |
|  2 | Data Link    | Provides physical transmission of data, handles error notification, flow control and network topology. Split into two sublayers (LLC and MAC) | Frame   | Network Access      |
|  1 | Physical     | Specifies electrical, mechanical, procedural and functional requirements for activating, maintaining and deactivating a physical link         | Bits    | Network Access      |

## TCP/IP model protocol suite

**Process/Application layer**

* **FTP:** TCP file transfer service, ports 20-21
* **Telnet:** Terminal emulation program, port 23
* **TFTP:** UDP file transfer, port 69
* **SMTP:** Send email service, port 25
* **DHCP:** Assigns IP addresses to hosts, ports 67 and 68
* **DNS:** Resolves FQDNs to IP addresses, port 53

**Host-to-Host layer**

* **TCP:** Connection-oriented protocol. Provides reliable connections (acknowledgements, flow control, windowing).
* **UDP:** Connectionless protocol, low overhead but unreliable.

**Internet layer**

* **IP:** Connectionless protocol, provides network addressing and routing.
* **ARP:** Finds MAC addresses from known IPs.
* **RARP:** Finds IPs from known MAC addresses.
* **ICMP:** Provides diagnostics, used by ping and traceroute.

**Network Access layer**

* Maps to the OSI Data Link and Physical layers.

## OSI layer reference

|  # | Layer        | OSI protocols                                                                | Example protocols                                                                                                   | Responsibilities                                                                                                                                    | Data unit            | Scope                                                  | TCP/IP model    |
| -: | ------------ | ---------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------- | ------------------------------------------------------ | --------------- |
|  7 | Application  | FTAM, X.400, X.500, DAP, ROSE, RTSE, ACSE                                    | NNTP, SIP, SSI, DNS, FTP, Gopher, HTTP, NFS, NTP, DHCP, SMPP, SMTP, SNMP, Telnet, RIP, BGP, BOOTP, TFTP, POP3, IMAP | User applications, services                                                                                                                         | User data            | Application data                                       | Application     |
|  6 | Presentation | ISO/IEC 8823, X.226, ISO/IEC 9576-1, X.236                                   | MIME, SSL, TLS, XDR, shells and redirectors                                                                         |                                                                                                                                                     |                      |                                                        | Application     |
|  5 | Session      | ISO/IEC 8327, X.225, ISO/IEC 9548-1, X.235                                   | Sockets. Session establishment in TCP, SIP, RTP, NetBIOS, RPC, named pipes                                          | Session establishment, management and termination                                                                                                   | Sessions             | Sessions between local or remote devices               | Application     |
|  4 | Transport    | ISO/IEC 8073, TP0, TP1, TP2, TP3, TP4 (X.224), ISO/IEC 8602, X.234           | TCP, UDP, SCTP                                                                                                      | Process-level addressing; multiplexing/demultiplexing; connections; segmentation and reassembly; acknowledgements and retransmissions; flow control | Datagrams / segments |                                                        | Transport (TCP) |
|  3 | Network      | ISO/IEC 8208, X.25 (PLP), ISO/IEC 8878, X.223, ISO/IEC 8473-1, CLNP X.233    | IP, IPsec, ICMP, IGMP, OSPF, IPv6, IP NAT, Mobile IP, IPX, DLC, PLP, routing protocols such as RIP and BGP          |                                                                                                                                                     |                      |                                                        | Internet (IP)   |
|  2 | Data Link    | ISO/IEC 7666, X.25 (LAPB), Token Bus, X.222, ISO/IEC 8802-2 LLC Type 1 and 2 | PPP, SLIP, PPTP, L2TP                                                                                               | Encoding and signalling; physical data transmission; hardware specifications; topology and design                                                   | Bits                 | Low-level data messages between local devices          | Network         |
|  1 | Physical     | X.25 (X.21bis, EIA/TIA-232, EIA/TIA-449, EIA-530, G.703)                     |                                                                                                                     | Encoding and signalling; physical data transmission; hardware specifications; topology and design                                                   | Bits                 | Electrical or light signals sent between local devices | Network         |

## Cisco 3-layer hierarchical model

* **Core:** Backbone, common to all users. Needs to be as fast as possible and fault tolerant. Avoid ACLs, VLAN trunking and packet filtering here.
* **Distribution:** Routing. Provides access control policies, filtering, WAN access and VLAN trunking.
* **Access:** Switching. User and workgroup access, segmentation.

## LAN concepts

* **Half duplex Ethernet** shares a collision domain, resulting in lower throughput than **full duplex Ethernet**, which requires a point-to-point link between two compatible nodes.
* **Causes of LAN congestion:** broadcast storms, too many hosts within a broadcast domain, multicasting, low bandwidth, bottlenecks.
* **Collision domain:** switches/bridges break up collision domains, hubs extend them.
* **Broadcast domains:** routers and VLANs break up broadcast domains.

## Patch cable types

| Cable            | Use                                                   |
| ---------------- | ----------------------------------------------------- |
| Straight-through | Connect PC to hub or switch (router to switch or hub) |
| Crossover        | Connect hub to hub / switch to switch / PC to PC      |
| Rolled           | Console connection from PC to router                  |

## General troubleshooting

### Troubleshooting steps

1. Ping 127.0.0.1 (loopback)
2. Ping default gateway
3. Ping remote device

### Windows DOS troubleshooting commands

```
ping 127.0.0.1
tracert
ipconfig /all
arp -a
```

### Cisco ping response codes

`Router> ping 172.15.9.1`

| Code | Meaning                     |
| ---- | --------------------------- |
| `!`  | Success                     |
| `.`  | Timed out waiting for reply |
| `U`  | Destination unreachable     |
| `I`  | Ping process interrupted    |
| `?`  | Unknown packet type         |
| `C`  | Congestion experienced      |
| `&`  | Time to live exceeded       |

### Cisco trace responses

`Router> traceroute 172.15.9.1`

| Code | Meaning                                       |
| ---- | --------------------------------------------- |
| `*`  | Timed out                                     |
| `!H` | Router received packet but did not forward it |
| `N`  | Network unreachable                           |
| `P`  | Protocol unreachable                          |
| `U`  | Port unreachable                              |

## IP classes

| Class | First octet | Format                       |
| ----- | ----------- | ---------------------------- |
| A     | 1-126       | network.node.node.node       |
| B     | 128-191     | network.network.node.node    |
| C     | 192-223     | network.network.network.node |

### Private address ranges

| Class | Range                         |
| ----- | ----------------------------- |
| A     | 10.0.0.0 - 10.255.255.255     |
| B     | 172.16.0.0 - 172.31.255.255   |
| C     | 192.168.0.0 - 192.168.255.255 |

### CIDR notation

| Mask          | CIDR | Mask            | CIDR |
| ------------- | ---- | --------------- | ---- |
| 255.0.0.0     | /8   | 255.255.240.0   | /20  |
| 255.128.0.0   | /9   | 255.255.248.0   | /21  |
| 255.192.0.0   | /10  | 255.255.252.0   | /22  |
| 255.224.0.0   | /11  | 255.255.254.0   | /23  |
| 255.240.0.0   | /12  | 255.255.255.0   | /24  |
| 255.248.0.0   | /13  | 255.255.255.128 | /25  |
| 255.252.0.0   | /14  | 255.255.255.192 | /26  |
| 255.254.0.0   | /15  | 255.255.255.224 | /27  |
| 255.255.0.0   | /16  | 255.255.255.240 | /28  |
| 255.255.128.0 | /17  | 255.255.255.248 | /29  |
| 255.255.192.0 | /18  | 255.255.255.252 | /30  |
| 255.255.224.0 | /19  |                 |      |

See [IPv4 Subnetting](/broken/pages/02eb919c615b4750a2c86f15f30772aa3f4c9b0c) for the full table.
