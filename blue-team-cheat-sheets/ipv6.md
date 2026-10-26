# ipv6

{% hint style="info" %}
Sources: IPv6/TCP Header Cheat Sheet developed by Christopher Davis; IPv6 cheat sheet v2.0 by Jeremy Stretch, [packetlife.net](https://packetlife.net/); IPv6 Cheat Sheet by www.estoile.com (03/02/2011).
{% endhint %}

## Worked example: decoding an IPv6/TCP packet

|  # | Field                  | Value in this example                                                |
| -: | ---------------------- | -------------------------------------------------------------------- |
|  1 | IP version             | `6`                                                                  |
|  2 | Traffic class          | `00`                                                                 |
|  3 | Flow label             | `0 00 00`                                                            |
|  4 | Payload length         | `00 34` (52 bytes)                                                   |
|  5 | Next header            | `06` (TCP)                                                           |
|  6 | Hop limit              | `40` (64)                                                            |
|  7 | Source IP address      | `ff21:50a0:80f0:7fde:db0:c021:90:a112`                               |
|  8 | Destination IP address | `ff18:808:8::9f`                                                     |
| 11 | Source port            | See diagram                                                          |
| 12 | Destination port       | See diagram                                                          |
| 13 | Sequence number        | Used by the transport layer to order data                            |
| 14 | Acknowledgement number | Used to acknowledge receipt of data                                  |
| 15 | TCP/HL                 | `50` is read as `5`, so the TCP header is 5 x 4 = 20 bytes           |
| 16 | TCP flags              | `11` = ACK + FIN (see below)                                         |
| 17 | Window size            | Bytes that can be sent before an ACK is expected                     |
| 18 | Checksum               | Validates the integrity of the TCP header                            |
| 19 | Urgent pointer         | Location of urgent data. Usually `00 00`                             |
| 20 | TCP options            | 0 to 40 bytes, depends on TCP/HL. Absent here, so the payload starts |

**TCP flags.** The flag byte is 2 hex characters (8 bits) aligned as `| C | E | U | A | P | R | S | F |` (CWR, ECN-Echo, URG, ACK, PSH, RST, SYN, FIN). `11` hex is 17 decimal, which is `| 0 | 0 | 0 | 1 | 0 | 0 | 0 | 1 |`, so the ACK and FIN flags are set.

## IPv6 header

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version| Traffic Class |              Flow Label               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Payload Length        |  Next Header  |   Hop Limit   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
|                 Source Address (128 bits, 16 bytes)           |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
|              Destination Address (128 bits, 16 bytes)         |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

| Field               | Size     | Description                                                                                                                                              |
| ------------------- | -------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Version             | 4 bits   | Always set to 6                                                                                                                                          |
| Traffic Class       | 8 bits   | A DSCP value for QoS. Used by originating nodes and/or forwarding routers to identify and distinguish between different classes or priorities of packets |
| Flow Label          | 20 bits  | Identifies unique flows (optional). Used by a source to label sequences of packets that need special handling by IPv6 routers                            |
| Payload Length      | 16 bits  | Length of the payload in bytes (includes extension headers)                                                                                              |
| Next Header         | 8 bits   | Header or protocol which follows the IPv6 header                                                                                                         |
| Hop Limit           | 8 bits   | Similar to IPv4's time to live. Decremented by 1 by each node that forwards the packet                                                                   |
| Source Address      | 128 bits | Address of the originator of the packet                                                                                                                  |
| Destination Address | 128 bits | Address of the intended recipient (possibly not the ultimate recipient, if a Routing header is present)                                                  |

## Address notation

* Eliminate leading zeros from all two-byte sets.
* Replace up to one string of consecutive zeros with a double colon (`::`).

## Address types

| Type      | Description                                                                                     |
| --------- | ----------------------------------------------------------------------------------------------- |
| Unicast   | One-to-one communication                                                                        |
| Multicast | One-to-many communication                                                                       |
| Anycast   | An address configured in multiple locations (a unicast address assigned to multiple interfaces) |

## Address formats

| Format                                       | Layout (bits)                                                           |
| -------------------------------------------- | ----------------------------------------------------------------------- |
| General global unicast                       | Global routing prefix (n) / Subnet ID (m) / Interface ID (128-n-m)      |
| Global unicast, not starting with binary 000 | Global routing prefix (n) / Subnet ID (64-n) / Interface ID (64)        |
| Global unicast (2000::/3, IANA delegated)    | `001` / Global routing prefix (45) / Subnet ID (16) / Interface ID (64) |
| Link-local unicast (FE80::/10)               | `1111111010` (10) / 0 (54) / Interface ID (64)                          |
| Site-local unicast (FEC0::/10)               | `1111111011` (10) / Subnet ID (54) / Interface ID (64)                  |
| IPv4-compatible IPv6                         | 0 (80) / 0 (16) / IPv4 address (32)                                     |
| IPv4-mapped IPv6                             | 0 (80) / FFFF (16) / IPv4 address (32)                                  |
| Subnet-router anycast                        | Subnet prefix (n) / 0 (128-n)                                           |
| Multicast                                    | FF (8) / Flags (4) / Scope (4) / Group ID (112)                         |

## Addressing prefixes

| Address type                      | Binary prefix     | IPv6 notation            |
| --------------------------------- | ----------------- | ------------------------ |
| Unspecified                       | 00...0 (128 bits) | `::/128`                 |
| Loopback                          | 00...1 (128 bits) | `::1/128`                |
| Multicast                         | 11111111          | `FF00::/8`               |
| Link-local unicast                | 1111111010        | `FE80::/10`              |
| Site-local unicast (deprecated)   | 1111111011        | `FEC0::/10`              |
| Unique local unicast              | 1111110000        | `FC00::/7`               |
| Global unicast                    | everything else   |                          |
| IPv4-compatible IPv6 (deprecated) |                   | `0:0:0:0:0:0:A.B.C.D`    |
| IPv4-mapped IPv6                  |                   | `0:0:0:0:0:FFFF:A.B.C.D` |
| 6to4                              |                   | `2002::/16`              |

## Special-use ranges

| Range           | Use                             |
| --------------- | ------------------------------- |
| `::/0`          | Default route                   |
| `::/128`        | Unspecified                     |
| `::1/128`       | Loopback                        |
| `::/96`         | IPv4-compatible (deprecated)    |
| `::FFFF:0:0/96` | IPv4-mapped                     |
| `2001::/32`     | Teredo                          |
| `2001:DB8::/32` | Documentation                   |
| `2002::/16`     | 6to4                            |
| `FC00::/7`      | Unique local                    |
| `FE80::/10`     | Link-local unicast              |
| `FEC0::/10`     | Site-local unicast (deprecated) |
| `FF00::/8`      | Multicast                       |

## EUI-64 formation

Builds a 64-bit interface ID from a 48-bit MAC address:

* Insert `0xfffe` between the two halves of the MAC.
* Flip the seventh bit (universal/local flag) to 1.

## Multicast

**Multicast address:** `FF` (8 bits) / Flags (4) / Scope (4) / Group ID (112)

**Flags (000T):** T = 0 well-known, T = 1 transient

**Scopes**

| Value | Scope              |
| ----- | ------------------ |
| 1     | Interface-local    |
| 2     | Link-local         |
| 4     | Admin-local        |
| 5     | Site-local         |
| 8     | Organization-local |
| E     | Global             |

### Well-known multicast addresses

| Address                    | Group                  | Scope           |
| -------------------------- | ---------------------- | --------------- |
| `FF01:0:0:0:0:0:0:1`       | All Nodes Addresses    | Interface-local |
| `FF02:0:0:0:0:0:0:1`       | All Nodes Addresses    | Link-local      |
| `FF01:0:0:0:0:0:0:2`       | All Routers Addresses  | Interface-local |
| `FF02:0:0:0:0:0:0:2`       | All Routers Addresses  | Link-local      |
| `FF05:0:0:0:0:0:0:2`       | All Routers Addresses  | Site-local      |
| `FF02:0:0:0:0:1:FFXX:XXXX` | Solicited-Node Address | Link-local      |
| `FF02:0:0:0:0:0:0:4`       | DVMRP Routers          | Link-local      |
| `FF02:0:0:0:0:0:0:5`       | OSPFIGP                | Link-local      |
| `FF02:0:0:0:0:0:0:6`       | OSPFIGP DRs            | Link-local      |
| `FF02:0:0:0:0:0:0:9`       | RIP Routers            | Link-local      |
| `FF02:0:0:0:0:0:0:D`       | All PIM Routers        | Link-local      |
| `FF02:0:0:0:0:0:0:16`      | All MLDv2 Routers      | Link-local      |
| `FF02:0:0:0:0:0:1:2`       | All DHCP Agents        | Link-local      |
| `FF05:0:0:0:0:0:1:3`       | All DHCP Servers       | Site-local      |
| `FF0X:0:0:0:0:0:0:101`     | Network Time Protocol  | Variable scope  |

## Extension headers

Extension headers are chained using the Next Header (NH) field:

```
IPv6 Header (NH = TCP)     -> TCP Header + Data
IPv6 Header (NH = Routing) -> Routing Header (NH = TCP)      -> TCP Header + Data
IPv6 Header (NH = Routing) -> Routing Header (NH = Fragment) -> Fragment Header (NH = TCP) -> TCP Header + Data
```

| Header (NH value)                   | Purpose                                                                           |
| ----------------------------------- | --------------------------------------------------------------------------------- |
| Hop-by-hop Options (0)              | Carries additional information which must be examined by every router in the path |
| Routing (43)                        | Provides source routing functionality                                             |
| Fragment (44)                       | Included when a packet has been fragmented by its source                          |
| Encapsulating Security Payload (50) | Provides payload encryption (IPsec)                                               |
| Authentication Header (51)          | Provides packet authentication (IPsec)                                            |
| Destination Options (60)            | Carries additional information which pertains only to the recipient               |

### IPv6 option types (8 bits, 3 fields)

| Field         | Values                                                                                                          |
| ------------- | --------------------------------------------------------------------------------------------------------------- |
| act (2 bits)  | `00` skip over option, `01` silently discard, `10` discard and send ICMP, `11` discard and send ICMP if unicast |
| chg (1 bit)   | `0` option data does not change en route, `1` option data may change en route                                   |
| rest (5 bits) | The rest of the option type                                                                                     |

## IPv6 Next Header values

| Value | Header / protocol                          |
| ----- | ------------------------------------------ |
| 041   | IPv6                                       |
| 000   | IPv6 Hop-by-Hop Option                     |
| 060   | Destination Options for IPv6               |
| 043   | Routing Header for IPv6                    |
| 044   | Fragment Header for IPv6                   |
| 051   | Authentication Header (AH)                 |
| 050   | Encap Security Payload (ESP)               |
| 059   | No Next Header for IPv6                    |
| 002   | Internet Group Management (IGMP)           |
| 006   | Transmission Control (TCP)                 |
| 017   | User Datagram (UDP)                        |
| 046   | Reservation Protocol (RSVP)                |
| 047   | General Routing Encapsulation (GRE)        |
| 055   | IP Mobility (MOBILE)                       |
| 058   | ICMP for IPv6 (ICMPv6)                     |
| 089   | OSPFIGP                                    |
| 094   | IP-within-IP Encapsulation Protocol (IPIP) |
| 103   | Protocol Independent Multicast (PIM)       |
| 135   | Mobility Header                            |

## Ethernet types

| EtherType | Protocol                  |
| --------- | ------------------------- |
| 0800      | IPv4                      |
| 0806      | ARP                       |
| 8035      | Reverse ARP               |
| 86DD      | IPv6                      |
| 8847      | MPLS Unicast              |
| 8848      | MPLS Multicast            |
| 8863      | PPPoE (Discovery stage)   |
| 8864      | PPPoE (PPP session stage) |

## ICMPv6

### Error messages (types 0-127)

| Type | Message                 | Codes                                                                                                                                                               |
| ---: | ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|    1 | Destination Unreachable | <p>0 no route to destination<br>1 communication with destination administratively prohibited<br>2 (not assigned)<br>3 address unreachable<br>4 port unreachable</p> |
|    2 | Packet Too Big          |                                                                                                                                                                     |
|    3 | Time Exceeded           | <p>0 hop limit exceeded in transit<br>1 fragment reassembly time exceeded</p>                                                                                       |
|    4 | Parameter Problem       | <p>0 erroneous header field<br>1 unrecognized Next Header type<br>2 unrecognized IPv6 option</p>                                                                    |

### Informational messages (types 128-255)

| Type | Message                              |
| ---: | ------------------------------------ |
|  128 | Echo Request                         |
|  129 | Echo Reply                           |
|  130 | Multicast Listener Query             |
|  131 | Multicast Listener Report            |
|  132 | Multicast Listener Done              |
|  133 | Router Solicitation                  |
|  134 | Router Advertisement                 |
|  135 | Neighbor Solicitation                |
|  136 | Neighbor Advertisement               |
|  137 | Redirect Message                     |
|  138 | Router Renumbering                   |
|  139 | ICMP Node Information Query          |
|  140 | ICMP Node Information Response       |
|  143 | Version 2 Multicast Listener Report  |
|  144 | Home Agent Address Discovery Request |
|  145 | Home Agent Address Discovery Reply   |
|  146 | Mobile Prefix Solicitation           |
|  147 | Mobile Prefix Advertisement          |

## Transition mechanisms

**Dual stack:** Transporting IPv4 and IPv6 across an infrastructure simultaneously.

**Tunneling:** IPv6 traffic is encapsulated into IPv4 using IPv6-in-IP, UDP (Teredo), or Intra-Site Automatic Tunnel Addressing Protocol (ISATAP).

**Translation:** Stateless IP/ICMP Translation (SIIT) translates IP header fields. NAT Protocol Translation (NAT-PT) maps between IPv6 and IPv4 addresses.
