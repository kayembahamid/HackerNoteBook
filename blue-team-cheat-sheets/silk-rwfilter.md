# silk rwfilter

{% hint style="info" %}
Source: SiLK (System for Internet-Level Knowledge) NetFlow tools reference sheet. SiLK is developed by the CERT NetSA team at Carnegie Mellon University.
{% endhint %}

SiLK tools are chained together: `rwfilter` pulls and filters flow records, then `rwstats`, `rwcount`, `rwcut`, `rwsort` and `rwuniq` summarise, print and sort them.

```bash
rwfilter --start-date=2005/03/01:00 --type=all --protocol=6 --dport=25 --pass=stdout \
  | rwstats --fields=sip --count=20 --top --flows
```

## rwfilter

```
rwfilter [input] [selection] [partition] [output] [other]
```

### Input parameters

| Parameter        | Example      | Description                                         |
| ---------------- | ------------ | --------------------------------------------------- |
| `--input-pipe`   | `stdin`      | Read SiLK flow records from a pipe                  |
| `--data-rootdir` | `/data`      | Root of data repository (default)                   |
| `--xargs`        | `mylist.txt` | File holding list of filenames to pull records from |
| (file name)      | `infile.raw` | Name of file containing previously extracted data   |

### Selection parameters

| Parameter      | Example               | Description                                 |
| -------------- | --------------------- | ------------------------------------------- |
| `--start-date` | `2005/03/01:00`       | First hour of data to examine               |
| `--end-date`   | `2005/03/20:23`       | Final hour of data to examine               |
| `--class`      | `all`                 | Sensor class to select data within times    |
| `--type`       | `inweb,in,outweb,out` | Type of data within class and times         |
| `--flowtypes`  | `c1/in,c2/all`        | Process data of specified classes and types |
| `--sensor`     | `1-5`                 | Sensor used to collect data                 |

### Partitioning parameters

| Parameter       | Example        | Description                                                                  |
| --------------- | -------------- | ---------------------------------------------------------------------------- |
| `--protocol`    | `6`            | Which protocol number to filter (6 = TCP, 17 = UDP, 1 = ICMP)                |
| `--packets`     | `1-3`          | Filter flow records within the specified range of packet counts              |
| `--flags-all`   | `R/SRF`        | Filter flow records that have the specified flags set and not set (TCP only) |
| `--saddress`    | `10.2.1.3,237` | Filter flow records for source address                                       |
| `--daddress`    | `10.2.1.3-5`   | Like `--saddress`, but for destination                                       |
| `--any-address` | `10.2.1.x`     | Like `--saddress`, but for either source or destination                      |
| `--sport`       | `0-1023`       | Filter flow records for source port                                          |
| `--dport`       | `25`           | Like `--sport`, but for destination port                                     |
| `--aport`       | `80,8080`      | Like `--sport`, but for either source or destination                         |

### Output parameters

| Parameter      | Example           | Description                                                                     |
| -------------- | ----------------- | ------------------------------------------------------------------------------- |
| `--pass`       | `stdout`          | Send SiLK flow records matching the partitioning parameters to a pipe or file   |
| `--fail`       | `faildata.raw`    | Like `--pass`, but for records failing to match                                 |
| `--all-dest`   | `infile.raw`      | Like `--pass`, but all records                                                  |
| `--print-stat` |                   | Print count (default, to stderr) of records passing and failing                 |
| `--print-vol`  | `outflow-vol.txt` | Print counts of flows/bytes/packets read, passing and failing to the named file |
| `--max-pass`   | `20`              | Maximum number of records to return as matching the partitioning parameters     |

### Other parameters

| Parameter           | Description                                                    |
| ------------------- | -------------------------------------------------------------- |
| `--dry-run`         | Check parameters for legality without actually processing data |
| `--help`            | Print description of rwfilter and its parameters               |
| `--print-filenames` | Print name of each input file as it is processed               |
| `--print-missing`   | Print names of missing input files to stderr                   |
| `--version`         | Print version of rwfilter being used                           |
| `--threads`         | Specify number of threads to be used in filtering              |
| `--ip-version`      | Specify whether IPv6 or IPv4 (the default) will be used        |

## rwstats

```bash
rwstats --fields=protocol --count=20 --top --flows filterfile.rwf
```

| Parameter                                                                                      | Description                                                                                                        |
| ---------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `--overall-stats`                                                                              | Print minima, maxima, quartiles and interval count statistics for bytes, packets and bytes/packet across all flows |
| `--detail-proto-stats`                                                                         | Print overall statistics for each of the specified protocols. List protocols or ranges separated by commas         |
| `--fields`                                                                                     | Use the indicated fields as the key                                                                                |
| `--sip`                                                                                        | Use the source address as the key                                                                                  |
| `--dip`                                                                                        | Use the destination address as the key                                                                             |
| `--flows`                                                                                      | Use the flow record count as the value                                                                             |
| `--packets`                                                                                    | Use the packet count as the value                                                                                  |
| `--bytes`                                                                                      | Use the byte count as the value                                                                                    |
| `--count`                                                                                      | Print the specified number of key/value pairs                                                                      |
| `--percentage`                                                                                 | Print key/value pairs where the value is greater than this percentage of the total value                           |
| `--top`                                                                                        | Print the top N keys and their values                                                                              |
| `--bottom`                                                                                     | Print the bottom N keys and their values                                                                           |
| `--no-titles`, `--no-columns`, `--column-separator`, `--delimited`, `--integer-ips`, `--pager` | Output formatting                                                                                                  |
| `--output-path`                                                                                | Specify path to send output                                                                                        |
| `--copy-input`                                                                                 | Specify stream to which to send a copy of the input                                                                |

## rwcount

```bash
rwcount --bin-size=3600 filterfile.rwf
```

| Parameter                       | Description                          |
| ------------------------------- | ------------------------------------ |
| `--bin-size`                    | Number of seconds per bin            |
| `--load-scheme`                 | How data fills bins                  |
| `--skip-zeroes`                 | Do not print empty bins              |
| `--epoch-slots`                 | Print slots using epoch time         |
| `--start-epoch`                 | Start printing from this time period |
| `--output-path`, `--copy-input` | As for rwstats                       |

## rwcut

```bash
rwcut --fields=1-9 filterfile.rwf
```

| Parameter                                | Description                    |
| ---------------------------------------- | ------------------------------ |
| `--fields`                               | Choose which fields to print   |
| `--integer-ips`                          | Print IP addresses as integers |
| `--num-recs`, `--start-rec`, `--end-rec` | Record selection               |
| `--icmp-type`                            | Print ICMP type and code       |
| `--delimited`                            | Choose delimiter               |
| `--output-path`, `--copy-input`          | As for rwstats                 |

### Arguments for the `--fields` parameter

| Field number | Field name                 | Description                                               |
| -----------: | -------------------------- | --------------------------------------------------------- |
|            1 | `sIP`, `sip`               | Source IP address for flow record                         |
|            2 | `dIP`, `dip`               | Destination IP address for flow record                    |
|            3 | `sPort`, `sport`           | Source port (or ICMP type) for flow record (or 0)         |
|            4 | `dPort`, `dport`           | Destination port (or ICMP code) for flow record (or 0)    |
|            5 | `protocol`                 | Protocol number for flow record                           |
|            6 | `packets`, `pkts`          | Number of packets in flow                                 |
|            7 | `bytes`                    | Number of bytes in flow                                   |
|            8 | `flags`                    | Logical OR of TCP flag fields of flow (or blank)          |
|            9 | `sTime`, `stime`           | Start date and time of flow (in seconds)                  |
|           10 | `dur`                      | Duration of flow (in seconds)                             |
|           11 | `eTime`, `etime`           | End date and time of flow (in seconds)                    |
|           12 | `sensor`                   | Sensor that collected flow                                |
|           13 | `in`                       | Input interface on sensor (currently unused)              |
|           14 | `out`                      | Output interface on sensor (currently unused)             |
|           15 | `nhIP`                     | Next hop IP address (currently used only for annotations) |
|           16 | `stype`                    | Source group of IP addresses (pmap required)              |
|           17 | `dtype`                    | Destination group of IP addresses (pmap required)         |
|           18 | `scc`                      | Source country code (pmap required)                       |
|           19 | `dcc`                      | Destination country code (pmap required)                  |
|           20 | `class`                    | Class of sensor that collected flow                       |
|           21 | `type`                     | Type of flow for this sensor class                        |
|           22 | `sTime+msec`, `stime+msec` | Start date and time of flow (in milliseconds)             |
|           23 | `eTime+msec`, `etime+msec` | End date and time of flow (in milliseconds)               |
|           24 | `dur+msec`                 | Duration of flow (in milliseconds)                        |
|           25 | `icmpTypeCode`             | ICMP type and code values                                 |
|           26 | `InitialFlags`             | TCP flags in initial packet                               |
|           27 | `SessionFlags`             | TCP flags in remaining packets                            |
|           28 | `attributes`               | Constants for termination conditions                      |
|           29 | `application`              | Standard port for application that produced traffic       |

## rwsort

```bash
rwsort --fields=1,3 --output=sorted.rwf unsorted1.rwf unsorted2.rwf
```

| Parameter           | Description                                               |
| ------------------- | --------------------------------------------------------- |
| `--fields`          | Key fields for sorting (required)                         |
| `--output-path`     | Output location, defaults to stdout                       |
| `--input-pipe`      | Input location, defaults to stdin                         |
| `--presorted-input` | Assume input has already been sorted with the same fields |
| `--temp-directory`  | Store temporary files here while sorting                  |

## rwuniq

```bash
rwuniq --fields=1-9 filterfile.rwf
```

| Parameter                       | Description                                                                     |
| ------------------------------- | ------------------------------------------------------------------------------- |
| `--fields`                      | Fields to use as key                                                            |
| `--flows`                       | Count flows per key                                                             |
| `--bytes`                       | Count bytes per key                                                             |
| `--packets`                     | Count packets per key                                                           |
| `--sip-distinct`                | Count number of distinct source addresses per key                               |
| `--dip-distinct`                | Count number of distinct destination addresses per key                          |
| `--presorted-input`             | Reduce memory requirements for presorted flow records                           |
| `--sort-output`                 | Produce results in sorted order, using the `--fields` parameter as the sort key |
| `--output-path`, `--copy-input` | As for rwstats                                                                  |
