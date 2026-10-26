# linux intrusion discovery

{% hint style="info" %}
Source: _Intrusion Discovery Cheat Sheet v2.0 for Linux_, SANS Institute ([sans.org](http://www.sans.org/), [isc.sans.org](http://isc.sans.org/)).
{% endhint %}

## What to use this sheet for

On a periodic basis (daily, weekly, or each time you log on to a system you manage), run through these quick steps to look for anomalous behaviour that might be caused by a computer intrusion. Each command runs locally on the system.

{% hint style="warning" %}
If you spot anomalous behaviour, **do not panic.** Your system may or may not have come under attack. Contact the Incident Handling Team immediately to report the activity and get further assistance.
{% endhint %}

## Unusual processes and services

Get familiar with the "normal" processes for the machine, then look for unusual ones, focusing on processes with root (UID 0) privileges.

```bash
# Look at all running processes
ps -aux

# Investigate an unfamiliar process (shows all files and ports it uses)
lsof -p [pid]

# See which services are enabled at various runlevels
chkconfig --list
```

## Unusual files

```bash
# Unusual SUID root files (requires knowledge of normal SUID files)
find / -uid 0 -perm -4000 -print

# Unusual large files (greater than 10 MB; requires knowledge of normal large files)
find / -size +10000k -print

# Files named with dots and spaces, used to camouflage files
find / -name " " -print
find / -name ".. " -print
find / -name ". " -print
```

### Verify package integrity

On a Linux machine with RPM (Red Hat, Mandrake, etc.), verify packages. This checks size, MD5 sum, permissions, type, owner and group of each file against the RPM database. Pay special attention to changes in `/sbin`, `/bin`, `/usr/sbin` and `/usr/bin`.

```bash
rpm -Va | sort
```

Output codes:

| Code | Meaning                    |
| ---- | -------------------------- |
| S    | File size differs          |
| M    | Mode differs (permissions) |
| 5    | MD5 sum differs            |
| D    | Device number mismatch     |
| L    | readLink path mismatch     |
| U    | User ownership differs     |
| G    | Group ownership differs    |
| T    | Modification time differs  |

Also look for processes running out of, or accessing, files that have been unlinked (link count zero). An attacker may be hiding data in, or running a backdoor from, such files:

```bash
lsof +L1
```

## Unusual network usage

```bash
# Unusual port listeners
netstat -nap

# More detail about processes listening on ports
lsof -i

# Unusual ARP entries (IP-to-MAC mappings that aren't correct for the LAN)
arp -a

# Promiscuous mode, which might indicate a sniffer
# (ifconfig is unreliable on Linux 2.4; use ip link)
ip link | grep PROMISC
```

These require knowledge of which TCP/UDP ports normally listen and which addresses belong on the LAN.

## Unusual scheduled tasks

```bash
# Cron jobs scheduled by root and other UID 0 accounts
crontab -u root -l

# System-wide cron jobs
cat /etc/crontab
ls /etc/cron.*
```

## Unusual accounts

```bash
# New accounts in /etc/passwd, sorted by UID (watch for UID < 500)
sort -nk3 -t: /etc/passwd | less

# Unexpected UID 0 accounts
egrep ':0+:' /etc/passwd

# On systems using multiple authentication methods
getent passwd | egrep ':0+:'

# Orphaned files, a sign of a deleted attacker account
find / -nouser -print
```

## Unusual log entries

Look through system log files for suspicious events, including:

* "entered promiscuous mode"
* A large number of authentication or login failures from local or remote access tools (telnetd, sshd, etc.)
* RPC programs with a log entry containing a large number (> 20) of strange characters (such as `^PM-^PM-^PM...`)
* For web servers: a larger-than-normal number of Apache logs saying "error"
* Reboots and/or application restarts

## Other unusual items

```bash
# Sluggish system performance: look at the load average
uptime

# Excessive memory use
free

# Sudden decreases in available disk space
df
```

## Additional supporting tools

{% hint style="warning" %}
The SANS Institute is not responsible for creating, distributing, warranting or supporting any of these tools. Each is a free download.
{% endhint %}

* **Chkrootkit** looks for anomalies introduced by user-mode and kernel-mode rootkits ([chkrootkit.org](http://www.chkrootkit.org/)).
* **Tripwire** looks for changes to critical system files ([tripwire.org](http://www.tripwire.org/); free for Linux for non-commercial use).
* **AIDE** looks for changes to critical system files.
* The **Bastille** script provides automated security hardening for Linux ([bastille-linux.org](http://www.bastille-linux.org/)).
* The **Center for Internet Security** publishes a free Linux hardening guide ([cisecurity.org](http://www.cisecurity.org/)).
