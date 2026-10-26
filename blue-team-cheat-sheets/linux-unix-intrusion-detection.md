# linux unix intrusion detection

{% hint style="info" %}
Source: **IRM #3 Unix/Linux Intrusion Detection** (Live analysis on a suspected system), Incident Response Methodology by CERT Société Générale (IRM author: Cédric Pernet, v1.3). [cert.societegenerale.com](http://cert.societegenerale.com/)
{% endhint %}

## 1. Preparation

* Physical access to the suspicious system should be offered to the forensic investigator.
* A physical copy of the hard disk might be necessary for forensic and evidence purposes.
* Good knowledge of the usual network activity is needed. Keep a file in a secure place describing the usual port activity, to compare with the current state.
* Good knowledge of the usual services is needed. Ask a Unix/Linux expert for assistance when applicable.
* Keep a regularly updated list of all critical files (especially SUID and GUID files), stored securely off the network or even on paper, so you can separate usual SUID files from unusual ones.
* Have a map of your usual port activity and traffic rules.

## 2. Identification

{% hint style="warning" %}
A rootkit might change your results for everything in this process, especially the running-process checks.
{% endhint %}

### Unusual accounts

Look for any suspicious entry in `/etc/passwd`, especially with UID 0. Also check `/etc/group` and `/etc/shadow`.

### Unusual services

```bash
# Enabled services (Linux)
chkconfig --list

# Running processes (pay attention to UID 0)
ps -aux
lsof -p [pid]   # on unknown processes
```

### Unusual files

```bash
# Unusual files in /proc and /tmp (a favourite place to store data or malicious binaries)
# SUID and GUID files
find / -uid 0 \( -perm -4000 -o -perm 2000 \) -print

# Weird file names starting with ". ", ".. " or " "
find / -name ". *" -print
find / -name ".. *" -print
find / -name " *" -print

# Large files (here, over 10 MB)
find / -size +10MB -print

# Processes running from or to files that have been unlinked
lsof +L1

# Orphaned files left by a deleted attacker account
find / \( -nouser -o -nogroup \) -print

# Known rootkits
rkhunter
```

### File hashes

Verify MD5 hashes of binaries in `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin` (use AIDE or similar):

```bash
rpm -Va | sort        # RPM systems
pkg_chk -vn           # Solaris
debsums -ac           # Debian
```

{% hint style="warning" %}
Verifying hashes will probably change all file timestamps. Do this only after all other investigations are done and you are willing to alter this data.
{% endhint %}

### Unusual network activity

```bash
# Promiscuous mode / sniffers (prefer ip link to ifconfig)
ip link          # look for the PROMISC flag

# Port activity
netstat -nap
lsof -i

# Unusual MAC entries on the LAN
arp -a
```

Also look at the kernel log files for interfaces entering promiscuous mode, such as "kernel: device eth0 entered promiscuous mode", and for any unexpected IP address on the network.

### Unusual automated tasks

```bash
# Cron jobs scheduled by root (UID 0); pay attention to /etc/cron.allow
crontab -u root -l

# System-wide cron jobs
cat /etc/crontab
ls -la /etc/cron.*
```

### Unusual log entries

Almost all logs are under `/var/log`. Main files:

| File                                   | Contents                     |
| -------------------------------------- | ---------------------------- |
| `/var/log/messages`                    | General messages and system  |
| `/var/log/auth.log`, `/var/log/secure` | Authentication logs          |
| `/var/log/kern.log`                    | Kernel logs                  |
| `/var/log/cron.log`                    | Cron (crond) logs            |
| `/var/log/maillog`                     | Mail server logs             |
| `/var/log/httpd/`                      | Apache access and error logs |
| `/var/log/boot.log`                    | System boot log              |
| `/var/log/mysqld.log`                  | MySQL server log             |
| `/var/log/utmp`, `/var/log/wtmp`       | Login records                |

Use `cat` and `grep` to search, e.g. `cat /var/log/httpd/access.log | grep "GET /signup.jsp"`. Look for:

* A huge number of authentication/login failures from local or remote access tools (sshd, ftpd, etc.)
* RPC programs with a log entry containing a large number of strange characters
* A huge number of Apache logs mentioning "error"
* Reboots (hardware) and restarts of applications (software)

### Unusual kernel log entries

```bash
dmesg      # kernel log
lsmod      # loaded modules
lspci      # hardware
```

## 3. Containment

* **If critical and cannot be disconnected:** back up all important data (bit-by-bit physical copy of the whole hard disk) and make a copy of the memory (RAM) for later investigation.
* **If not critical and can be disconnected:** shut the machine down the hard way by removing the power plug (hold the off button on a laptop).
* Start offline investigations right away if the identification step gives no result but the system is still suspected of being compromised.

## 4. Remediation

Temporarily remove all access to the accounts involved in the incident, and remove all fraudulent files.

## 5. Recovery

Once the system has been penetrated, the best practice is to **reinstall completely and apply all security fixes**.

If that cannot be applied:

* Find all files used by the attacker, including deleted files (use forensic tools such as The Sleuth Kit / Autopsy), and evaluate the threat from their functionality.
* Change all account passwords; users should use passwords with upper/lower case, special characters, numbers, at least 7 characters.
* Check the integrity of all stored data using MD5 hashes.
* Restore all binaries that could have been changed (for example `/bin/su`).
* Apply fixes when applicable, to prevent the same intrusion if the attacker used a known vulnerability.
* Check all files accessed recently, check the log files, and more generally find how the attacker got in. Consider all leads; if no computer proof is found, remember it could be an insider.

## 6. Aftermath

### Report

A crisis report should be written and made available to all actors, describing initial detection, actions and timelines, what went right, what went wrong, and incident cost.

### Capitalize

Define actions to improve the Unix/Linux intrusion detection management processes, to capitalise on this experience.
