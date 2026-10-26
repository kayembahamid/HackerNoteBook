# gpg firefox iptables

{% hint style="info" %}
The compiler's notes on GPG4Win encryption, a Firefox SSH/SOCKS proxy, and additional iptables recipes.
{% endhint %}

## GPG4Win

```
# 1. Encrypt a file for a recipient using their public key
gpg --encrypt -r Bob myFile.txt
#   --armor       ASCII armor
#   --output      set output filename
#   --symmetric   use a passphrase to encrypt/decrypt

# 2. Decrypt
gpg --decrypt my-file.gpg          # optionally --output

# 3. Sign
gpg --armor --sign my-file.txt     # these can be combined

# 4. Key creation
gpg --gen-key
gpg --edit-key bob                 # edit the current key

# 5. Import keys
gpg --import d:\temp\pubKeybob.asc
gpg --import d:\temp\my-sec.gpg

# 6. List keys
gpg -kv                            # public keys
gpg --list-keys

# 7. Export public key
gpg --armor --output pub.asc --export Chris
#   --export-secret-keys

# 8. Sign a key so it is accepted
gpg --sign-key email@example.com

# 9. Send back a signed key
gpg --export --armor email@example.com

# 10. Encrypt and sign a message for sending
gpg --encrypt --sign --armor -r person@email.com name_of_file
```

## iptables recipes

### Display

```bash
iptables -L -n -v
iptables -n -L -v --line-numbers
iptables -L INPUT -n -v
iptables -L OUTPUT -n -v --line-numbers
```

### Service control and saving

```bash
service iptables start | stop | restart
iptables -F                                  # flush all rules
iptables -D INPUT 4                           # delete a rule by line number
iptables -I INPUT 2 -s 202.54.1.2 -j DROP     # insert a rule (drops from 202.54.1.2)

# Save / restore (CentOS / RHEL / Fedora)
service iptables save
iptables-restore < /root/my.active.firewall.rules
service iptables restart
```

### Default-deny base install

```bash
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

iptables -A INPUT -m state --state NEW,ESTABLISHED -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

# Log then drop everything that reaches the end
iptables -N LOGGING
iptables -A INPUT -j LOGGING
iptables -A LOGGING -m limit --limit 2/min -j LOG --log-prefix "IPTables-Dropped: " --log-level 4
iptables -A LOGGING -j DROP
```

### A minimal allow set

```bash
iptables -F
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -p tcp --sport 80 -j ACCEPT
iptables -A INPUT -p udp --sport 53 -j ACCEPT
iptables -A INPUT -j DROP
iptables -A OUTPUT -j ACCEPT
iptables-save > /etc/iptables.rules
```

See the full [Iptables](file:///2406217/linux-unix/iptables.md) reference.

## ngrep + mergecap

```bash
for i in *; do ngrep -W byline -O /tmp/pcapname$i.pcap -qI $i host 1.2.3.4; done
cd /tmp
mergecap -w newpcapname.pcap srcPcap*
```
