# ssh forwarding

{% hint style="info" %}
Source: _SSH Cheat Sheet_. SSH has several features useful during pentesting and auditing; this page is a reminder of the syntax for the most useful ones. It supplements, rather than replaces, the SSH man page.
{% endhint %}

## SOCKS proxy (dynamic forwarding)

Set up a SOCKS proxy on `127.0.0.1:1080` that lets you pivot through the remote host (`10.0.0.1`):

```bash
# Command line
ssh -D 127.0.0.1:1080 10.0.0.1
```

```
# ~/.ssh/config
Host 10.0.0.1
    DynamicForward 127.0.0.1:1080
```

You can then use `tsocks` or similar to run non-SOCKS-aware tools against hosts reachable from `10.0.0.1`:

```bash
tsocks rdesktop 10.0.0.2
```

## Local forwarding

Make services on the remote network accessible to your host via a local listener.

{% hint style="warning" %}
You need to be root to bind to a TCP port below 1024. The examples below use higher ports.
{% endhint %}

### Example 1: bind to loopback only

The service on the remote host's TCP port 1521 becomes reachable by connecting to port 10521 on the SSH client system:

```bash
# Command line
ssh -L 127.0.0.1:10521:127.0.0.1:1521 user@10.0.0.1
```

```
# ~/.ssh/config
LocalForward 127.0.0.1:10521 127.0.0.1:1521
```

### Example 2: bind to all interfaces

The same, but other hosts on the same network as the SSH client can also connect to the remote service. This can be insecure.

```bash
# Command line
ssh -L 0.0.0.0:10521:127.0.0.1:1521 10.0.0.1
```

```
# ~/.ssh/config
LocalForward 0.0.0.0:10521 127.0.0.1:1521
```
