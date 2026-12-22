# Debian 13 hardening guide

Reusable operating system and kernel security configuration for Debian 13 systems. Adapt the administrator account and network access rules to your environment.

## 1. Install security packages

```bash
sudo apt update
sudo apt install nftables fail2ban python3-systemd auditd apparmor unattended-upgrades
```

## 2. Harden SSH

Ensure your administrator account has a working SSH public key and sudo access. Keep your existing SSH session open while testing a second session.

Create `/etc/ssh/sshd_config.d/00-hardening.conf`.

```sshconfig
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
HostbasedAuthentication no
GSSAPIAuthentication no

AllowUsers admin
MaxAuthTries 3
MaxSessions 3
LoginGraceTime 20
ClientAliveInterval 300
ClientAliveCountMax 2
UseDNS no

X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
PermitTunnel no
DisableForwarding yes

Banner /etc/ssh/banner
```

Create `/etc/ssh/banner`.

```text
Authorized access only.
Authentication attempts are logged.
Disconnect if you are not authorized to use this system.
```

Validate the effective configuration before reloading. Existing drop-ins can take precedence over these values.

```bash
sudo sshd -t
sudo sshd -T | grep -E '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|allowusers|disableforwarding) '
sudo systemctl reload ssh
```

Keep password-protected sudo for the administrator account. Confirm that there is no unintended `NOPASSWD` rule with `sudo visudo -c` and `sudo -l`.

## 3. Host firewall with nftables

The following example permits SSH from a trusted administrator IPv4 address or subnet. Replace `<TRUSTED_ADMIN_IPV4_OR_CIDR>` before applying it. If you administer the host over IPv6, add an equivalent IPv6 rule. Retain console access or a working management session while testing firewall changes.

Create `/etc/nftables.conf`, merging any existing firewall configuration that the host needs.

```nft
#!/usr/sbin/nft -f

define management_ipv4 = <TRUSTED_ADMIN_IPV4_OR_CIDR>

table inet hostfw
delete table inet hostfw

table inet hostfw {
    chain input {
        type filter hook input priority 10;
        policy drop;

        ct state invalid drop
        ct state established,related accept
        iifname "lo" accept

        ip protocol icmp accept
        meta l4proto ipv6-icmp accept
        udp sport 67 udp dport 68 accept
        udp sport 547 udp dport 546 accept

        # SSH from the trusted management address or subnet
        ip saddr $management_ipv4 tcp dport 22 accept

        counter drop
    }

    chain output {
        type filter hook output priority 0;
        policy accept;
    }
}
```

Add explicit input rules for any other services the host needs to provide.

```bash
sudo nft -c -f /etc/nftables.conf
sudo nft -f /etc/nftables.conf
sudo systemctl enable --now nftables
sudo nft list table inet hostfw
```

This manages a dedicated host firewall table without flushing other tables. If the host routes traffic between networks, review its forwarding policy separately.

## 4. Fail2ban

Create `/etc/fail2ban/jail.d/sshd.local`.

```ini
[sshd]
enabled = true
backend = systemd
banaction = nftables
port = 22
maxretry = 5
findtime = 10m
bantime = 1h
```

Create `/etc/fail2ban/fail2ban.d/99-journald.local`.

```ini
[DEFAULT]
logtarget = SYSTEMD-JOURNAL
```

```bash
sudo systemctl enable --now fail2ban
sudo fail2ban-client -t
sudo fail2ban-client reload
sudo fail2ban-client set logtarget SYSTEMD-JOURNAL
sudo fail2ban-client status sshd
sudo fail2ban-client get logtarget
```

If an existing jail reads the Fail2ban log file, update its log source before switching to journald.

## 5. Kernel hardening

Create `/etc/sysctl.d/99-hardening.conf`.

```ini
# Kernel information exposure
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1

# Process protection
kernel.yama.ptrace_scope = 1

# Restrict unprivileged performance events and eBPF
kernel.perf_event_paranoid = 3
kernel.unprivileged_bpf_disabled = 2

# Filesystem protection
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
fs.suid_dumpable = 0

# ASLR
kernel.randomize_va_space = 2

# IPv4 protection
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.tcp_syncookies = 1

# IPv6 protection
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
```

```bash
sudo sysctl -p /etc/sysctl.d/99-hardening.conf
sysctl kernel.unprivileged_bpf_disabled kernel.perf_event_paranoid
```

These settings restrict unprivileged eBPF access and performance event use. Review compatibility if the system requires profiling or kernel instrumentation.

## 6. AppArmor and Auditd

```bash
sudo systemctl enable --now apparmor auditd
sudo aa-status
sudo auditctl -s
sudo auditctl -l
```

To make audit events available in the systemd journal, enable the kernel audit journal socket. Auditd continues recording its local audit trail.

```bash
sudo systemctl enable --now systemd-journald-audit.socket
sudo systemctl restart systemd-journald.service
systemctl is-active systemd-journald.service systemd-journald-audit.socket auditd
```

Review the audit event types without printing their full contents.

```bash
sudo journalctl _TRANSPORT=audit --since '15 minutes ago' -o json --no-pager |
  python3 -c 'import json,sys,collections; print(collections.Counter(json.loads(l).get("_AUDIT_TYPE_NAME","unknown") for l in sys.stdin))'
```

## 7. Automatic security updates

Configure `/etc/apt/apt.conf.d/20auto-upgrades`.

```conf
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutoCleanInterval "7";
```

Review the permitted origins in `/etc/apt/apt.conf.d/50unattended-upgrades` so security updates for the installed Debian release are enabled.

```bash
sudo systemctl enable --now apt-daily.timer apt-daily-upgrade.timer
sudo unattended-upgrade --dry-run
systemctl list-timers 'apt-daily*'
```

### Report upgrades and reboot requirements

Create `/usr/local/sbin/log-apt-upgrade-status`.

```sh
#!/bin/sh
result=${SERVICE_RESULT:-unknown}

case "$result" in
    success)
        logger -t apt-upgrade-status -p daemon.info \
            'Daily APT upgrade check completed successfully'
        ;;
    *)
        logger -t apt-upgrade-status -p daemon.err \
            "Daily APT upgrade check failed: $result"
        ;;
esac

if [ -f /run/reboot-required ]; then
    logger -t apt-upgrade-status -p daemon.warning \
        'Reboot required: /run/reboot-required is present'
fi
```

Create `/etc/systemd/system/apt-daily-upgrade.service.d/60-log-status.conf`.

```ini
[Service]
ExecStopPost=-/usr/local/sbin/log-apt-upgrade-status
```

```bash
sudo chmod 0755 /usr/local/sbin/log-apt-upgrade-status
sudo systemctl daemon-reload
sudo systemctl start apt-daily-upgrade.service
sudo journalctl -t apt-upgrade-status --since '5 minutes ago' --no-pager
```

## 8. Verify host hardening

```bash
sudo sshd -t
sudo nft list table inet hostfw
sudo fail2ban-client status sshd
sudo fail2ban-client get logtarget
sudo aa-status
sudo auditctl -s
systemctl --failed
systemctl is-active nftables fail2ban auditd apparmor apt-daily-upgrade.timer
sysctl kernel.kptr_restrict kernel.dmesg_restrict kernel.yama.ptrace_scope
sysctl kernel.perf_event_paranoid kernel.unprivileged_bpf_disabled
ss -lntu
test ! -f /run/reboot-required || echo 'Reboot required'
```

Check network reachability from an authorized administration host and confirm that only intended services are accessible. Review the system journal and audit log for security events.
