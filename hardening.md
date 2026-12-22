# Debian 13 hardening guide

Reusable security configuration for Debian 13 systems. The examples include optional Tailscale and Kubernetes worker settings. Replace the example usernames, interface names and addresses with those for your environment.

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

The following example assumes Tailscale is already connected and SSH over it works. The addresses are placeholders for the control-plane and local worker Tailscale IPv4 addresses. Applying an incorrect firewall can lock out remote access, so retain a VPS console or another working management session.

Create `/etc/nftables.conf`, merging any existing firewall configuration that the host needs.

```nft
#!/usr/sbin/nft -f

define control_plane = 100.64.0.10
define local_worker = 100.64.0.11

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

        # Tailscale WireGuard transport
        udp dport 41641 accept

        # SSH through Tailscale
        iifname "tailscale0" tcp dport 22 accept

        # Flannel VXLAN from trusted Kubernetes nodes
        iifname "tailscale0" ip saddr { $control_plane, $local_worker } udp dport 8472 accept

        # Kubelet and Prometheus Node Exporter
        iifname "tailscale0" ip saddr $control_plane tcp dport 10250 accept
        iifname "tailscale0" ip saddr $control_plane tcp dport 9100 counter accept

        counter drop
    }

    chain output {
        type filter hook output priority 0;
        policy accept;
    }
}
```

If the server does not run Kubernetes, omit the VXLAN and kubelet rules. Adjust the monitoring rule to match the trusted monitoring server. Restrict SSH further through the Tailnet access policy where appropriate.

```bash
sudo nft -c -f /etc/nftables.conf
sudo nft -f /etc/nftables.conf
sudo systemctl enable --now nftables
sudo nft list table inet hostfw
```

This manages a dedicated host firewall table without flushing other tables used by Kubernetes or Tailscale. Separately verify public WAN forwarding and Kubernetes NodePort access. Incoming traffic DNATed to pods can traverse the forward chain.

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

The inspected VPS has `kernel.unprivileged_bpf_disabled=2`. This restricts unprivileged eBPF access. Kubernetes and VPN routing require their own forwarding settings, so review those before changing reverse-path filtering or IP forwarding.

### Optional Falco compatibility setting

On Debian kernels where level 3 requires `CAP_SYS_ADMIN` for perf events, Falco's least-privileged modern eBPF driver requires level 2. Level 2 permits suitable userspace performance counters while still restricting unprivileged kernel profiling. Apply this only on hosts that need it.

```bash
printf 'kernel.perf_event_paranoid = 2\n' |
  sudo tee /etc/sysctl.d/99-falco-perf.conf >/dev/null
sudo sysctl -p /etc/sysctl.d/99-falco-perf.conf
```

## 6. AppArmor and Auditd

```bash
sudo systemctl enable --now apparmor auditd
sudo aa-status
sudo auditctl -s
sudo auditctl -l
```

To forward audit events through the existing systemd journal collector, enable the kernel audit journal socket. Auditd continues recording its local audit trail.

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

## 8. Centralized monitoring

Use the existing monitoring infrastructure over a private network.

| Component | Purpose |
|---|---|
| Prometheus Node Exporter | CPU, memory, disk and network metrics |
| Grafana Alloy | Selected systemd journal events sent to Loki |
| Falco | Host and container runtime threat detection |
| Grafana | Dashboards and security alerts |

Forward SSH authentication failures, Fail2ban bans and unbans, failed sudo attempts, OOM kills, filesystem errors, important service failures, selected audit security events and reboot-required warnings. Keep routine syscall, command-line and netfilter audit records on the local host.

For a bandwidth-conscious remote worker, the existing configuration collects Falco metrics every 60 seconds, drops journal lines larger than 2 KiB, limits forwarded journal events to one per second with a burst of 20, and limits selected audit events to 0.2 per second with a burst of 10.

## 9. Verify host hardening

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

Check reachability from outside the private network for management ports and exposed Kubernetes services. Confirm that the monitoring targets are available and security events reach the central log store.

## Additional work

The inspected configuration also identified three improvements to review separately: distinct K3s server and agent tokens, explicit WAN forwarding restrictions for Kubernetes traffic, and least-privilege Tailnet access policies.
