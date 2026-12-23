# Gateway host deployment notes

These steps are an operator guide, not an automated production deployment. Do not expose the control API until a TLS reverse proxy and source-access policy are in place.

## 1. Prepare the Linux host

Install the host packages:

```sh
sudo apt-get update
sudo apt-get install -y wireguard-tools unbound nftables
```

Generate the gateway key pair. Keep the private key on the gateway host only:

```sh
sudo install -d -m 0700 /etc/wireguard
sudo sh -c 'umask 077; wg genkey > /etc/wireguard/server.key'
sudo sh -c 'wg pubkey < /etc/wireguard/server.key > /etc/wireguard/server.pub'
sudo chmod 0600 /etc/wireguard/server.key /etc/wireguard/server.pub
```

Create `/etc/wireguard/wg0.conf` with the server private key, the chosen server address and UDP listen port. Keep the file root-only. Example values:

- Interface: `wg0`
- Server address: `10.77.0.1/24`
- Listen port: `51820`

Enable IPv4 forwarding using a dedicated sysctl file:

```sh
echo 'net.ipv4.ip_forward=1' | sudo tee /etc/sysctl.d/90-cyberdefence-vpn.conf
sudo sysctl --system
sudo systemctl enable --now wg-quick@wg0
```

## 2. Configure DNS and network forwarding

Configure Unbound to listen on the WireGuard interface address and permit queries only from the VPN client subnet. Enable DNSSEC validation, query-name minimisation, and hide server identity/version. Verify that the resolver is reachable only from the tunnel and the host itself.

Add forwarding and source NAT rules for the VPN client subnet using the host's actual public network interface. Integrate these rules into the host's existing firewall rather than replacing its policy. Confirm:
- UDP ingress is limited to the selected WireGuard port.
- Established return traffic is allowed.
- VPN clients can reach only the intended egress path.
- DNS requests use the configured resolver.
- IPv6 is blocked or routed through a tested IPv6 gateway; do not leave an untested direct IPv6 path.

## 3. Install the control service

Build the binary in CI or on a trusted Linux build host, then install it:

```sh
sudo install -o root -g root -m 0755 cyberdefence-vpn-gateway /usr/local/bin/cyberdefence-vpn-gateway
sudo groupadd --system wireguard 2>/dev/null || true
sudo useradd --system --no-create-home --shell /usr/sbin/nologin cyberdefence-vpn 2>/dev/null || true
sudo usermod -a -G wireguard cyberdefence-vpn
sudo chgrp wireguard /etc/wireguard/server.key
sudo chmod 0640 /etc/wireguard/server.key
sudo install -d -o cyberdefence-vpn -g wireguard -m 0700 /var/lib/cyberdefence-vpn
sudo install -d -o root -g wireguard -m 0750 /etc/cyberdefence-vpn
sudo install -o root -g wireguard -m 0640 gateway.env /etc/cyberdefence-vpn/gateway.env
sudo install -o root -g root -m 0644 systemd/cyberdefence-vpn-gateway.service /etc/systemd/system/cyberdefence-vpn-gateway.service
sudo systemctl daemon-reload
sudo systemctl enable --now cyberdefence-vpn-gateway
```

Use a unique control token, for example from `openssl rand -hex 32`. Do not commit it or put it in app code. The service unit grants only `CAP_NET_ADMIN`, permits Netlink for WireGuard peer management, and limits writable paths to the peer-state directory.

## 4. Keep the control API private

The service binds to `127.0.0.1:8787` by default and rejects non-loopback binds. Put an authenticated TLS reverse proxy in front of it before a trusted provisioning service can reach it. Restrict access to the narrowest practical source set, require HTTPS, disable caching, and rotate the shared control token. Do not expose port 8787 directly to the internet.

## 5. Production gates

This host procedure does not configure a production gateway automatically. Before connecting customer devices, verify peer add/remove, restart reconciliation, route isolation, NAT, DNS, IPv4 and IPv6 leak behaviour, reconnects, throughput, abuse controls, logging redaction, firewall policy, and independent security review. The gateway allocates both IPv4 and IPv6 ULA client addresses. The included nftables example blocks forwarded IPv6 egress while keeping IPv6 DNS to the gateway available, so IPv6 is designed to fail closed rather than escape outside the tunnel. This firewall rule must be installed and verified on the host; real-device IPv4/IPv6 leak tests are still required before advertising full VPN protection.

## IPv6 fail-closed configuration

The gateway control service now assigns both an IPv4 address and an IPv6 ULA address to each peer. Configure the WireGuard server interface with both gateway addresses, for example `10.77.0.1/24` and `fd77:77::1/64`. Set `WG_CLIENT_IPV6_CIDR=fd77:77::/64` and `WG_SERVER_IPV6_ADDRESS=fd77:77::1`. Configure Unbound to listen on both gateway addresses and permit the corresponding VPN client subnets.

The recommended initial client routes are `0.0.0.0/0,::/0`. IPv6 is routed into the tunnel, but IPv6 internet egress is deliberately disabled until a dual-stack/NAT66 gateway is designed and tested. Add an explicit forward-chain drop for IPv6 arriving from `wg0` (integrate it into the existing firewall policy; do not replace that policy):

```sh
sudo nft add table inet cyberdefence_vpn
sudo nft 'add chain inet cyberdefence_vpn forward { type filter hook forward priority filter; policy accept; }'
sudo nft add rule inet cyberdefence_vpn forward iifname "wg0" meta nfproto ipv6 drop
```

This drops forwarded IPv6 traffic while still allowing IPv6 DNS requests addressed to the gateway itself. Confirm that the rule is active after reboot and that no other firewall path forwards tunnel IPv6 traffic. Real-device IPv6 leak tests are still required before describing the VPN as production protection.

## Included host configuration examples

- `wireguard/wg0.conf.example`: dual-stack WireGuard interface address and listen-port template. Replace the private-key placeholder locally; never commit the real key.
- `unbound/cyberdefence-vpn.conf`: private recursive DNS resolver binding to the gateway's IPv4 and IPv6 ULA addresses, restricted to VPN client subnets.
- `nftables/ipv6-fail-closed.nft`: explicit IPv6 forward drop for traffic entering from `wg0`. Integrate this into the host's existing nftables policy and verify the effective ruleset after reload.

Copy the Unbound configuration to `/etc/unbound/unbound.conf.d/`, validate it with `unbound-checkconf`, then restart Unbound. Copy the nftables example only after reviewing the host's current firewall; do not replace an existing firewall configuration with this example.

## Nginx TLS reverse-proxy example

The repository includes `nginx/cyberdefence-vpn-gateway.conf` as a starting point for an HTTPS front end. Replace the example hostname and certificate paths, install the file under the host's Nginx configuration directory, run `nginx -t`, and reload Nginx. The proxy forwards the bearer control token to the loopback-only service, applies a modest request-rate limit, disables response caching, and caps request bodies. The control token must exist only in the Supabase Edge Function secret store and the gateway environment file; never put it in the mobile app or this repository. Keep the gateway control API separate from the public WireGuard UDP listener. The Nginx example deliberately requires a separate source allowlist file at `/etc/nginx/cyberdefence-vpn/trusted-provisioner-allowlist.conf`; create it before enabling the site, for example:

```nginx
# Replace with the verified, stable egress CIDR(s) of the trusted provisioning service.
allow 203.0.113.10/32;
deny all;
```

The address above is documentation-only and must not be used as a real allowlist entry. Determine the actual stable egress addresses for the deployed provisioning path first. If the provisioning platform cannot provide stable egress addresses, keep the control API inaccessible from the public internet and use a private relay or another authenticated private network path instead. Do not remove the allowlist include just to make provisioning work.
