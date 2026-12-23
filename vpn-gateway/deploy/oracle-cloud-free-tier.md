# Oracle Cloud Always Free gateway setup

This runbook is for a first **development/test** WireGuard gateway. It is not a production deployment checklist and does not make the VPN service customer-ready.

## Before creating the VM

1. In OCI, select the Australian region you intend to use. If the desired free capacity is unavailable, do not switch to a paid shape.
2. Create a Compute instance using an Ubuntu ARM64 image and an Always Free-eligible Ampere A1 Flex shape.
3. Keep the requested resources within the Always Free allowance shown in the OCI console. Start small (for example, 1 OCPU and 6 GB RAM) and use a modest boot volume.
4. Review the estimated monthly cost before clicking Create. It must show zero recurring cost for the selected resources. Do not enable paid support, paid add-ons, or a paid upgrade.
5. Assign a public IPv4 address only if the console confirms the selected networking option is included in the free allowance. Record the public IP; do not publish it in source control.

OCI free capacity is subject to regional availability, account eligibility, quotas and current terms. The console's cost estimate and Always Free labels are authoritative for the account at creation time.

## Network rules

For the first WireGuard test, allow inbound UDP 51820 only from the tester's known public IP where practical. SSH (TCP 22) should be restricted to the administrator's current public IP, not opened to the whole internet. Do not open the gateway control API port 8787 to the internet.

Keep the OCI network security list / network security group and the Ubuntu host firewall consistent. A cloud firewall rule alone does not replace the host firewall.

## Prepare Ubuntu

Connect using SSH from a trusted device and verify the architecture and OS:

```sh
uname -m
. /etc/os-release && printf '%s %s\\n' "$NAME" "$VERSION"
```

Expected architecture is `aarch64` or `arm64`. Update packages and install the gateway prerequisites:

```sh
sudo apt-get update
sudo apt-get upgrade -y
sudo apt-get install -y wireguard-tools unbound nftables nginx
```

Do not paste private keys, control tokens, Supabase secrets or SSH private keys into chat, GitHub files, screenshots, or support requests.

## Build and install the gateway

Use the ARM64 Linux binary produced by the GitHub Actions artifact named `cyberdefence-vpn-gateway-linux` for the matching commit. Verify the artifact checksum before installation. Install it as root-owned executable:

```sh
sudo install -o root -g root -m 0755 cyberdefence-vpn-gateway /usr/local/bin/cyberdefence-vpn-gateway
```

The artifact is a gateway control-plane binary. It does not create the WireGuard interface, configure NAT, DNS, TLS, or firewall rules by itself.

## Configure the host before enabling peers

Follow [deploy/README.md](README.md) to generate a gateway key pair and configure the WireGuard interface, forwarding, DNS, NAT/egress, nftables and systemd service. Use a unique control token generated on the host. Keep `WG_CONTROL_LISTEN=127.0.0.1:8787`.

For initial testing, do not expose the management API publicly. Use SSH port forwarding or another private authenticated management path until a stable, verified source allowlist and TLS reverse-proxy arrangement is in place. Never remove the Nginx trusted-provisioner allowlist to make a connection work.

## Required verification before connecting a phone

- `wg show` reports the expected interface and listening port.
- The host firewall allows only the intended SSH and WireGuard ingress.
- The gateway control API is reachable only on loopback/private management path.
- DNS resolves through the configured VPN resolver.
- IPv4 traffic exits through the gateway.
- IPv6 is blocked or routed through a separately tested IPv6 gateway; it must not escape outside the tunnel.
- Peer creation, revocation, expiry and service restart reconciliation work.
- A real Android device passes IPv4 and IPv6 leak tests, DNS tests, reconnect tests and kill-switch tests.

Do not advertise the VPN as connected or protected until traffic is verified end to end. A successful build or healthy API response is not proof of a working VPN tunnel.
