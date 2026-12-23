# CyberDefence AI self-hosted WireGuard gateway

This folder contains the first self-hosted gateway control-plane service. It is designed to run on a Linux host that already has a working WireGuard interface. It does not depend on a VPN SaaS provider.

## What it does

- Adds and removes WireGuard peers using the host's `wg` command.
- Accepts only a private control API bearer token (minimum 32 characters), compared in constant time.
- Binds the control API to loopback only; a separate authenticated TLS reverse proxy is required before remote control-plane access.
- Allocates unique IPv4 and IPv6 ULA addresses per device from configured pools.
- Stores only device ID, public key and assigned address in an atomic, mode-0600 state file.
- Keeps client private keys on client devices; the gateway receives only public keys.
- Reconciles saved peers to the WireGuard interface at service startup.
- Expires peers when their paired device credential expires, with a background cleanup sweep every minute; the worker stops on SIGINT/SIGTERM.
- Handles SIGINT/SIGTERM with graceful HTTP shutdown and a bounded shutdown timeout.
- Returns the gateway public key, endpoint, routes, DNS servers and MTU to the authenticated control plane.

## Environment

Required variables:

- `WG_INTERFACE`: existing WireGuard interface, e.g. `wg0`.
- `WG_CLIENT_CIDR`: IPv4 client pool, e.g. `10.77.0.0/24` (supported range /16 through /30).
- `WG_SERVER_ADDRESS`: gateway address inside the IPv4 pool, e.g. `10.77.0.1`.
- `WG_CLIENT_IPV6_CIDR`: IPv6 ULA client pool, e.g. `fd77:77::/64`.
- `WG_SERVER_IPV6_ADDRESS`: gateway ULA address inside that pool, e.g. `fd77:77::1`.
- `WG_SERVER_PRIVATE_KEY_FILE`: path to the gateway's protected WireGuard private-key file.
- `WG_ENDPOINT_HOST` and `WG_ENDPOINT_PORT`: public DNS name/IP and UDP port reachable by clients.
- `WG_CONTROL_TOKEN`: random secret of at least 32 characters, shared only with the trusted provisioning service.
- `WG_ALLOWED_IPS`: comma-separated client routes. For a full-tunnel profile, configure both `0.0.0.0/0,::/0` only after validating the host's routing and IPv6 fail-closed behaviour.
- `WG_DNS_SERVERS`: comma-separated resolver IP addresses reachable through the tunnel.
- `WG_STATE_FILE`: persistent state path, e.g. `/var/lib/cyberdefence-vpn/peers.json`.

Optional:
- `WG_MTU`: defaults to 1380; valid range 1280–9000.
- `WG_CONTROL_LISTEN`: defaults to `127.0.0.1:8787`; non-loopback addresses are rejected.

## API

- `GET /healthz`: basic process health only; no sensitive details.
- `POST /v1/peers`: authenticated JSON body `{"device_id":"<asset UUID>","public_key":"<WireGuard public key>","expires_at":"<RFC3339 timestamp>" }`.
- `DELETE /v1/peers/{deviceID}`: authenticated peer removal.

The API never accepts a private key. The peer expiry must be in the future and cannot exceed the 90-day device credential lifetime. It returns `Cache-Control: no-store`. Error responses do not include command output or secrets.

## Operational prerequisites

1. Provision a Linux host with the WireGuard kernel module and `wireguard-tools`.
2. Create and protect a server private key; use `wg pubkey` to derive the public key.
3. Create the WireGuard interface, configure UDP ingress, forwarding, NAT/egress, DNS, and host firewall policy.
4. Configure a persistent service manager and state directory.
5. Put an authenticated TLS reverse proxy in front of the loopback API, restrict source access to the trusted Supabase Edge Function egress path where practical, and rotate the control token securely.
6. Connect the Supabase provisioning function to this API only after the gateway has been independently tested.

## Important limitations

This is a control-plane component, not a deployed VPN service. No gateway host, public endpoint, firewall/NAT, DNS resolver, TLS reverse proxy, or Supabase provisioning integration is configured by this repository change. It has not yet been tested against a live WireGuard kernel interface or real iPhone traffic. IPv6 must remain fail-closed until a real dual-stack gateway route is implemented and leak-tested. Do not show VPN as active in the customer app until those deployment and traffic tests pass.
