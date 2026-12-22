#!/usr/bin/env python3
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
GRADLE = (ROOT / "app/build.gradle").read_text()
MANIFEST = (ROOT / "app/src/main/AndroidManifest.xml").read_text()
MAIN = (ROOT / "app/src/main/java/shop/cyberdefence/agent/MainActivity.java").read_text()
SECURITY = (ROOT / "app/src/main/java/shop/cyberdefence/agent/SecurityWorker.java").read_text()
CONTROLLER = (ROOT / "app/src/main/java/shop/cyberdefence/agent/VPNController.java").read_text()
CLIENT = (ROOT / "app/src/main/java/shop/cyberdefence/agent/VPNPeerClient.java").read_text()
PAIRING = (ROOT / "app/src/main/java/shop/cyberdefence/agent/PairingClient.java").read_text()
KEYSTORE = (ROOT / "app/src/main/java/shop/cyberdefence/agent/WireGuardKeyStore.java").read_text()
SENSOR_KEYSTORE = (ROOT / "app/src/main/java/shop/cyberdefence/agent/SensorKeyStore.java").read_text()
WORKFLOW = (ROOT.parent / ".github/workflows/android-agent.yml").read_text()

checks = {
    "Android one-time pairing codes do not follow redirects": "setInstanceFollowRedirects(false)" in PAIRING and '.put("code", code)' in PAIRING,
    "Android device credential requests do not follow redirects": "setInstanceFollowRedirects(false)" in SECURITY,
    "Android can delete revoked device credentials after server peer removal": "static synchronized void delete(Context context)" in SENSOR_KEYSTORE and "SensorKeyStore.delete(ctx)" in SECURITY and "SensorKeyStore.delete(this)" in MAIN,
    "Android fails closed when the server rejects a device credential": "code == 401" in SECURITY and "VPNController.disconnect(ctx)" in SECURITY and "VPNPeerClient.revoke(token)" in SECURITY,
    "Android retries server peer cleanup before deleting saved credentials": "if (!peerRemoved)" in SECURITY and "WireGuardKeyStore.delete(ctx)" in SECURITY and "SensorKeyStore.delete(ctx)" in SECURITY,
    "Android persists revoked-device state for the recovery screen": '"credential_revoked", true' in SECURITY and "credential_revoked" in MAIN and "vpn_peer_removal_pending" in MAIN,
    "Android keeps a manual cleanup path when gateway revocation is pending": "removeVpn.setVisibility(hasRegisteredVpnPeer() ? View.VISIBLE : View.GONE)" in MAIN and "VPNPeerClient.revoke(sensorKey)" in MAIN,
    "Android clears revoked state after a fresh device pairing": 'remove("credential_revoked")' in MAIN,
    "Android agent uses the pinned official WireGuard tunnel engine": 'com.wireguard.android:tunnel:1.0.20260102' in GRADLE,
    "Android Java 17 desugaring is enabled for WireGuard": "coreLibraryDesugaringEnabled true" in GRADLE and "desugar_jdk_libs" in GRADLE,
    "Android only exposes leak-protection controls for a registered VPN peer": "linked && hasRegisteredVpnPeer() && !accessRevoked" in MAIN,
    "Android warns that lockdown blocks traffic when the VPN stops": "Android will block internet traffic if this VPN stops." in MAIN,
    "Android prevents VPN profile removal while Always-on or lockdown is enabled": "VPNController.isAlwaysOn(this)" in MAIN and "VPNController.isLockdownEnabled(this)" in MAIN and "Turn off Always-on VPN" in MAIN and "Block connections without VPN" in MAIN,
    "Android reports OS-managed Always-on VPN and lockdown state": "isAlwaysOn(Context context)" in CONTROLLER and "isLockdownEnabled(Context context)" in CONTROLLER,
    "Android refreshes lockdown controls without stale credential-store references": "hasSensorKeyCredential()" in MAIN and "SensorKeyStoreHasCredential()" not in MAIN and "showLockdownHelp" in MAIN,
    "Android hides VPN connect controls after credential revocation": "connectVpn.setVisibility(!accessRevoked && !connected" in MAIN,
    "Android provides a direct route to system VPN leak-protection settings": "Settings.ACTION_VPN_SETTINGS" in MAIN and "Block connections without VPN" in MAIN,
    "Android refreshes lockdown status after returning from system settings": "onResume()" in MAIN and "refreshVpnStatus()" in MAIN,
    "Android VPN uses the official GoBackend": "new GoBackend(context.getApplicationContext())" in CONTROLLER,
    "Android VPN parses validated WireGuard configuration": "Config.parse(" in CONTROLLER,
    "Android VPN can connect and disconnect through the backend": "Tunnel.State.UP" in CONTROLLER and "Tunnel.State.DOWN" in CONTROLLER,
    "Android reports Connected only after VPN transport, DNS and both default routes are active": "TRANSPORT_VPN" in CONTROLLER and "getDnsServers().isEmpty()" in CONTROLLER and "hasIPv4Default && hasIPv6Default" in CONTROLLER,
    "Android app requests the system VPN consent": "VpnService.prepare(this)" in MAIN and "VPN_PERMISSION_REQUEST" in MAIN,
    "Android refreshes VPN and lockdown state when returning from system settings": "protected void onResume()" in MAIN and "if (hasSensorKeyCredential() || accessRevoked) refreshVpnStatus();" in MAIN,
    "Android refreshes VPN state after tunnel startup settles": "scheduleVpnStatusRefresh()" in MAIN and "postDelayed(this::refreshVpnStatus, 1000)" in MAIN and "postDelayed(this::refreshVpnStatus, 3000)" in MAIN and "postDelayed(this::refreshVpnStatus, 6000)" in MAIN,
    "Android app exposes connect and disconnect controls": 'connectVpn.setText("Connect VPN")' in MAIN and 'disconnectVpn.setText("Disconnect VPN")' in MAIN,
    "Android app exposes gateway peer revocation": "VPNPeerClient.revoke(sensorKey)" in MAIN and "WireGuardKeyStore.delete(this)" in MAIN,
    "Android app only shows peer removal after peer registration": "hasRegisteredVpnPeer()" in MAIN and 'putBoolean("peer_registered", true)' in MAIN and 'putBoolean("peer_registered", false)' in MAIN,
    "Android app distinguishes server revocation from local tunnel and key cleanup failures": "The VPN server removed this phone, but Android did not confirm the local tunnel stopped." in MAIN and "Android could not delete the saved private key" in MAIN,
    "Android app offers cleanup when the gateway reports a stale peer conflict": "peerConflict" in MAIN and "different VPN key" in MAIN,
    "Android device credentials are encrypted with Android Keystore": "AndroidKeyStore" in SENSOR_KEYSTORE and "AES/GCM/NoPadding" in SENSOR_KEYSTORE,
    "Android device credential operations are serialized across background and foreground work": "static synchronized void save" in SENSOR_KEYSTORE and "static synchronized String load" in SENSOR_KEYSTORE and "static synchronized void delete" in SENSOR_KEYSTORE,
    "Android device credential save is confirmed before pairing succeeds": "boolean saved =" in SENSOR_KEYSTORE and "if (!saved) throw" in SENSOR_KEYSTORE and ".commit()" in SENSOR_KEYSTORE,
    "Android VPN key deletion verifies encrypted preference cleanup": "boolean cleared =" in KEYSTORE and "if (!cleared) throw" in KEYSTORE,
    "Android VPN credential requests do not follow redirects": "setInstanceFollowRedirects(false)" in CLIENT,
    "Android VPN private key is encrypted with Android Keystore": "AndroidKeyStore" in KEYSTORE and "AES/GCM/NoPadding" in KEYSTORE,
    "Android VPN sends only the public key to provisioning": 'new JSONObject().put("public_key", clientPublicKey)' in CLIENT and '"private_key"' not in CLIENT,
    "Android VPN uses the paired device sensor credential": 'setRequestProperty("Authorization", "Bearer " + sensorKey)' in CLIENT,
    "Android VPN validates dual-stack device addresses": 'address.endsWith("/32")' in CLIENT and 'address.endsWith("/128")' in CLIENT,
    "Android VPN validates both full-tunnel routes": 'allowedIPs.contains("0.0.0.0/0")' in CLIENT and 'allowedIPs.contains("::/0")' in CLIENT,
    "Android VPN validates DNS and MTU": "isIPAddress(dns)" in CLIENT and "mtu < 1280" in CLIENT,
    "Android VPN supports revocation through the server function": 'post("/vpn-peer-revoke"' in CLIENT,
    "Android preview build installs and launches in cloud emulator": "Install and launch on cloud Android 15 compatibility emulator" in WORKFLOW,
}

failed = [name for name, ok in checks.items() if not ok]
for name, ok in checks.items():
    print(("PASS" if ok else "FAIL") + " " + name)
if failed:
    print(f"{len(failed)} Android VPN contract check(s) failed", file=sys.stderr)
    raise SystemExit(1)
print(f"All {len(checks)} Android VPN contract checks passed")
