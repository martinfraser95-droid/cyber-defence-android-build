export const DEVICE_OFFLINE_AFTER_MS = 45 * 60 * 1000;
const FUTURE_CLOCK_SKEW_MS = 5 * 60 * 1000;

/**
 * A device is online only when its last verified heartbeat is recent.
 * Invalid timestamps and implausibly future timestamps are never called connected.
 */
export function getDeviceConnectionStatus(lastSeenAt, now = Date.now()) {
  if (lastSeenAt === null || lastSeenAt === undefined || lastSeenAt === '') {
    return 'Not connected yet';
  }
  const lastSeen = Date.parse(lastSeenAt);
  if (!Number.isFinite(lastSeen) || !Number.isFinite(now)) {
    return 'Status unavailable';
  }
  const age = now - lastSeen;
  if (age < -FUTURE_CLOCK_SKEW_MS) return 'Status unavailable';
  return age <= DEVICE_OFFLINE_AFTER_MS ? 'Connected' : 'Offline';
}
