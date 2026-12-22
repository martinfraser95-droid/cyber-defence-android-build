const SUPPORTED_DEVICE_KEY_PLATFORM = /^(android|windows|ios|iphone|ipad)(?:$|[\s/.-])/i;

export function supportsDeviceKeyRotation(platform: unknown): boolean {
  if (typeof platform !== "string") return false;
  return SUPPORTED_DEVICE_KEY_PLATFORM.test(platform.trim());
}
