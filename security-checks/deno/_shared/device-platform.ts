const EXACT_PLATFORM = /^(android|windows|ios)$/i;
const VERSIONED_PLATFORM = /^(android|windows|ios)\s+\d+(?:\.\d+){0,2}$/i;

export function supportsDeviceKeyRotation(platform: unknown): boolean {
  if (typeof platform !== "string") return false;
  const normalized = platform.trim();
  return EXACT_PLATFORM.test(normalized) || VERSIONED_PLATFORM.test(normalized);
}
