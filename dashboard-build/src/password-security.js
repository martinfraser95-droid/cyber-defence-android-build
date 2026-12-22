const COMMON_PASSWORDS = new Set([
  "123456", "123456789", "12345678", "password", "password1", "password123",
  "qwerty", "qwerty123", "letmein", "welcome", "admin", "administrator",
  "iloveyou", "monkey", "dragon", "football", "baseball", "abc123",
  "111111", "123123", "654321", "sunshine", "princess", "master",
  "trustno1", "login", "passw0rd", "changeme", "secret", "default",
  "P@ssw0rd", "Password1!", "Password123!", "Welcome123!"
].map((password) => password.toLowerCase()));

export function assessPasswordPolicy(password) {
  if (typeof password !== "string") throw new TypeError("Password must be a string.");
  const common = COMMON_PASSWORDS.has(password.toLowerCase());
  const length = [...password].length;
  const minimumLengthMet = length >= 15;
  return {
    minimumLength: 15,
    length,
    minimumLengthMet,
    commonPassword: common,
    acceptable: minimumLengthMet && !common,
    messages: [
      ...(minimumLengthMet ? [] : ["Use at least 15 characters. A longer passphrase is easier to remember and harder to guess."]),
      ...(common ? ["This password matches a commonly used password. Choose a different one."] : [])
    ]
  };
}

/**
 * Checks a password against the free Pwned Passwords range API.
 * The password is hashed locally; only the first five SHA-1 characters leave the browser.
 * The complete hash and plaintext password are never transmitted or persisted by this module.
 */
export async function checkPasswordExposure(password, options = {}) {
  if (typeof password !== "string" || password.length === 0) {
    throw new TypeError("Enter a password to check.");
  }
  const cryptoImpl = options.cryptoImpl ?? globalThis.crypto;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  if (!cryptoImpl?.subtle?.digest || typeof fetchImpl !== "function") {
    throw new Error("Secure password checking is unavailable in this browser.");
  }

  const bytes = new TextEncoder().encode(password);
  const digest = await cryptoImpl.subtle.digest("SHA-1", bytes);
  const hash = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("").toUpperCase();
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);
  if (!/^[0-9A-F]{5}$/.test(prefix) || !/^[0-9A-F]{35}$/.test(suffix)) {
    throw new Error("The password check could not be completed.");
  }

  const controller = new AbortController();
  const timeoutMs = Number.isSafeInteger(options.timeoutMs) && options.timeoutMs > 0 ? options.timeoutMs : 8000;
  const timeout = setTimeout(() => controller.abort(new Error("Password check timed out.")), timeoutMs);
  const externalSignal = options.signal;
  const abortFromCaller = () => controller.abort(externalSignal.reason);
  if (externalSignal?.aborted) abortFromCaller();
  else externalSignal?.addEventListener("abort", abortFromCaller, { once: true });
  try {
    const response = await fetchImpl(`https://api.pwnedpasswords.com/range/${prefix}`, {
      method: "GET",
      headers: { "Add-Padding": "true" },
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      signal: controller.signal
    });
    if (!response.ok) throw new Error("The password exposure service is temporarily unavailable.");

    const lines = (await response.text()).split(/\r?\n/);
    let occurrences = 0;
    for (const line of lines) {
      const match = /^([0-9A-F]{35}):([0-9]+)$/i.exec(line.trim());
      if (!match || match[1].toUpperCase() !== suffix) continue;
      const count = Number(match[2]);
      if (Number.isSafeInteger(count) && count > 0) occurrences = Math.max(occurrences, count);
    }
    return occurrences > 0
      ? { status: "exposed", occurrences }
      : { status: "not_found", occurrences: 0 };
  } catch (error) {
    if (externalSignal?.aborted) throw new Error("The password exposure check was cancelled.");
    if (error?.name === "AbortError") throw new Error("The password exposure check timed out. Try again.");
    if (error instanceof TypeError) throw new Error("The password exposure service could not be reached. Try again.");
    throw error;
  } finally {
    clearTimeout(timeout);
    externalSignal?.removeEventListener("abort", abortFromCaller);
  }
}
