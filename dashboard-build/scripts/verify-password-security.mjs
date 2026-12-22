import test from "node:test";
import assert from "node:assert/strict";
import { assessPasswordPolicy, checkPasswordExposure } from "../src/password-security.js";

const knownHash = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";
const cryptoStub = {
  subtle: {
    async digest(algorithm, bytes) {
      assert.equal(algorithm, "SHA-1");
      assert.equal(new TextDecoder().decode(bytes), "password");
      return Uint8Array.from(knownHash.match(/../g), (part) => Number.parseInt(part, 16)).buffer;
    }
  }
};

test("local password policy enforces a long minimum and rejects common passwords", () => {
  assert.equal(assessPasswordPolicy("short").acceptable, false);
  assert.equal(assessPasswordPolicy("Password123!").commonPassword, true);
  assert.equal(assessPasswordPolicy("correct horse battery staple").acceptable, true);
});

test("breach lookup sends only a five-character hash prefix with privacy controls", async () => {
  let requestUrl = "";
  let requestOptions;
  const fetchStub = async (url, options) => {
    requestUrl = url;
    requestOptions = options;
    return { ok: true, async text() { return "1E4C9B93F3F0682250B6CF8331B7EE68FD8:4\r\n"; } };
  };
  const result = await checkPasswordExposure("password", { cryptoImpl: cryptoStub, fetchImpl: fetchStub });
  assert.equal(result.status, "exposed");
  assert.equal(result.occurrences, 4);
  assert.equal(requestUrl, "https://api.pwnedpasswords.com/range/5BAA6");
  assert.equal(requestOptions.headers["Add-Padding"], "true");
  assert.equal(requestOptions.credentials, "omit");
  assert.equal(requestOptions.cache, "no-store");
  assert.equal(requestOptions.referrerPolicy, "no-referrer");
  assert.equal(requestUrl.includes(knownHash), false);
  assert.equal(JSON.stringify(requestOptions).includes("password"), false);
});

test("padded zero-count rows are not treated as exposed", async () => {
  const fetchStub = async () => ({
    ok: true,
    async text() { return "1E4C9B93F3F0682250B6CF8331B7EE68FD8:0\n"; }
  });
  const result = await checkPasswordExposure("password", { cryptoImpl: cryptoStub, fetchImpl: fetchStub });
  assert.deepEqual(result, { status: "not_found", occurrences: 0 });
});

test("malformed response rows are ignored", async () => {
  const fetchStub = async () => ({
    ok: true,
    async text() { return "not-a-hash\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:not-a-count\n"; }
  });
  const result = await checkPasswordExposure("password", { cryptoImpl: cryptoStub, fetchImpl: fetchStub });
  assert.deepEqual(result, { status: "not_found", occurrences: 0 });
});

test("empty passwords and unavailable crypto are rejected", async () => {
  await assert.rejects(() => checkPasswordExposure(""), /Enter a password/);
  await assert.rejects(() => checkPasswordExposure("password", { cryptoImpl: {}, fetchImpl: async () => ({ ok: true, text: async () => "" }) }), /unavailable/);
});

test("non-success service responses fail closed", async () => {
  await assert.rejects(
    () => checkPasswordExposure("password", { cryptoImpl: cryptoStub, fetchImpl: async () => ({ ok: false, status: 503 }) }),
    /temporarily unavailable/
  );
});

console.log("Password safety tests cover local policy, k-anonymity, privacy controls and failure handling.");


test("the internal timeout aborts the actual network request", async () => {
  await assert.rejects(
    () => checkPasswordExposure("password", {
      cryptoImpl: cryptoStub,
      timeoutMs: 5,
      fetchImpl: (_url, options) => new Promise((resolve, reject) => {
        options.signal.addEventListener("abort", () => {
          const error = new Error("aborted");
          error.name = "AbortError";
          reject(error);
        }, { once: true });
      })
    }),
    /timed out/
  );
});

test("caller cancellation is forwarded to the network request", async () => {
  const caller = new AbortController();
  caller.abort();
  await assert.rejects(
    () => checkPasswordExposure("password", {
      cryptoImpl: cryptoStub,
      signal: caller.signal,
      fetchImpl: (_url, options) => {
        assert.equal(options.signal.aborted, true);
        const error = new Error("aborted");
        error.name = "AbortError";
        return Promise.reject(error);
      }
    }),
    /was cancelled/
  );
});
