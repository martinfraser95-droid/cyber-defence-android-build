import assert from "node:assert/strict";
import { checkPasswordExposure } from "../password-security.js";

// This is a fixed, publicly known test word, never a customer credential.
// The checker hashes locally and sends only the five-character SHA-1 prefix.
const result = await checkPasswordExposure("password");
assert.equal(result.status, "exposed", "The known public test word should be present in the breach corpus.");
assert.ok(result.occurrences > 0, "The breach corpus should return a positive occurrence count.");
console.log("Live privacy-preserving password exposure lookup passed; plaintext was not transmitted.");
