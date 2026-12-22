import assert from 'node:assert/strict';
import { DEVICE_OFFLINE_AFTER_MS, getDeviceConnectionStatus } from '../src/device-status.js';

const now = Date.parse('2026-12-22T04:00:00.000Z');
const iso = (age) => new Date(now - age).toISOString();

assert.equal(getDeviceConnectionStatus(null, now), 'Not connected yet');
assert.equal(getDeviceConnectionStatus('', now), 'Not connected yet');
assert.equal(getDeviceConnectionStatus(iso(0), now), 'Connected');
assert.equal(getDeviceConnectionStatus(iso(44 * 60 * 1000), now), 'Connected');
assert.equal(getDeviceConnectionStatus(iso(DEVICE_OFFLINE_AFTER_MS), now), 'Connected');
assert.equal(getDeviceConnectionStatus(iso(DEVICE_OFFLINE_AFTER_MS + 1), now), 'Offline');
assert.equal(getDeviceConnectionStatus('not-a-date', now), 'Status unavailable');
assert.equal(getDeviceConnectionStatus(iso(-6 * 60 * 1000), now), 'Status unavailable');
assert.equal(getDeviceConnectionStatus(iso(-4 * 60 * 1000), now), 'Connected');

console.log('9 device connection-status tests passed.');
