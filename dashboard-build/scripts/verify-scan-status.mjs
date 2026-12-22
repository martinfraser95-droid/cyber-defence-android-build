import assert from 'node:assert/strict';
import { getScanStatusDescription, getScanStatusLabel } from '../src/scan-status.js';

assert.equal(getScanStatusLabel('waiting_for_agent'), 'Waiting for device');
assert.equal(getScanStatusLabel('queued'), 'Waiting to start');
assert.equal(getScanStatusLabel('running'), 'In progress');
assert.equal(getScanStatusLabel('completed'), 'Completed');
assert.equal(getScanStatusLabel('failed'), 'Failed');
assert.equal(getScanStatusLabel('unexpected'), 'Status unavailable');
assert.match(getScanStatusDescription({ status: 'waiting_for_agent' }), /has not started yet/);
assert.match(getScanStatusDescription({ status: 'completed' }), /reported that this check completed/);
assert.equal(getScanStatusDescription({ status: 'failed', failure_reason: 'Defender is disabled.' }), 'Defender is disabled.');
assert.equal(getScanStatusDescription({ status: 'completed', result_summary: { message: 'Completed by Defender.' } }), 'Completed by Defender.');

console.log('10 scan-status display tests passed.');
