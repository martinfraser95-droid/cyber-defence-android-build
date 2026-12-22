const STATUS_LABELS = Object.freeze({
  waiting_for_agent: 'Waiting for device',
  queued: 'Waiting to start',
  running: 'In progress',
  completed: 'Completed',
  failed: 'Failed',
  cancelled: 'Cancelled'
});

const STATUS_DESCRIPTIONS = Object.freeze({
  waiting_for_agent: 'Waiting for the device to connect. This check has not started yet.',
  queued: 'Waiting for the device to start this check.',
  running: 'The device is running this check. No result has been reported yet.',
  completed: 'The device reported that this check completed.',
  failed: 'The device could not complete this check.',
  cancelled: 'This check request was cancelled.'
});

export function getScanStatusLabel(status) {
  const key = typeof status === 'string' ? status.toLowerCase() : '';
  return STATUS_LABELS[key] || 'Status unavailable';
}

export function getScanStatusDescription(scan) {
  if (typeof scan?.failure_reason === 'string' && scan.failure_reason.trim()) return scan.failure_reason;
  if (typeof scan?.result_summary?.message === 'string' && scan.result_summary.message.trim()) {
    return scan.result_summary.message;
  }
  const key = typeof scan?.status === 'string' ? scan.status.toLowerCase() : '';
  return STATUS_DESCRIPTIONS[key] || 'No result has been reported yet.';
}
