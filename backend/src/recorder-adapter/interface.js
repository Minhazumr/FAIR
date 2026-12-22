'use strict';

const REQUIRED_RECORDER_METHODS = Object.freeze([
  'appendEvent',
  'getEventReceipts',
  'listCommitmentEvents',
  'runBatch',
  'getBatch',
  'verifyBundle',
  'health',
]);

/**
 * Verify that an injected RecorderClient implements all required contract methods.
 * @param {unknown} client
 */
function assertRecorderClient(client) {
  if (!client || typeof client !== 'object') {
    throw new TypeError('recorderClient must be an object');
  }
  for (const method of REQUIRED_RECORDER_METHODS) {
    if (typeof client[method] !== 'function') {
      throw new TypeError(`recorderClient is missing required method '${method}'`);
    }
  }
}

module.exports = {
  REQUIRED_RECORDER_METHODS,
  assertRecorderClient,
};
