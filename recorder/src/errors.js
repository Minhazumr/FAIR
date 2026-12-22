'use strict';

class RecorderError extends Error {
  constructor(message, { statusCode = 500, errorCode = 'RECORDER_ERROR', details = undefined } = {}) {
    super(message);
    this.name = this.constructor.name;
    this.statusCode = statusCode;
    this.errorCode = errorCode;
    if (details !== undefined) {
      this.details = details;
    }
  }
}

class ValidationError extends RecorderError {
  constructor(message, details) {
    super(message, { statusCode: 400, errorCode: 'VALIDATION_ERROR', details });
  }
}

class NotFoundError extends RecorderError {
  constructor(message, details) {
    super(message, { statusCode: 404, errorCode: 'NOT_FOUND', details });
  }
}

class ConflictError extends RecorderError {
  constructor(message, details) {
    super(message, { statusCode: 409, errorCode: 'CONFLICT', details });
  }
}

class ClockGuardError extends RecorderError {
  constructor(message, { errorCode = 'CLOCK_GUARD_VIOLATION', details } = {}) {
    super(message, { statusCode: 503, errorCode, details });
  }
}

module.exports = {
  RecorderError,
  ValidationError,
  NotFoundError,
  ConflictError,
  ClockGuardError,
};
