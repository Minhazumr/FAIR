'use strict';

class AppError extends Error {
  /**
   * @param {number} statusCode
   * @param {string} errorCode
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(statusCode, errorCode, message, details) {
    super(message);
    this.name = this.constructor.name;
    this.statusCode = statusCode;
    this.errorCode = errorCode;
    this.details = details;
  }

  toJSON() {
    const body = {
      error_code: this.errorCode,
      message: this.message,
    };
    if (this.details !== undefined) {
      body.details = this.details;
    }
    return body;
  }
}

class BadRequestError extends AppError {
  constructor(errorCode, message, details) {
    super(400, errorCode, message, details);
  }
}

class UnauthorizedError extends AppError {
  constructor(errorCode, message, details) {
    super(401, errorCode, message, details);
  }
}

class ForbiddenError extends AppError {
  constructor(errorCode, message, details) {
    super(403, errorCode, message, details);
  }
}

class NotFoundError extends AppError {
  constructor(errorCode, message, details) {
    super(404, errorCode, message, details);
  }
}

class ConflictError extends AppError {
  constructor(errorCode, message, details) {
    super(409, errorCode, message, details);
  }
}

class UnprocessableError extends AppError {
  constructor(errorCode, message, details) {
    super(422, errorCode, message, details);
  }
}

class TooManyRequestsError extends AppError {
  constructor(errorCode, message, details) {
    super(429, errorCode, message, details);
  }
}

class ServiceUnavailableError extends AppError {
  constructor(errorCode, message, details) {
    super(503, errorCode, message, details);
  }
}

module.exports = {
  AppError,
  BadRequestError,
  UnauthorizedError,
  ForbiddenError,
  NotFoundError,
  ConflictError,
  UnprocessableError,
  TooManyRequestsError,
  ServiceUnavailableError,
};
