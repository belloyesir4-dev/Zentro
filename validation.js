/**
 * Input Validation & Sanitization
 * Prevents NoSQL injection and other attack vectors
 * Production-grade with strict validation
 */

/**
 * Validates that input is a string and not an object
 * Prevents NoSQL injection like: { $ne: null }
 * @param {*} value - Value to validate
 * @returns {boolean} True if valid string
 */
export function isValidString(value) {
  return typeof value === 'string';
}

/**
 * Validates that input is a simple value (not an object)
 * Prevents NoSQL injection
 * @param {*} value - Value to validate
 * @returns {boolean} True if safe
 */
export function isSafeValue(value) {
  if (value === null || value === undefined) return false;
  if (typeof value === 'string') return true;
  if (typeof value === 'number') return !Number.isNaN(value);
  if (typeof value === 'boolean') return true;
  if (Array.isArray(value)) return value.length === 0 || value.every(isSafeValue);
  if (value instanceof Date) return true;
  // Reject plain objects to prevent injection
  return false;
}

/**
 * Validates a zentro number format
 * @param {*} value - Value to validate
 * @returns {boolean} True if valid format
 */
export function isValidZentroNumber(value) {
  if (!isValidString(value)) return false;
  // Zentro format: +X XXX XXXXXXX or similar
  return /^\+\d+\s+\d+\s+\d+$/.test(value.trim()) || /^\+\d{10,}$/.test(value.replace(/\s/g, ''));
}

/**
 * Validates email format
 * @param {*} value - Value to validate
 * @returns {boolean} True if valid email
 */
export function isValidEmail(value) {
  if (!isValidString(value)) return false;
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailRegex.test(value.trim());
}

/**
 * Validates UUID format
 * @param {*} value - Value to validate
 * @returns {boolean} True if valid UUID
 */
export function isValidUUID(value) {
  if (!isValidString(value)) return false;
  const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  return uuidRegex.test(value);
}

/**
 * Validates a message ID
 * @param {*} value - Value to validate
 * @returns {boolean} True if valid
 */
export function isValidMessageID(value) {
  return isValidUUID(value) || (isValidString(value) && value.length < 256);
}

/**
 * Validates conversation ID
 * @param {*} value - Value to validate
 * @returns {boolean} True if valid
 */
export function isValidConversationID(value) {
  return isValidUUID(value) || (isValidString(value) && value.length < 256);
}

/**
 * Validates that a string is not too long
 * Prevents denial of service attacks
 * @param {*} value - Value to validate
 * @param {number} maxLength - Maximum allowed length
 * @returns {boolean} True if valid
 */
export function isValidLength(value, maxLength = 10000) {
  if (!isValidString(value)) return false;
  return value.length > 0 && value.length <= maxLength;
}

/**
 * Validates a URL
 * @param {*} value - Value to validate
 * @returns {boolean} True if valid URL
 */
export function isValidURL(value) {
  if (!isValidString(value)) return false;
  try {
    new URL(value);
    return true;
  } catch {
    return false;
  }
}

/**
 * Validates file name to prevent path traversal
 * @param {*} value - Value to validate
 * @returns {boolean} True if safe
 */
export function isValidFileName(value) {
  if (!isValidString(value)) return false;
  // Reject path traversal attempts
  if (value.includes('..') || value.includes('/') || value.includes('\\')) {
    return false;
  }
  return value.length > 0 && value.length < 256;
}

/**
 * Validates MIME type
 * @param {*} value - Value to validate
 * @returns {boolean} True if valid MIME type
 */
export function isValidMimeType(value) {
  if (!isValidString(value)) return false;
  // Simple MIME type validation
  return /^[a-z0-9]+\/[a-z0-9+\-\.]+$/.test(value.trim().toLowerCase());
}

/**
 * Validates that a value is not a dangerous object
 * Prevents prototype pollution and injection
 * @param {*} value - Value to validate
 * @returns {boolean} True if safe
 */
export function isNotDangerous(value) {
  if (value === null || value === undefined) return true;
  
  const dangerous = ['__proto__', 'prototype', 'constructor'];
  
  if (isValidString(value)) {
    return !dangerous.some(d => value.includes(d));
  }
  
  if (typeof value === 'object') {
    return !Object.keys(value).some(key => dangerous.includes(key));
  }
  
  return true;
}

/**
 * Comprehensive input validation for message content
 * @param {Object} messageData - The message object to validate
 * @returns {Object} { valid: boolean, errors: string[] }
 */
export function validateMessageInput(messageData) {
  const errors = [];

  if (!messageData || typeof messageData !== 'object') {
    return { valid: false, errors: ['Message data must be an object'] };
  }

  const { type, text, attachment, replyTo, conversationId } = messageData;

  // Validate type
  if (!isValidString(type) || !['text', 'image', 'audio', 'voice', 'video', 'file'].includes(type)) {
    errors.push('Invalid message type');
  }

  // Validate conversationId
  if (!isValidConversationID(conversationId)) {
    errors.push('Invalid conversation ID');
  }

  // Validate text for text messages
  if (type === 'text') {
    if (!isValidString(text) || !isValidLength(text, 10000)) {
      errors.push('Invalid or too long message text');
    }
  }

  // Validate attachment
  if (attachment && typeof attachment === 'object') {
    if (!isValidMimeType(attachment.mimeType)) {
      errors.push('Invalid MIME type');
    }
    if (attachment.name && !isValidFileName(attachment.name)) {
      errors.push('Invalid attachment name');
    }
    if (attachment.url && !isValidURL(attachment.url) && !attachment.base64) {
      errors.push('Invalid attachment URL');
    }
  }

  // Validate replyTo
  if (replyTo && typeof replyTo === 'object') {
    if (!isValidMessageID(replyTo.id)) {
      errors.push('Invalid reply message ID');
    }
  }

  return {
    valid: errors.length === 0,
    errors
  };
}

/**
 * Comprehensive input validation for user data
 * @param {Object} userData - User data to validate
 * @returns {Object} { valid: boolean, errors: string[] }
 */
export function validateUserInput(userData) {
  const errors = [];

  if (!userData || typeof userData !== 'object') {
    return { valid: false, errors: ['User data must be an object'] };
  }

  const { firstName, lastName, password, zentroNumber } = userData;

  // Validate firstName
  if (!isValidString(firstName) || !isValidLength(firstName, 100)) {
    errors.push('Invalid first name');
  }

  // Validate lastName
  if (!isValidString(lastName) || !isValidLength(lastName, 100)) {
    errors.push('Invalid last name');
  }

  // Validate password
  if (password && !isValidLength(password, 256)) {
    errors.push('Invalid password');
  }

  // Validate zentroNumber format
  if (zentroNumber && !isValidZentroNumber(zentroNumber)) {
    errors.push('Invalid Zentro number format');
  }

  // Check for dangerous patterns
  if (!isNotDangerous(userData)) {
    errors.push('Input contains dangerous patterns');
  }

  return {
    valid: errors.length === 0,
    errors
  };
}

/**
 * Sanitize object keys to prevent NoSQL injection
 * @param {Object} obj - Object to sanitize
 * @returns {Object} Sanitized object
 */
export function sanitizeObject(obj) {
  if (!obj || typeof obj !== 'object') return obj;

  const dangerous = ['__proto__', 'prototype', 'constructor', '$ne', '$regex', '$where'];
  const sanitized = {};

  for (const [key, value] of Object.entries(obj)) {
    if (dangerous.includes(key.toLowerCase())) {
      continue;
    }

    if (typeof value === 'object' && value !== null && !(value instanceof Date)) {
      sanitized[key] = sanitizeObject(value);
    } else {
      sanitized[key] = value;
    }
  }

  return sanitized;
}
