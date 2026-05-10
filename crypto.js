import crypto from 'crypto';

/**
 * Secure Encryption/Decryption Utility
 * Uses AES-256-GCM for authenticated encryption
 * Production-grade with no logging of sensitive data
 */

const ALGORITHM = 'aes-256-gcm';
const AUTH_TAG_LENGTH = 16;
const IV_LENGTH = 12;
const SALT_LENGTH = 32;

/**
 * Derives a key from a master key and a salt using PBKDF2
 * @param {string} masterKey - The master encryption key (from .env)
 * @param {Buffer} salt - The salt to use for derivation
 * @returns {Buffer} Derived key
 */
function deriveKey(masterKey, salt) {
  return crypto.pbkdf2Sync(masterKey, salt, 100000, 32, 'sha256');
}

/**
 * Encrypts data using AES-256-GCM
 * Returns: salt + iv + encrypted data + auth tag (all in base64)
 * @param {string} plaintext - The data to encrypt
 * @param {string} masterKey - The master encryption key (from .env)
 * @returns {string} Encrypted data (base64)
 */
export function encrypt(plaintext, masterKey) {
  try {
    if (!plaintext || !masterKey) {
      throw new Error('Plaintext and master key are required');
    }

    const salt = crypto.randomBytes(SALT_LENGTH);
    const iv = crypto.randomBytes(IV_LENGTH);
    const key = deriveKey(masterKey, salt);

    const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
    const encrypted = Buffer.concat([
      cipher.update(String(plaintext), 'utf8'),
      cipher.final()
    ]);

    const authTag = cipher.getAuthTag();
    const combined = Buffer.concat([salt, iv, encrypted, authTag]);

    return combined.toString('base64');
  } catch (error) {
    throw new Error(`Encryption failed: ${error.message}`);
  }
}

/**
 * Decrypts data encrypted with encrypt()
 * @param {string} ciphertext - The encrypted data (base64)
 * @param {string} masterKey - The master encryption key (from .env)
 * @returns {string} Decrypted plaintext
 */
export function decrypt(ciphertext, masterKey) {
  try {
    if (!ciphertext || !masterKey) {
      throw new Error('Ciphertext and master key are required');
    }

    const combined = Buffer.from(ciphertext, 'base64');

    const salt = combined.slice(0, SALT_LENGTH);
    const iv = combined.slice(SALT_LENGTH, SALT_LENGTH + IV_LENGTH);
    const encrypted = combined.slice(
      SALT_LENGTH + IV_LENGTH,
      combined.length - AUTH_TAG_LENGTH
    );
    const authTag = combined.slice(combined.length - AUTH_TAG_LENGTH);

    const key = deriveKey(masterKey, salt);
    const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
    decipher.setAuthTag(authTag);

    const decrypted = Buffer.concat([
      decipher.update(encrypted),
      decipher.final()
    ]);

    return decrypted.toString('utf8');
  } catch (error) {
    throw new Error(`Decryption failed: ${error.message}`);
  }
}

/**
 * Fast non-cryptographic hash for message IDs or short content
 * Uses SHA-256 in production
 * @param {string} data - The data to hash
 * @returns {string} Hash (hex)
 */
export function hash(data) {
  return crypto.createHash('sha256').update(String(data || '')).digest('hex');
}

/**
 * Generates a secure random token
 * @param {number} length - Token length in bytes
 * @returns {string} Random token (hex)
 */
export function generateSecureToken(length = 32) {
  return crypto.randomBytes(length).toString('hex');
}

/**
 * Validates that a message has not been tampered with
 * Uses HMAC-SHA256
 * @param {string} message - The message content
 * @param {string} signature - The signature to verify
 * @param {string} secret - The secret key
 * @returns {boolean} True if signature is valid
 */
export function verifyHMAC(message, signature, secret) {
  try {
    const expected = crypto
      .createHmac('sha256', secret)
      .update(String(message || ''))
      .digest('hex');
    return crypto.timingSafeEqual(
      Buffer.from(signature),
      Buffer.from(expected)
    );
  } catch {
    return false;
  }
}

/**
 * Generates HMAC signature for a message
 * @param {string} message - The message content
 * @param {string} secret - The secret key
 * @returns {string} HMAC signature (hex)
 */
export function generateHMAC(message, secret) {
  return crypto
    .createHmac('sha256', secret)
    .update(String(message || ''))
    .digest('hex');
}
