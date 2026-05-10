/**
 * Security Utilities - Brute Force Protection & IP Blacklisting
 * Production-grade security implementation with minimal logging
 */

const bruteForceAttempts = new Map();
const ipBlacklist = new Map();
const rateLimitBuckets = new Map();

const DEFAULT_CONFIG = {
  maxAttempts: Number(process.env.BRUTE_FORCE_MAX_ATTEMPTS || 5),
  windowMs: Number(process.env.BRUTE_FORCE_WINDOW_MS || 900000),
  blacklistDurationMs: Number(process.env.IP_BLACKLIST_DURATION_MS || 3600000)
};

/**
 * Get client IP address from request
 * @param {Object} req - Express request object
 * @returns {string} Client IP address
 */
export function getClientIP(req) {
  return (
    req.headers['x-forwarded-for']?.split(',')[0] ||
    req.headers['x-real-ip'] ||
    req.socket?.remoteAddress ||
    'unknown'
  ).trim();
}

/**
 * Check if IP is currently blacklisted
 * @param {string} ip - IP address to check
 * @returns {boolean} True if blacklisted
 */
export function isIPBlacklisted(ip) {
  const entry = ipBlacklist.get(ip);
  if (!entry) return false;

  if (Date.now() > entry.expiresAt) {
    ipBlacklist.delete(ip);
    return false;
  }

  return true;
}

/**
 * Add IP to blacklist for specified duration
 * @param {string} ip - IP address to blacklist
 * @param {number} durationMs - Duration to blacklist (defaults to config)
 */
export function blacklistIP(ip, durationMs = DEFAULT_CONFIG.blacklistDurationMs) {
  ipBlacklist.set(ip, {
    blacklistedAt: Date.now(),
    expiresAt: Date.now() + durationMs
  });
}

/**
 * Record failed login/register attempt
 * @param {string} identifier - Email, phone, or username
 * @param {string} ip - IP address
 * @returns {Object} Attempt info { count, remaining, locked }
 */
export function recordFailedAttempt(identifier, ip) {
  const key = `${identifier}:${ip}`;
  const now = Date.now();

  let attempt = bruteForceAttempts.get(key);

  if (!attempt || now > attempt.resetAt) {
    attempt = {
      count: 0,
      resetAt: now + DEFAULT_CONFIG.windowMs
    };
  }

  attempt.count += 1;

  if (attempt.count > DEFAULT_CONFIG.maxAttempts) {
    blacklistIP(ip);
  }

  bruteForceAttempts.set(key, attempt);

  return {
    count: attempt.count,
    remaining: Math.max(0, DEFAULT_CONFIG.maxAttempts - attempt.count),
    locked: attempt.count > DEFAULT_CONFIG.maxAttempts
  };
}

/**
 * Check if identifier+IP combination is locked
 * @param {string} identifier - Email, phone, or username
 * @param {string} ip - IP address
 * @returns {boolean} True if locked
 */
export function isLocked(identifier, ip) {
  const key = `${identifier}:${ip}`;
  const attempt = bruteForceAttempts.get(key);

  if (!attempt) return false;

  if (Date.now() > attempt.resetAt) {
    bruteForceAttempts.delete(key);
    return false;
  }

  return attempt.count > DEFAULT_CONFIG.maxAttempts;
}

/**
 * Clear failed attempts for identifier+IP
 * @param {string} identifier - Email, phone, or username
 * @param {string} ip - IP address
 */
export function clearFailedAttempts(identifier, ip) {
  const key = `${identifier}:${ip}`;
  bruteForceAttempts.delete(key);
}

/**
 * Rate limiting with sliding window
 * @param {Object} options - Configuration
 * @returns {Function} Express middleware
 */
export function rateLimit({ windowMs, max, keyPrefix }) {
  return (req, res, next) => {
    const identifier =
      req.user?.id ||
      req.ip ||
      req.headers['x-forwarded-for']?.split(',')[0] ||
      req.socket?.remoteAddress ||
      'unknown';

    const key = `${keyPrefix}:${identifier}`;
    const now = Date.now();
    const bucket = rateLimitBuckets.get(key);

    if (!bucket || now > bucket.resetAt) {
      rateLimitBuckets.set(key, {
        count: 1,
        resetAt: now + windowMs
      });
      next();
      return;
    }

    if (bucket.count >= max) {
      return res.status(429).json({
        message: 'Too many requests. Please wait and try again.',
        retryAfter: Math.ceil((bucket.resetAt - now) / 1000)
      });
    }

    bucket.count += 1;
    next();
  };
}

/**
 * Cleanup expired entries (should run periodically)
 * Removes expired blacklist and brute force entries
 */
export function cleanupExpiredEntries() {
  const now = Date.now();

  for (const [key, value] of ipBlacklist.entries()) {
    if (now > value.expiresAt) {
      ipBlacklist.delete(key);
    }
  }

  for (const [key, value] of bruteForceAttempts.entries()) {
    if (now > value.resetAt) {
      bruteForceAttempts.delete(key);
    }
  }

  for (const [key, value] of rateLimitBuckets.entries()) {
    if (now > value.resetAt) {
      rateLimitBuckets.delete(key);
    }
  }
}

// Run cleanup every 5 minutes
setInterval(cleanupExpiredEntries, 5 * 60 * 1000);

/**
 * Get blacklist statistics (for monitoring)
 * @returns {Object} Statistics about blacklist
 */
export function getBlacklistStats() {
  return {
    totalBlacklisted: ipBlacklist.size,
    totalFailedAttempts: bruteForceAttempts.size,
    totalRateLimited: rateLimitBuckets.size
  };
}
