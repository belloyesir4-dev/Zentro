import express from 'express';
import cors from 'cors';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import multer from 'multer';
import fs from 'fs';
import path from 'path';
import http from 'http';
import { fileURLToPath } from 'url';
import { randomUUID } from 'crypto';
import { MongoClient } from 'mongodb';
import { Server } from 'socket.io';
import { encrypt, decrypt, generateSecureToken } from './crypto.js';
import {
  rateLimit,
  getClientIP,
  isIPBlacklisted,
  recordFailedAttempt,
  clearFailedAttempts,
  isLocked,
  getBlacklistStats
} from './security.js';
import {
  validateMessageInput,
  validateUserInput,
  sanitizeObject,
  isValidString,
  isValidLength
} from './validation.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: '*',
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']
  }
});

// Security & Encryption Configuration
const PORT = process.env.PORT || 8080;
const JWT_SECRET = process.env.JWT_SECRET || 'zentro_super_secret_change_me_in_production';
const MASTER_ENCRYPTION_KEY = process.env.MASTER_ENCRYPTION_KEY || 'change_me_to_a_real_32_byte_key_in_production';
const MESSAGE_ENCRYPTION_ENABLED = process.env.MESSAGE_ENCRYPTION_ENABLED !== 'false';
const ENCRYPT_USER_DATA = process.env.ENCRYPT_USER_DATA !== 'false';
const LOG_SENSITIVE_DATA = process.env.LOG_SENSITIVE_DATA === 'true';
const LOG_MESSAGES = process.env.LOG_MESSAGES === 'true';
const LOG_LEVEL = process.env.LOG_LEVEL || 'error';

const BRUTE_FORCE_MAX_ATTEMPTS = Number(process.env.BRUTE_FORCE_MAX_ATTEMPTS || 5);
const BRUTE_FORCE_WINDOW_MS = Number(process.env.BRUTE_FORCE_WINDOW_MS || 900000);
const IP_BLACKLIST_DURATION_MS = Number(process.env.IP_BLACKLIST_DURATION_MS || 3600000);

const DEFAULT_CONFIG = {
  maxAttempts: BRUTE_FORCE_MAX_ATTEMPTS,
  windowMs: BRUTE_FORCE_WINDOW_MS,
  blacklistDurationMs: IP_BLACKLIST_DURATION_MS
};

const MAX_JSON_BODY = process.env.MAX_JSON_BODY || '15mb';
const MAX_CHAT_UPLOAD_BYTES = Number(process.env.MAX_CHAT_UPLOAD_BYTES || 25 * 1024 * 1024);

const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017';
const MONGO_DB = process.env.MONGO_DB || 'zentro';

const UPLOADS_DIR = path.join(__dirname, '../uploads');

const client = new MongoClient(MONGO_URI);
let usersCollection;
let conversationsCollection;
let messagesCollection;
const onlineSockets = new Map();
const rateLimitBuckets = new Map();

const DEFAULT_SETTINGS = {
  notificationsEnabled: true,
  lowDataMode: false,
  readReceipts: true,
  biometricLock: false,
  autoDownloadMedia: true,
  enterToSend: false,
  hidePhoneNumber: false,
  chatTextSize: 15,
  selectedBubble: 0,
  selectedWallpaper: 0,
  selectedAppTheme: 0,
  selectedAccent: 0,
  compactMessageSpacing: false,
  roundedBubbles: true,
  showChatAvatars: true,
  saveToPhotos: false,
  keepChatsArchived: false,
  chatLock: false,
  showOnlineStatus: true,
  showTypingStatus: true,
  screenshotProtection: false,
  profilePhotoVisible: true,
  lastSeenVisible: true,
  privateCallsOnly: false
};

function uuidv4() {
  return randomUUID();
}

async function connectDatabase() {
  await client.connect();
  const database = client.db(MONGO_DB);
  usersCollection = database.collection('users');
  conversationsCollection = database.collection('conversations');
  messagesCollection = database.collection('messages');

  await Promise.all([
    usersCollection.createIndex({ zentroNumber: 1 }, { unique: true }),
    usersCollection.createIndex({ zentroSearchKey: 1 }),
    conversationsCollection.createIndex({ memberIds: 1 }),
    messagesCollection.createIndex({ conversationId: 1 })
  ]);
}

async function backfillUserSearchKeys() {
  const users = await usersCollection.find({}).toArray();
  await Promise.all(
    users.map((user) =>
      usersCollection.updateOne(
        { id: user.id },
        { $set: { zentroSearchKey: normalizeZentroKey(user.zentroNumber) } }
      )
    )
  );
}

function normalizeText(value) {
  return String(value || '').trim();
}

function normalizeZentroKey(value) {
  return normalizeText(value).replace(/[^\d]/g, '');
}

function normalizeDialCode(value) {
  const cleaned = normalizeText(value).replace(/[^\d+]/g, '');
  if (!cleaned) return '';
  return cleaned.startsWith('+') ? cleaned : `+${cleaned}`;
}

function normalizeNumberPart(value) {
  return normalizeText(value).replace(/[^\d]/g, '');
}

function normalizeBool(value, fallback) {
  if (typeof value === 'boolean') return value;
  if (value === 'true') return true;
  if (value === 'false') return false;
  return fallback;
}

function normalizeInt(value, fallback) {
  const parsed = Number.parseInt(normalizeText(value), 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function normalizeDouble(value, fallback) {
  const parsed = Number.parseFloat(normalizeText(value));
  return Number.isFinite(parsed) ? parsed : fallback;
}

function securityHeaders(_req, res, next) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  next();
}



function userSettingsFromDocument(user) {
  return {
    notificationsEnabled: normalizeBool(user.notificationsEnabled, DEFAULT_SETTINGS.notificationsEnabled),
    lowDataMode: normalizeBool(user.lowDataMode, DEFAULT_SETTINGS.lowDataMode),
    readReceipts: normalizeBool(user.readReceipts, DEFAULT_SETTINGS.readReceipts),
    biometricLock: normalizeBool(user.biometricLock, DEFAULT_SETTINGS.biometricLock),
    autoDownloadMedia: normalizeBool(user.autoDownloadMedia, DEFAULT_SETTINGS.autoDownloadMedia),
    enterToSend: normalizeBool(user.enterToSend, DEFAULT_SETTINGS.enterToSend),
    hidePhoneNumber: normalizeBool(user.hidePhoneNumber, DEFAULT_SETTINGS.hidePhoneNumber),
    chatTextSize: normalizeDouble(user.chatTextSize, DEFAULT_SETTINGS.chatTextSize),
    selectedBubble: normalizeInt(user.selectedBubble, DEFAULT_SETTINGS.selectedBubble),
    selectedWallpaper: normalizeInt(user.selectedWallpaper, DEFAULT_SETTINGS.selectedWallpaper),
    selectedAppTheme: normalizeInt(user.selectedAppTheme, DEFAULT_SETTINGS.selectedAppTheme),
    selectedAccent: normalizeInt(user.selectedAccent, DEFAULT_SETTINGS.selectedAccent),
    compactMessageSpacing: normalizeBool(user.compactMessageSpacing, DEFAULT_SETTINGS.compactMessageSpacing),
    roundedBubbles: normalizeBool(user.roundedBubbles, DEFAULT_SETTINGS.roundedBubbles),
    showChatAvatars: normalizeBool(user.showChatAvatars, DEFAULT_SETTINGS.showChatAvatars),
    saveToPhotos: normalizeBool(user.saveToPhotos, DEFAULT_SETTINGS.saveToPhotos),
    keepChatsArchived: normalizeBool(user.keepChatsArchived, DEFAULT_SETTINGS.keepChatsArchived),
    chatLock: normalizeBool(user.chatLock, DEFAULT_SETTINGS.chatLock),
    showOnlineStatus: normalizeBool(user.showOnlineStatus, DEFAULT_SETTINGS.showOnlineStatus),
    showTypingStatus: normalizeBool(user.showTypingStatus, DEFAULT_SETTINGS.showTypingStatus),
    screenshotProtection: normalizeBool(user.screenshotProtection, DEFAULT_SETTINGS.screenshotProtection),
    profilePhotoVisible: normalizeBool(user.profilePhotoVisible, DEFAULT_SETTINGS.profilePhotoVisible),
    lastSeenVisible: normalizeBool(user.lastSeenVisible, DEFAULT_SETTINGS.lastSeenVisible),
    privateCallsOnly: normalizeBool(user.privateCallsOnly, DEFAULT_SETTINGS.privateCallsOnly)
  };
}

function applySettingsToDocument(target, settings = {}) {
  const nextSettings = userSettingsFromDocument({
    ...DEFAULT_SETTINGS,
    ...target,
    ...settings
  });

  return {
    ...target,
    ...nextSettings
  };
}

function escapeRegExp(value) {
  return String(value || '').replace(/[.*+?^${}()|[\\]\\]/g, '\\$&');
}

function buildFullName(firstName, lastName) {
  return `${normalizeText(firstName)} ${normalizeText(lastName)}`.trim();
}

function isSystemZentroNumber(value) {
  return normalizeZentroKey(value) === '10000000001';
}

async function findUserByZentroNumber(value) {
  const clean = normalizeText(value);
  const key = normalizeZentroKey(clean);
  if (!clean && !key) return null;

  const direct = await usersCollection.findOne({
    $or: [
      { zentroNumber: clean },
      { zentroSearchKey: key }
    ]
  });

  if (direct) return direct;

  const users = await usersCollection.find({}).toArray();
  return users.find((user) => normalizeZentroKey(user.zentroNumber) === key) || null;
}

function previewForMessage(message) {
  if (!message) return '';
  if (message.type === 'image') return 'Photo';
  if (message.type === 'file') return 'File';
  if (message.type === 'audio') return 'Voice note';
  return normalizeText(message.text);
}

function publicMessage(message) {
  // Decrypt message text if encryption is enabled and message contains encryptedText
  let decryptedText = message.text || '';
  if (MESSAGE_ENCRYPTION_ENABLED && message.encryptedText && MASTER_ENCRYPTION_KEY) {
    try {
      decryptedText = decrypt(message.encryptedText, MASTER_ENCRYPTION_KEY);
    } catch (error) {
      // Decryption failed - return empty text or original
      if (LOG_LEVEL === 'debug') {
        // Silent logging - don't expose encryption keys or raw encrypted data
      }
      decryptedText = '';
    }
  }

  return {
    id: message.id,
    conversationId: message.conversationId,
    senderId: message.senderId,
    senderZentroNumber: message.senderZentroNumber || null,
    type: message.type || 'text',
    text: decryptedText,
    attachment: message.attachment || null,
    status: message.status || 'sent',
    readBy: Array.isArray(message.readBy) ? message.readBy : [],
    replyTo: message.replyTo || null,
    reactions: Array.isArray(message.reactions) ? message.reactions : [],
    pinned: Boolean(message.pinned),
    pinnedAt: message.pinnedAt || null,
    forwardedFromMessageId: message.forwardedFromMessageId || null,
    createdAt: message.createdAt,
    editedAt: message.editedAt || null
  };
}

async function refreshMessageDeliveryStatus(message) {
  if (!message?.conversationId) return message;

  const conversation = await conversationsCollection.findOne({
    id: message.conversationId
  });
  if (!conversation) return message;

  const recipients = (conversation.memberIds || []).filter(
    (memberId) => memberId !== message.senderId
  );
  const readBy = Array.isArray(message.readBy) ? message.readBy : [];
  const allRecipientsRead =
    recipients.length > 0 &&
    recipients.every((memberId) => readBy.includes(memberId));

  const nextStatus = allRecipientsRead
    ? 'read'
    : message.status === 'delivered'
      ? 'delivered'
      : message.status || 'sent';

  if (nextStatus === message.status) return message;

  await messagesCollection.updateOne(
    { id: message.id },
    { $set: { status: nextStatus } }
  );

  return {
    ...message,
    status: nextStatus
  };
}

function compactReplyMessage(message) {
  if (!message) return null;

  // Decrypt message text if encryption is enabled
  let replyText = message.text || '';
  if (MESSAGE_ENCRYPTION_ENABLED && message.encryptedText && MASTER_ENCRYPTION_KEY) {
    try {
      replyText = decrypt(message.encryptedText, MASTER_ENCRYPTION_KEY);
    } catch (error) {
      replyText = '';
    }
  }

  return {
    id: message.id,
    senderId: message.senderId,
    senderZentroNumber: message.senderZentroNumber || null,
    type: message.type || 'text',
    text: replyText,
    attachment: message.attachment
      ? {
          type: message.attachment.type || message.type || 'file',
          name: message.attachment.name || '',
          mimeType: message.attachment.mimeType || ''
        }
      : null
  };
}

async function emitMessageUpdate(conversationId, payload) {
  const conversation = await conversationsCollection.findOne({ id: conversationId });
  if (!conversation) return;

  for (const memberId of conversation.memberIds || []) {
    const member = await usersCollection.findOne({ id: memberId });
    const socketId = member?.socketId;
    if (socketId) {
      io.to(socketId).emit('message:update', payload);
    }
  }
}

async function emitMessageDelete(conversationId, payload) {
  const conversation = await conversationsCollection.findOne({ id: conversationId });
  if (!conversation) return;

  for (const memberId of conversation.memberIds || []) {
    const member = await usersCollection.findOne({ id: memberId });
    const socketId = member?.socketId;
    if (socketId) {
      io.to(socketId).emit('message:delete', payload);
    }
  }
}

async function emitConversationUpdate(conversationId, payload) {
  const conversation = await conversationsCollection.findOne({ id: conversationId });
  if (!conversation) return;

  for (const memberId of conversation.memberIds || []) {
    const member = await usersCollection.findOne({ id: memberId });
    const socketId = member?.socketId;
    if (socketId) {
      io.to(socketId).emit('conversation:update', payload);
    }
  }
}

function publicUser(user, viewerId = null) {
  const settings = userSettingsFromDocument(user);
  const isSelf = viewerId && user.id === viewerId;
  const canSeePhoto = isSelf || settings.profilePhotoVisible;
  const canSeeNumber = isSelf || !settings.hidePhoneNumber;
  const canSeeOnline = isSelf || settings.showOnlineStatus;
  const canSeeLastSeen = isSelf || settings.lastSeenVisible;

  return {
    id: user.id,
    firstName: user.firstName,
    lastName: user.lastName,
    fullName: user.fullName,
    countryName: normalizeText(user.countryName),
    regionName: normalizeText(user.regionName),
    zentroNumber: canSeeNumber ? user.zentroNumber : '',
    displayZentroNumber: canSeeNumber ? user.zentroNumber : 'Hidden',
    phoneNumberVisible: canSeeNumber,
    profileImageUrl: canSeePhoto
      ? (user.profileImageUrl || user.profileImagePath || null)
      : null,
    profileImagePath: canSeePhoto
      ? (user.profileImageUrl || user.profileImagePath || null)
      : null,
    isPremium: !!user.isPremium,
    isVerified: !!user.isVerified,
    isSystem: !!user.isSystem,
    isOnline: canSeeOnline ? !!user.isOnline : false,
    lastSeen: canSeeLastSeen ? (user.lastSeen || null) : null,
    coins: Number(user.coins || 0),
    createdAt: user.createdAt,
    ...settings,
    settings
  };
}

function createToken(user) {
  return jwt.sign(
    {
      id: user.id,
      zentroNumber: user.zentroNumber
    },
    JWT_SECRET,
    { expiresIn: '30d' }
  );
}

function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ')
    ? authHeader.substring(7)
    : null;

  if (!token) {
    return res.status(401).json({ message: 'Unauthorized' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (_) {
    return res.status(401).json({ message: 'Invalid token' });
  }
}

function randomDigits(length) {
  let result = '';
  for (let i = 0; i < length; i += 1) {
    result += Math.floor(Math.random() * 10);
  }
  return result;
}

async function generateUniqueZentroNumber(dialCode, regionPrefix) {
  let number = '';
  let exists = true;
  const cleanDialCode = normalizeDialCode(dialCode);
  const cleanRegionPrefix = normalizeNumberPart(regionPrefix);

  while (exists) {
    number = `${cleanDialCode} ${cleanRegionPrefix} ${randomDigits(7)}`;
    exists = await findUserByZentroNumber(number);
  }

  return number;
}

if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR, { recursive: true });

app.use(securityHeaders);
app.use(cors());
app.use(express.json({ limit: MAX_JSON_BODY }));
app.use('/uploads', express.static(UPLOADS_DIR));

const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, UPLOADS_DIR),
  filename: (_, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase() || '.jpg';
    cb(null, `${Date.now()}-${uuidv4()}${ext}`);
  }
});

const upload = multer({
  storage,
  limits: {
    fileSize: 8 * 1024 * 1024
  },
  fileFilter: (_, file, cb) => {
    const mimeType = normalizeText(file.mimetype).toLowerCase();
    const ext = path.extname(file.originalname || '').toLowerCase();
    const extMimeType = inferImageMimeTypeFromExtension(ext);
    const resolvedMimeType = mimeType || extMimeType;
    if (!resolvedMimeType || !resolvedMimeType.startsWith('image/')) {
      cb(new Error('Only image uploads are allowed'));
      return;
    }
    cb(null, true);
  }
});

const chatUpload = multer({
  storage,
  limits: {
    fileSize: MAX_CHAT_UPLOAD_BYTES
  },
  fileFilter: (_, file, cb) => {
    const mimeType = file.mimetype || '';
    const isAllowed =
      mimeType.startsWith('image/') ||
      mimeType.startsWith('audio/') ||
      mimeType.startsWith('video/') ||
      mimeType === 'application/pdf' ||
      mimeType === 'text/plain' ||
      mimeType === 'application/zip' ||
      mimeType === 'application/octet-stream';

    if (!isAllowed) {
      cb(new Error('That file type is not allowed'));
      return;
    }

    cb(null, true);
  }
});

app.get('/', (_, res) => {
  res.json({ ok: true, message: 'Zentro backend running' });
});

function inferImageMimeTypeFromExtension(ext) {
  switch ((ext || '').toLowerCase()) {
    case '.jpg':
    case '.jpeg':
      return 'image/jpeg';
    case '.png':
      return 'image/png';
    case '.webp':
      return 'image/webp';
    default:
      return '';
  }
}

app.post('/api/auth/register', rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  keyPrefix: 'register'
}), async (req, res) => {
  try {
    const {
      firstName,
      lastName,
      password,
      dialCode,
      regionPrefix,
      profileImageUrl
    } = req.body;

    const cleanFirstName = normalizeText(firstName);
    const cleanLastName = normalizeText(lastName);
    const cleanPassword = normalizeText(password);
    const cleanDialCode = normalizeDialCode(dialCode);
    const cleanRegionPrefix = normalizeNumberPart(regionPrefix);

    if (!cleanFirstName || !cleanLastName) {
      return res.status(400).json({
        message: 'First name and last name are required'
      });
    }

    if (cleanPassword.length < 6) {
      return res.status(400).json({
        message: 'Password must be at least 6 characters long'
      });
    }

    if (!cleanDialCode || !cleanRegionPrefix) {
      return res.status(400).json({
        message: 'Country and region are required'
      });
    }

    const zentroNumber = await generateUniqueZentroNumber(
      cleanDialCode,
      cleanRegionPrefix
    );
    const passwordHash = await bcrypt.hash(cleanPassword, 10);

    const user = {
      id: uuidv4(),
      firstName: cleanFirstName,
      lastName: cleanLastName,
      fullName: buildFullName(cleanFirstName, cleanLastName),
      passwordHash,
      zentroNumber,
      zentroSearchKey: normalizeZentroKey(zentroNumber),
      profileImageUrl: normalizeText(profileImageUrl) || null,
      isPremium: false,
      coins: 1869,
      ...DEFAULT_SETTINGS,
      createdAt: new Date().toISOString()
    };

    await usersCollection.insertOne(user);

    // Ensure welcome message exists for the new user
    await ensureWelcomeMessage(user);

    const token = createToken(user);

    return res.status(201).json({
      token,
      user: publicUser(user, user.id)
    });
  } catch (error) {
    if (error?.code === 11000) {
      return res.status(409).json({
        message: 'A user with that Zentro ID already exists. Please try again.'
      });
    }

    return res.status(500).json({
      message: 'Registration failed',
      error: String(error)
    });
  }
});

// Helper function to create welcome message for new users
async function ensureWelcomeMessage(newUser) {
  try {
    // Find or create system user (Zentro)
    let systemUser = await usersCollection.findOne({ zentroNumber: '+1 000 0000001' });

    if (!systemUser) {
      const passwordHash = await bcrypt.hash('zentro123', 10);
      systemUser = {
        id: uuidv4(),
        firstName: 'Zentro',
        lastName: 'System',
	        fullName: 'Zentro System',
	        passwordHash,
	        zentroNumber: '+1 000 0000001',
        zentroSearchKey: normalizeZentroKey('+1 000 0000001'),
	        profileImageUrl: null,
        isPremium: true,
        isVerified: true,
        isSystem: true,
        coins: 0,
        ...DEFAULT_SETTINGS,
        createdAt: new Date().toISOString()
      };
      await usersCollection.insertOne(systemUser);
    }

    let conversation = await conversationsCollection.findOne({
      memberIds: { $all: [newUser.id, systemUser.id] }
    });

    if (!conversation) {
      conversation = {
        id: uuidv4(),
        memberIds: [newUser.id, systemUser.id],
        createdAt: new Date().toISOString()
      };
      await conversationsCollection.insertOne(conversation);
    }

    const formattedZentroNumber = formatWelcomeZentroNumber(newUser.zentroNumber);
    const welcomeText = `Hi ${newUser.fullName}, welcome to Zentro.\nWe’re happy to have you here.\n${formattedZentroNumber}\nYou can now start chatting privately and securely.`;

    const welcomeMessage = await messagesCollection.findOne({
      conversationId: conversation.id,
      senderId: systemUser.id,
      text: {
        $regex: '^(Welcome to Zentro|Hi .+, welcome to Zentro\\.)'
      }
    });

    if (!welcomeMessage) {
      await messagesCollection.insertOne({
	        id: uuidv4(),
	        conversationId: conversation.id,
	        senderId: systemUser.id,
        senderZentroNumber: systemUser.zentroNumber,
        type: 'text',
	        text: welcomeText,
        attachment: null,
        status: 'sent',
        readBy: [systemUser.id],
	        createdAt: new Date().toISOString()
	      });
    } else if (welcomeMessage.text !== welcomeText) {
      await messagesCollection.updateOne(
        { id: welcomeMessage.id },
        { $set: { text: welcomeText } }
      );
    }
  } catch (err) {
    console.error('Error ensuring welcome message:', err);
  }
}

function formatWelcomeZentroNumber(value) {
  const raw = (value ?? '').toString().trim();
  if (!raw) return raw;
  if (raw === '+1 000 0000001') return raw;

  const digits = raw.replace(/\D/g, '');
  if (digits.length === 11 && digits.startsWith('1')) {
    const national = digits.slice(1);
    return `+1 (${national.slice(0, 3)}) ${national.slice(3, 6)}-${national.slice(6)}`;
  }
  if (digits.length === 10) {
    return `+1 (${digits.slice(0, 3)}) ${digits.slice(3, 6)}-${digits.slice(6)}`;
  }

  return raw;
}

app.post('/api/auth/login', rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 40,
  keyPrefix: 'login'
}), async (req, res) => {
  try {
    const { zentroNumber, password } = req.body;
    const clientIP = getClientIP(req);

    // Check if IP is blacklisted
    if (isIPBlacklisted(clientIP)) {
      return res.status(429).json({ 
        message: 'Too many failed attempts. Please try again later.' 
      });
    }

    const cleanNumber = normalizeText(zentroNumber);
    const cleanPassword = normalizeText(password);

    const user = await findUserByZentroNumber(cleanNumber);

    if (!user) {
      recordFailedAttempt(cleanNumber, clientIP);
      return res.status(404).json({ message: 'Account not found' });
    }

    const isMatch = await bcrypt.compare(cleanPassword, user.passwordHash);

    if (!isMatch) {
      const attempt = recordFailedAttempt(cleanNumber, clientIP);
      
      if (attempt.locked) {
        return res.status(429).json({ 
          message: 'Too many failed login attempts. Please try again later.',
          retryAfter: Math.ceil(DEFAULT_CONFIG.windowMs / 1000)
        });
      }

      return res.status(401).json({ 
        message: 'Invalid password',
        attemptsRemaining: attempt.remaining
      });
    }

    // Successful login - clear failed attempts
    clearFailedAttempts(cleanNumber, clientIP);

    const token = createToken(user);

    // Ensure the welcome message exists on login too
    await ensureWelcomeMessage(user);

    return res.json({
      token,
      user: publicUser(user, user.id)
    });
  } catch (error) {
    return res.status(500).json({
      message: 'Login failed'
    });
  }
});

app.get('/api/user/me', authMiddleware, async (req, res) => {
  try {
    const user = await usersCollection.findOne({ id: req.user.id });

    if (!user) {
      return res.status(404).json({ message: 'User not found' });
    }

    return res.json({ user: publicUser(user, user.id) });
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to fetch user',
      error: String(error)
    });
  }
});

app.get('/api/users/:identifier/profile', authMiddleware, async (req, res) => {
  try {
    const identifier = normalizeText(req.params.identifier);
    if (!identifier) {
      return res.status(400).json({ message: 'User identifier is required' });
    }

    const user = await usersCollection.findOne({
      $or: [
        { id: identifier },
        { userId: identifier },
        { zentroNumber: identifier }
      ]
    });

    if (!user) {
      return res.status(404).json({ message: 'User not found' });
    }

    return res.json({ user: publicUser(user, req.user.id) });
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to load user profile',
      error: String(error)
    });
  }
});

async function updateProfileHandler(req, res) {
  try {
    const user = await usersCollection.findOne({ id: req.user.id });

    if (!user) {
      return res.status(404).json({ message: 'User not found' });
    }

    const firstName = normalizeText(req.body.firstName) || user.firstName;
    const lastName = normalizeText(req.body.lastName) || user.lastName;
    const profileImagePath = normalizeText(req.body.profileImagePath);
    const profileImageUrl = normalizeText(req.body.profileImageUrl);
    const fullName = buildFullName(firstName, lastName);
    const updates = { firstName, lastName, fullName };

    if (profileImagePath || profileImageUrl) {
      updates.profileImageUrl = profileImagePath || profileImageUrl;
    } else if (
      Object.prototype.hasOwnProperty.call(req.body, 'profileImagePath') ||
      Object.prototype.hasOwnProperty.call(req.body, 'profileImageUrl')
    ) {
      updates.profileImageUrl = null;
    }

    await usersCollection.updateOne(
      { id: req.user.id },
      { $set: updates }
    );

    const updatedUser = await usersCollection.findOne({ id: req.user.id });

    return res.json({ user: publicUser(updatedUser, req.user.id) });
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to update profile',
      error: String(error)
    });
  }
}

app.patch('/api/user/profile', authMiddleware, updateProfileHandler);
app.put('/api/user/profile', authMiddleware, updateProfileHandler);
app.patch('/api/auth/profile', authMiddleware, updateProfileHandler);
app.put('/api/auth/profile', authMiddleware, updateProfileHandler);

app.patch('/api/user/password', authMiddleware, async (req, res) => {
  try {
    const { password, confirmPassword } = req.body;

    const cleanPassword = normalizeText(password);
    const cleanConfirmPassword = normalizeText(confirmPassword);

    if (cleanPassword.length < 6) {
      return res.status(400).json({
        message: 'Password must be at least 6 characters long'
      });
    }

    if (cleanPassword !== cleanConfirmPassword) {
      return res.status(400).json({
        message: 'Passwords do not match'
      });
    }

    const user = await usersCollection.findOne({ id: req.user.id });

    if (!user) {
      return res.status(404).json({ message: 'User not found' });
    }

    const passwordHash = await bcrypt.hash(cleanPassword, 10);

    await usersCollection.updateOne(
      { id: req.user.id },
      { $set: { passwordHash } }
    );

    return res.json({ message: 'Password updated successfully' });
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to update password',
      error: String(error)
    });
  }
});

app.post('/api/auth/change-password', authMiddleware, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body;

    const cleanCurrentPassword = normalizeText(currentPassword);
    const cleanNewPassword = normalizeText(newPassword);

    if (cleanNewPassword.length < 6) {
      return res.status(400).json({
        message: 'Password must be at least 6 characters long'
      });
    }

    const user = await usersCollection.findOne({ id: req.user.id });

    if (!user) {
      return res.status(404).json({ message: 'User not found' });
    }

    const isMatch = await bcrypt.compare(cleanCurrentPassword, user.passwordHash);
    if (!isMatch) {
      return res.status(401).json({ message: 'Current password is incorrect' });
    }

    const passwordHash = await bcrypt.hash(cleanNewPassword, 10);

    await usersCollection.updateOne(
      { id: req.user.id },
      { $set: { passwordHash } }
    );

    return res.json({ message: 'Password updated successfully' });
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to update password',
      error: String(error)
    });
  }
});

app.get('/api/user/settings', authMiddleware, async (req, res) => {
  try {
    const user = await usersCollection.findOne({ id: req.user.id });

    if (!user) {
      return res.status(404).json({ message: 'User not found' });
    }

    return res.json({
      settings: userSettingsFromDocument(user)
    });
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to load settings',
      error: String(error)
    });
  }
});

app.patch('/api/user/settings', authMiddleware, async (req, res) => {
  try {
    const user = await usersCollection.findOne({ id: req.user.id });

    if (!user) {
      return res.status(404).json({ message: 'User not found' });
    }

    const updates = applySettingsToDocument(user, req.body || {});
    delete updates.id;
    delete updates.passwordHash;
    delete updates.socketId;

    await usersCollection.updateOne(
      { id: req.user.id },
      { $set: updates }
    );

    const updatedUser = await usersCollection.findOne({ id: req.user.id });
    const payload = {
      user: publicUser(updatedUser, req.user.id),
      settings: userSettingsFromDocument(updatedUser)
    };

    const socketId = updatedUser?.socketId;
    if (socketId) {
      io.to(socketId).emit('user:update', payload);
    }

    io.emit('user:update', payload);

    return res.json(payload);
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to update settings',
      error: String(error)
    });
  }
});

async function uploadProfileImageHandler(req, res) {
  try {
    const user = await usersCollection.findOne({ id: req.user.id });

    if (!user) {
      return res.status(404).json({ message: 'User not found' });
    }

    let profileImageUrl = '';
    const multipartFile =
      req.file ||
      req.files?.profileImage?.[0] ||
      req.files?.image?.[0] ||
      null;

    if (multipartFile) {
      profileImageUrl = `/uploads/${multipartFile.filename}`;
    } else {
      const name = normalizeText(req.body?.name);
      const ext = path.extname(name || '').toLowerCase();
      const mimeType =
        normalizeText(req.body?.mimeType).toLowerCase() ||
        inferImageMimeTypeFromExtension(ext);
      const data =
        normalizeText(req.body?.data) || normalizeText(req.body?.base64);
      const allowedExtensions = new Set(['.jpg', '.jpeg', '.png', '.webp']);
      const allowedMimeTypes = new Set([
        'image/jpeg',
        'image/jpg',
        'image/png',
        'image/webp'
      ]);

      if (!name || !data) {
        return res.status(400).json({ message: 'No image uploaded' });
      }

      if (!allowedExtensions.has(ext) || !allowedMimeTypes.has(mimeType)) {
        return res.status(400).json({
          message: 'Only JPG, JPEG, PNG, and WEBP profile photos are allowed'
        });
      }

      const buffer = Buffer.from(data, 'base64');
      const fileName = `${Date.now()}-${uuidv4()}${ext || '.jpg'}`;
      fs.writeFileSync(path.join(UPLOADS_DIR, fileName), buffer);
      profileImageUrl = `/uploads/${fileName}`;
    }

    await usersCollection.updateOne(
      { id: req.user.id },
      { $set: { profileImageUrl } }
    );

    const updatedUser = await usersCollection.findOne({ id: req.user.id });

    return res.json({ user: publicUser(updatedUser, req.user.id) });
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to upload profile image',
      error: String(error)
    });
  }
}

app.post(
  '/api/user/profile-image',
  authMiddleware,
  upload.fields([
    { name: 'profileImage', maxCount: 1 },
    { name: 'image', maxCount: 1 }
  ]),
  uploadProfileImageHandler
);
app.post(
  '/api/auth/profile-image',
  authMiddleware,
  upload.fields([
    { name: 'profileImage', maxCount: 1 },
    { name: 'image', maxCount: 1 }
  ]),
  uploadProfileImageHandler
);

app.post(
  '/api/messages/attachments',
  authMiddleware,
  rateLimit({
    windowMs: 60 * 1000,
    max: 30,
    keyPrefix: 'message-attachments'
  }),
  chatUpload.single('file'),
  async (req, res) => {
    try {
      if (!req.file) {
        return res.status(400).json({ message: 'No file uploaded' });
      }

      const mimeType =
        normalizeText(req.body?.mimeType) ||
        req.file.mimetype ||
        'application/octet-stream';
      let type = 'file';
      if (mimeType.startsWith('image/')) type = 'image';
      if (mimeType.startsWith('audio/')) type = 'audio';
      if (mimeType.startsWith('video/')) type = 'video';

      return res.status(201).json({
        attachment: {
          type,
          name: req.file.originalname || req.file.filename,
          mimeType,
          url: `/uploads/${req.file.filename}`,
          size: req.file.size
        }
      });
    } catch (error) {
      return res.status(500).json({
        message: 'Failed to upload attachment',
        error: String(error)
      });
    }
  }
);

app.get('/api/users/search', authMiddleware, async (req, res) => {
  try {
    const q = normalizeText(req.query.q);
    const qKey = normalizeZentroKey(q);

    if (!q) {
      return res.json({ users: [] });
    }

    const searchRegex = new RegExp(escapeRegExp(q), 'i');
    const dbUsers = await usersCollection
      .find({
        id: { $ne: req.user.id },
        $or: [
          { fullName: searchRegex },
          { zentroNumber: searchRegex },
          ...(qKey ? [{ zentroSearchKey: new RegExp(escapeRegExp(qKey), 'i') }] : [])
        ]
      })
      .limit(20)
      .toArray();

    const users = dbUsers.length > 0
      ? dbUsers
      : (await usersCollection.find({ id: { $ne: req.user.id } }).limit(200).toArray())
          .filter((user) => {
            const fullName = normalizeText(user.fullName).toLowerCase();
            return fullName.includes(q.toLowerCase()) ||
              (qKey && normalizeZentroKey(user.zentroNumber).includes(qKey));
          })
          .slice(0, 20);

    return res.json({ users: users.map(publicUser) });
  } catch (error) {
    return res.status(500).json({
      message: 'User search failed',
      error: String(error)
    });
  }
});

app.get('/api/conversations', authMiddleware, async (req, res) => {
  try {
    const conversations = await conversationsCollection
      .find({ memberIds: req.user.id })
      .toArray();

    const response = await Promise.all(
      conversations.map(async (conversation) => {
        const otherId = conversation.memberIds.find(
          (id) => id !== req.user.id
        );

        const otherUser = otherId
          ? await usersCollection.findOne({ id: otherId })
          : null;

        const messages = await messagesCollection
          .find({ conversationId: conversation.id })
          .sort({ createdAt: -1 })
          .toArray();

        const lastMessage = messages[0] || null;
        const otherPublicUser = otherUser ? publicUser(otherUser, req.user.id) : null;
        const conversationName = otherPublicUser?.fullName || 'Zentro';
        const lastTimestamp = lastMessage?.createdAt ?? null;
        const unreadCount = await messagesCollection.countDocuments({
          conversationId: conversation.id,
          senderId: { $ne: req.user.id },
          readBy: { $ne: req.user.id }
        });

        return {
          id: conversation.id,
          name: conversationName,
          otherUser: otherPublicUser,
          lastMessage: lastMessage
            ? publicMessage(lastMessage)
            : null,
          timestamp: lastTimestamp,
          unreadCount
        };
      })
    );

    response.sort((a, b) => {
      const aTime = a.timestamp ? new Date(a.timestamp).getTime() : 0;
      const bTime = b.timestamp ? new Date(b.timestamp).getTime() : 0;
      return bTime - aTime;
    });

    return res.json({ conversations: response });
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to load conversations',
      error: String(error)
    });
  }
});

app.post('/api/conversations/start', authMiddleware, async (req, res) => {
  try {
    const {
      targetUserId,
      targetZentroNumber,
      zentroNumber,
      zentroId,
      userNumber
    } = req.body;
    const requestedNumber =
      targetZentroNumber || zentroNumber || zentroId || userNumber;
    let target;

    if (targetUserId) {
      target = await usersCollection.findOne({ id: targetUserId });
    } else if (requestedNumber) {
      const cleanNumber = normalizeText(requestedNumber);
      target = await findUserByZentroNumber(cleanNumber);
    }

    if (!target) {
      return res.status(404).json({ 
        message: 'User not found. Make sure the Zentro ID is correct and the user has registered.' 
      });
    }

    if (target.id === req.user.id) {
      return res.status(400).json({ 
        message: 'You cannot start a conversation with yourself' 
      });
    }

    let conversation = await conversationsCollection.findOne({
      memberIds: { $all: [req.user.id, target.id] }
    });

    if (!conversation) {
      conversation = {
        id: uuidv4(),
        memberIds: [req.user.id, target.id],
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString()
      };

      await conversationsCollection.insertOne(conversation);
    }

    return res.json({
      conversation: {
        id: conversation.id,
        memberIds: conversation.memberIds,
        name: target.fullName,
        otherUser: publicUser(target, req.user.id),
        createdAt: conversation.createdAt,
        timestamp: conversation.updatedAt || conversation.createdAt,
        lastMessage: null,
        unreadCount: 0
      }
    });
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to start conversation',
      error: String(error)
    });
  }
});

app.get('/api/conversations/:conversationId/messages', authMiddleware, async (req, res) => {
  try {
    const { conversationId } = req.params;
    const conversation = await conversationsCollection.findOne({
      id: conversationId
    });

    if (!conversation || !conversation.memberIds.includes(req.user.id)) {
      return res.status(404).json({ message: 'Conversation not found' });
    }

    const messages = (await messagesCollection
      .find({
        conversationId,
        ...(normalizeText(req.query.before)
          ? { createdAt: { $lt: normalizeText(req.query.before) } }
          : {})
      })
      .sort({ createdAt: -1 })
      .limit(Math.min(normalizeInt(req.query.limit, 80), 120))
      .toArray()).reverse();

    const viewer = await usersCollection.findOne({ id: req.user.id });
    const canMarkRead = normalizeBool(viewer?.readReceipts, DEFAULT_SETTINGS.readReceipts);

    if (canMarkRead) {
      await messagesCollection.updateMany(
        {
          conversationId,
          senderId: { $ne: req.user.id },
          readBy: { $ne: req.user.id }
        },
        { $addToSet: { readBy: req.user.id } }
      );

      const readMessages = await messagesCollection
        .find({
          conversationId,
          senderId: { $ne: req.user.id },
          readBy: req.user.id
        })
        .toArray();

      for (const readMessage of readMessages) {
        const updatedReadMessage = await refreshMessageDeliveryStatus(readMessage);
        await emitMessageUpdate(conversationId, {
          message: publicMessage(updatedReadMessage)
        });
      }
    }

    const refreshedMessages = await Promise.all(
      messages.map((message) => refreshMessageDeliveryStatus(message))
    );

    return res.json({ messages: refreshedMessages.map(publicMessage) });
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to load messages',
      error: String(error)
    });
  }
});

app.post(
  '/api/conversations/:conversationId/messages',
  authMiddleware,
  rateLimit({
    windowMs: 60 * 1000,
    max: 120,
    keyPrefix: 'send-message'
  }),
  async (req, res) => {
  try {
    const { conversationId } = req.params;
    const { type, text, attachment, replyTo, forwardedFromMessageId } = req.body;
    const cleanType = normalizeText(type) || 'text';
    const cleanText = normalizeText(text);
    const normalizedAttachment = attachment && typeof attachment === 'object'
      ? {
          type: normalizeText(attachment.type) || cleanType,
          name: normalizeText(attachment.name),
          mimeType: normalizeText(attachment.mimeType),
          url: normalizeText(attachment.url),
          localPath: normalizeText(attachment.localPath),
          size: Number(attachment.size || 0),
          ...(attachment.base64 ? { base64: normalizeText(attachment.base64) } : {})
        }
      : null;

    if (cleanType === 'text' && !cleanText) {
      return res.status(400).json({ message: 'Message text is required' });
    }

    if (cleanType !== 'text' && !normalizedAttachment) {
      return res.status(400).json({ message: 'Attachment is required' });
    }

    const conversation = await conversationsCollection.findOne({
      id: conversationId
    });

    if (!conversation || !conversation.memberIds.includes(req.user.id)) {
      return res.status(404).json({ message: 'Conversation not found' });
    }

    let replyPayload = null;
    const replyId = normalizeText(replyTo?.id || replyTo?.messageId);
    if (replyId) {
      const replyMessage = await messagesCollection.findOne({
        id: replyId,
        conversationId
      });
      replyPayload = compactReplyMessage(replyMessage) || null;
    }

    // Encrypt message text if encryption is enabled
    let encryptedText = null;
    if (MESSAGE_ENCRYPTION_ENABLED && cleanType === 'text' && cleanText && MASTER_ENCRYPTION_KEY) {
      try {
        encryptedText = encrypt(cleanText, MASTER_ENCRYPTION_KEY);
      } catch (error) {
        // Encryption failed - fail the request
        return res.status(500).json({
          message: 'Failed to encrypt message'
        });
      }
    }

    const message = {
      id: uuidv4(),
      conversationId,
      senderId: req.user.id,
      senderZentroNumber: req.user.zentroNumber,
      type: cleanType,
      text: cleanText,
      encryptedText: encryptedText,
      attachment: normalizedAttachment,
      replyTo: replyPayload,
      reactions: [],
      pinned: false,
      forwardedFromMessageId: normalizeText(forwardedFromMessageId) || null,
      status: 'sent',
      readBy: [req.user.id],
      createdAt: new Date().toISOString()
    };

    await messagesCollection.insertOne(message);
    await conversationsCollection.updateOne(
      { id: conversationId },
      { $set: { updatedAt: message.createdAt } }
    );

    const recipients = conversation.memberIds.filter((id) => id !== req.user.id);
    let deliveredToOnlineRecipient = false;
    for (const recipientId of recipients) {
      const recipient = await usersCollection.findOne({ id: recipientId });
      const socketId = recipient?.socketId;
      if (socketId) {
        deliveredToOnlineRecipient = true;
        io.to(socketId).emit('message:new', publicMessage(message));
      }
    }

    if (deliveredToOnlineRecipient) {
      message.status = 'delivered';
      await messagesCollection.updateOne(
        { id: message.id },
        { $set: { status: 'delivered' } }
      );
    }

    return res.status(201).json({ message: publicMessage(message) });
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to send message',
      error: String(error)
    });
  }
  }
);

app.patch('/api/messages/:messageId', authMiddleware, async (req, res) => {
  try {
    const { messageId } = req.params;
    const cleanText = normalizeText(req.body?.text);

    const message = await messagesCollection.findOne({ id: messageId });
    if (!message) {
      return res.status(404).json({ message: 'Message not found' });
    }

    if (message.senderId !== req.user.id) {
      return res.status(403).json({ message: 'Not allowed to edit this message' });
    }

    // Encrypt updated message text if encryption is enabled
    let encryptedText = null;
    if (MESSAGE_ENCRYPTION_ENABLED && cleanText && MASTER_ENCRYPTION_KEY) {
      try {
        encryptedText = encrypt(cleanText, MASTER_ENCRYPTION_KEY);
      } catch (error) {
        return res.status(500).json({
          message: 'Failed to encrypt message'
        });
      }
    }

    await messagesCollection.updateOne(
      { id: messageId },
      {
        $set: {
          text: cleanText,
          encryptedText: encryptedText,
          editedAt: new Date().toISOString()
        }
      }
    );

    const updatedMessage = await messagesCollection.findOne({ id: messageId });
    const payload = { message: publicMessage(updatedMessage) };
    await emitMessageUpdate(updatedMessage.conversationId, payload);

    return res.json(payload);
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to edit message',
      error: String(error)
    });
  }
});

app.post('/api/messages/:messageId/reactions', authMiddleware, async (req, res) => {
  try {
    const { messageId } = req.params;
    const emoji = normalizeText(req.body?.emoji);
    const message = await messagesCollection.findOne({ id: messageId });

    if (!message) {
      return res.status(404).json({ message: 'Message not found' });
    }

    const conversation = await conversationsCollection.findOne({
      id: message.conversationId
    });

    if (!conversation || !conversation.memberIds.includes(req.user.id)) {
      return res.status(403).json({ message: 'Not allowed to react to this message' });
    }

    const existing = Array.isArray(message.reactions) ? message.reactions : [];
    const nextReactions = emoji
      ? [
          ...existing.filter((reaction) => reaction.userId !== req.user.id),
          {
            userId: req.user.id,
            zentroNumber: req.user.zentroNumber,
            emoji,
            createdAt: new Date().toISOString()
          }
        ]
      : existing.filter((reaction) => reaction.userId !== req.user.id);

    await messagesCollection.updateOne(
      { id: messageId },
      { $set: { reactions: nextReactions } }
    );

    const updatedMessage = await messagesCollection.findOne({ id: messageId });
    const payload = { message: publicMessage(updatedMessage) };
    await emitMessageUpdate(updatedMessage.conversationId, payload);

    return res.json(payload);
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to save reaction',
      error: String(error)
    });
  }
});

app.patch('/api/conversations/:conversationId/pinned-message', authMiddleware, async (req, res) => {
  try {
    const { conversationId } = req.params;
    const messageId = normalizeText(req.body?.messageId);
    const pinned = req.body?.pinned !== false;

    const conversation = await conversationsCollection.findOne({ id: conversationId });
    if (!conversation || !conversation.memberIds.includes(req.user.id)) {
      return res.status(404).json({ message: 'Conversation not found' });
    }

    if (pinned) {
      const message = await messagesCollection.findOne({ id: messageId, conversationId });
      if (!message) {
        return res.status(404).json({ message: 'Message not found' });
      }

      await messagesCollection.updateMany(
        { conversationId },
        { $set: { pinned: false, pinnedAt: null } }
      );
      await messagesCollection.updateOne(
        { id: messageId },
        { $set: { pinned: true, pinnedAt: new Date().toISOString() } }
      );
      await conversationsCollection.updateOne(
        { id: conversationId },
        { $set: { pinnedMessageId: messageId } }
      );
    } else {
      await messagesCollection.updateOne(
        { id: messageId },
        { $set: { pinned: false, pinnedAt: null } }
      );
      await conversationsCollection.updateOne(
        { id: conversationId },
        { $set: { pinnedMessageId: null } }
      );
    }

    const updatedMessage = await messagesCollection.findOne({ id: messageId });
    if (updatedMessage) {
      await emitMessageUpdate(conversationId, { message: publicMessage(updatedMessage) });
    }
    await emitConversationUpdate(conversationId, {
      conversationId,
      pinnedMessageId: pinned ? messageId : null
    });

    return res.json({
      ok: true,
      pinnedMessageId: pinned ? messageId : null,
      message: updatedMessage ? publicMessage(updatedMessage) : null
    });
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to update pinned message',
      error: String(error)
    });
  }
});

app.delete('/api/messages/:messageId', authMiddleware, async (req, res) => {
  try {
    const { messageId } = req.params;

    const message = await messagesCollection.findOne({ id: messageId });
    if (!message) {
      return res.status(404).json({ message: 'Message not found' });
    }

    if (message.senderId !== req.user.id) {
      return res.status(403).json({ message: 'Not allowed to delete this message' });
    }

    await messagesCollection.deleteOne({ id: messageId });

    await emitMessageDelete(message.conversationId, {
      id: messageId,
      conversationId: message.conversationId
    });

    return res.json({ ok: true });
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to delete message',
      error: String(error)
    });
  }
});

// Keep old backward-compatible endpoints if existing clients rely on them
app.get('/api/messages/:conversationId', authMiddleware, async (req, res) => {
  try {
    const { conversationId } = req.params;
    const conversation = await conversationsCollection.findOne({
      id: conversationId
    });

    if (!conversation || !conversation.memberIds.includes(req.user.id)) {
      return res.status(404).json({ message: 'Conversation not found' });
    }

    const messages = (await messagesCollection
      .find({
        conversationId,
        ...(normalizeText(req.query.before)
          ? { createdAt: { $lt: normalizeText(req.query.before) } }
          : {})
      })
      .sort({ createdAt: -1 })
      .limit(Math.min(normalizeInt(req.query.limit, 80), 120))
      .toArray()).reverse();

    const viewer = await usersCollection.findOne({ id: req.user.id });
    const canMarkRead = normalizeBool(viewer?.readReceipts, DEFAULT_SETTINGS.readReceipts);

    if (canMarkRead) {
      await messagesCollection.updateMany(
        {
          conversationId,
          senderId: { $ne: req.user.id },
          readBy: { $ne: req.user.id }
        },
        { $addToSet: { readBy: req.user.id } }
      );

      const readMessages = await messagesCollection
        .find({
          conversationId,
          senderId: { $ne: req.user.id },
          readBy: req.user.id
        })
        .toArray();

      for (const readMessage of readMessages) {
        const updatedReadMessage = await refreshMessageDeliveryStatus(readMessage);
        await emitMessageUpdate(conversationId, {
          message: publicMessage(updatedReadMessage)
        });
      }
    }

    const refreshedMessages = await Promise.all(
      messages.map((message) => refreshMessageDeliveryStatus(message))
    );

    return res.json({ messages: refreshedMessages.map(publicMessage) });
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to load messages',
      error: String(error)
    });
  }
});

app.post('/api/messages/send', authMiddleware, async (req, res) => {
  try {
    const { conversationId, text } = req.body;
    const cleanText = normalizeText(text);

    if (!cleanText) {
      return res.status(400).json({ message: 'Message text is required' });
    }

    const conversation = await conversationsCollection.findOne({
      id: conversationId
    });

    if (!conversation || !conversation.memberIds.includes(req.user.id)) {
      return res.status(404).json({ message: 'Conversation not found' });
    }

    const message = {
      id: uuidv4(),
      conversationId,
      senderId: req.user.id,
      senderZentroNumber: req.user.zentroNumber,
      type: 'text',
      text: cleanText,
      attachment: null,
      status: 'sent',
      readBy: [req.user.id],
      createdAt: new Date().toISOString()
    };

    await messagesCollection.insertOne(message);
    await conversationsCollection.updateOne(
      { id: conversationId },
      { $set: { updatedAt: message.createdAt } }
    );

    return res.status(201).json({ message: publicMessage(message) });
  } catch (error) {
    return res.status(500).json({
      message: 'Failed to send message',
      error: String(error)
    });
  }
});

io.on('connection', async (socket) => {
  try {
    const zentroNumber = normalizeText(
      socket.handshake.auth?.zentroNumber || socket.handshake.query?.zentroNumber
    );
    const user = await findUserByZentroNumber(zentroNumber);

    if (!user) {
      socket.disconnect(true);
      return;
    }

    onlineSockets.set(user.zentroNumber, socket.id);
    await usersCollection.updateOne(
      { id: user.id },
      {
        $set: {
          socketId: socket.id,
          isOnline: true,
          lastSeen: new Date().toISOString()
        }
      }
    );

    io.emit('presence:update', {
      zentroNumber: user.zentroNumber,
      isOnline: true,
      lastSeen: new Date().toISOString()
    });

    socket.on('typing:start', async (data) => {
      await emitTyping(data?.conversationId, user, true);
    });

    socket.on('typing:stop', async (data) => {
      await emitTyping(data?.conversationId, user, false);
    });

    socket.on('start-call', async (data) => {
      const targetUserId = normalizeText(data?.targetUserId);
      const target = await usersCollection.findOne({
        $or: [
          { id: targetUserId },
          { userId: targetUserId },
          { zentroNumber: targetUserId }
        ]
      });
      const socketId = target?.socketId;
      if (socketId) {
        io.to(socketId).emit('incoming-call', {
          callerId: user.id,
          callerName: normalizeText(data?.callerName) || buildFullName(user.firstName, user.lastName) || 'Zentro user',
          callerZentroId: user.zentroNumber,
          channelName: normalizeText(data?.channelName),
          callType: normalizeText(data?.callType) || 'voice'
        });
      }
    });

    socket.on('accept-call', async (data) => {
      const callerId = normalizeText(data?.callerId);
      const caller = await usersCollection.findOne({ id: callerId });
      if (caller?.socketId) {
        io.to(caller.socketId).emit('call-accepted', {
          acceptedBy: user.id,
          channelName: normalizeText(data?.channelName),
          callType: normalizeText(data?.callType) || 'voice'
        });
      }
    });

    socket.on('reject-call', async (data) => {
      const callerId = normalizeText(data?.callerId);
      const caller = await usersCollection.findOne({ id: callerId });
      if (caller?.socketId) {
        io.to(caller.socketId).emit('call-rejected', {
          rejectedBy: user.id,
          channelName: normalizeText(data?.channelName)
        });
      }
    });

    socket.on('end-call', async (data) => {
      const targetUserId = normalizeText(data?.targetUserId);
      const target = await usersCollection.findOne({
        $or: [
          { id: targetUserId },
          { userId: targetUserId },
          { zentroNumber: targetUserId }
        ]
      });
      if (target?.socketId) {
        io.to(target.socketId).emit('call-ended', {
          endedBy: user.id,
          channelName: normalizeText(data?.channelName)
        });
      }
    });

    socket.on('upgrade-call', async (data) => {
      const targetUserId = normalizeText(data?.targetUserId);
      const target = await usersCollection.findOne({
        $or: [
          { id: targetUserId },
          { userId: targetUserId },
          { zentroNumber: targetUserId }
        ]
      });
      if (target?.socketId) {
        io.to(target.socketId).emit('call-upgraded', {
          upgradedBy: user.id,
          callerName:
            normalizeText(data?.callerName) ||
            buildFullName(user.firstName, user.lastName) ||
            'Zentro user',
          channelName: normalizeText(data?.channelName),
          callType: 'video'
        });
      }
    });

    socket.on('disconnect', async () => {
      if (onlineSockets.get(user.zentroNumber) === socket.id) {
        onlineSockets.delete(user.zentroNumber);
      }

      const lastSeen = new Date().toISOString();
      await usersCollection.updateOne(
        { id: user.id },
        {
          $set: {
            socketId: null,
            isOnline: false,
            lastSeen
          }
        }
      );

      io.emit('presence:update', {
        zentroNumber: user.zentroNumber,
        isOnline: false,
        lastSeen
      });
    });
  } catch (error) {
    console.error('Socket connection error:', error);
    socket.disconnect(true);
  }
});

async function emitTyping(conversationId, user, isTyping) {
  const cleanConversationId = normalizeText(conversationId);
  if (!cleanConversationId || !user) return;

  const conversation = await conversationsCollection.findOne({
    id: cleanConversationId
  });

  if (!conversation || !conversation.memberIds.includes(user.id)) return;

  const recipients = conversation.memberIds.filter((id) => id !== user.id);
  for (const recipientId of recipients) {
    const recipient = await usersCollection.findOne({ id: recipientId });
    const socketId = recipient?.socketId;
    if (socketId) {
      io.to(socketId).emit('typing:update', {
        conversationId: cleanConversationId,
        zentroNumber: user.zentroNumber,
        isTyping
      });
    }
  }
}

app.use((error, _req, res, next) => {
  if (!error) {
    next();
    return;
  }

  if (error instanceof multer.MulterError) {
    return res.status(400).json({
      message:
        error.code === 'LIMIT_FILE_SIZE'
          ? 'Image is too large. Please choose an image under 8 MB.'
          : error.message
    });
  }

  if (error.message === 'Only image uploads are allowed') {
    return res.status(400).json({ message: error.message });
  }

  return res.status(500).json({
    message: 'Server error',
    error: String(error)
  });
});

connectDatabase()
  .then(async () => {
    await backfillUserSearchKeys();
    // Create system account on startup if it doesn't exist
    await createSystemAccount();
    
    server.listen(PORT, '0.0.0.0', () => {});
  })
  .catch((error) => {
    // Silent error handling - no logging of connection errors
    process.exit(1);
  });

// Create system account on startup
async function createSystemAccount() {
  try {
    const existing = await usersCollection.findOne({ zentroNumber: '+1 000 0000001' });
    if (existing) {
      await usersCollection.updateOne(
        { id: existing.id },
        {
          $set: {
            zentroSearchKey: normalizeZentroKey(existing.zentroNumber),
            isPremium: true,
            isVerified: true,
            isSystem: true,
            ...DEFAULT_SETTINGS
          }
        }
      );
      return;
    }
    
    const passwordHash = await bcrypt.hash('zentro123', 10);
    const systemUser = {
      id: uuidv4(),
      firstName: 'Zentro',
      lastName: 'System',
      fullName: 'Zentro System',
      passwordHash: passwordHash,
      zentroNumber: '+1 000 0000001',
      zentroSearchKey: normalizeZentroKey('+1 000 0000001'),
      profileImageUrl: null,
      isPremium: true,
      isVerified: true,
      isSystem: true,
      coins: 0,
      ...DEFAULT_SETTINGS,
      createdAt: new Date().toISOString()
    };
    
    await usersCollection.insertOne(systemUser);
  } catch (err) {
    // Silent error handling - no logging of sensitive data
  }
}
