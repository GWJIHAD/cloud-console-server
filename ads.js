// ads.js — k24 rewards app back-end for cloud-console-server.
//
// Mounted by server.js BEFORE the console route guard. Existing console routes
// (/health, /exec, /ls, /cat, /rm) are not changed by this file.
//
// User app routes (Firebase ID token in "Authorization: Bearer <token>"):
//   POST /api/integrity/nonce     one-time nonce for a Play Integrity request
//   POST /api/device/bind         bind a Google account to a phone (max 2 accounts per phone)
//   POST /api/session/heartbeat   server clock + daily earning allowance (6h per day)
//   GET  /api/offers              rotated network offers (never in a WebView)
//   POST /api/cashout             request a manual bKash payout (min 50 taka)
//   POST /api/logout              leave the app; only when the owner set allowLogout
//
// Network postback route:
//   GET|POST /postback/:networkId per-network secret, idempotent by txn id
//
// Owner routes:
//   GET  /admin/ads/me            confirms owner admin access
//   GET  /admin/ads/settings      settings + network list + postback URLs
//   POST /admin/ads/settings      save bKash number
//   POST /admin/ads/networks      add network
//   POST /admin/ads/networks/:id  edit network or enable/disable it
//   POST /admin/ads/networks/:id/delete
//   POST /admin/ads/claim-owner   set custom claim admin=true (console secret only)
//   GET  /admin/ads/users                      list + search (?q= device code, name, email)
//   POST /admin/ads/users/:uid/reset-device    remove this user from the device lock
//   POST /admin/ads/users/:uid/allow-logout    {allow: true|false}
//   GET  /admin/ads/payouts
//   POST /admin/ads/payouts/:id/status
//
// Admin auth: the web admin page sends X-Console-Secret. The admin Android app
// sends only a Firebase ID token. Token access needs BOTH uid == OWNER_UID and
// the custom claim admin === true. Nothing is decided on the phone.
//
// Environment:
//   FIREBASE_SERVICE_ACCOUNT       service-account JSON as one line
//   OWNER_UID                      default qUZTS31AyqbpGRpiTeAKV7wVLVo1
//   POSTBACK_SECRET                env override for the OGAds network secret
//   OGADS_API_KEY                  env override for the OGAds network key
//   OGADS_API_URL                  default https://appcomplete.org/api/v2
//   OGADS_CTYPE                    optional bitwise filter, default "1|2"
//   OFFERS_JSON                    optional JSON array fallback for offers
//   USD_BDT_RATE                   default 120
//   BKASH_NUMBER                   env override for the bKash number
//   PUBLIC_BASE_URL                used to build postback URLs
//   PLAY_INTEGRITY_REQUIRED        "1" (default) or "0" (skip check for local tests)
//   PLAY_INTEGRITY_ALLOW_SIDELOAD  "1" accepts UNRECOGNIZED_VERSION/UNEVALUATED app verdicts
//   IP_LOOKUP_DISABLED=1           optional, skip the VPN/datacenter lookup
//   IP_API_URL                     optional, default http://ip-api.com/json/
//
// Money rule: 100 points = 1 taka (1 point = 1 poisha). A conversion pays
// payout (USD) x USD_BDT_RATE taka. Half goes to the user as points, half is
// recorded as owner share. Points are credited ONLY here, from a postback.

'use strict';

const crypto = require('crypto');
const express = require('express');
const admin = require('firebase-admin');

const DAILY_EARN_MS = 6 * 60 * 60 * 1000; // 6 hours of earning per day, any time
const ACTIVE_GAP_MS = 20 * 60 * 1000; // gap counted as earning time only when at most 20 min
const MAX_DEVICE_ACCOUNTS = 2; // a phone can hold at most 2 accounts; a 3rd is refused
const DEVICE_CODE_LEN = 12;
const DEVICE_CODE_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; // A-Z, 2-9; no 0/O, 1/I/L
const VPN_BLOCK_MS = 24 * 60 * 60 * 1000;
const IP_HOLD_MS = 24 * 60 * 60 * 1000;
const NONCE_MS = 5 * 60 * 1000;
const MAX_ACCOUNTS_PER_IP = 2;
const MIN_CASHOUT_TAKA = 50;
const POINTS_PER_TAKA = 100;
const MIN_SECRET_LEN = 16;
const MAX_NETWORKS = 15;
const OWNER_UID = String(process.env.OWNER_UID || '').trim() || 'qUZTS31AyqbpGRpiTeAKV7wVLVo1';
const APP_PACKAGE = String(process.env.APP_PACKAGE_NAME || '').trim() || 'com.k24.rewards';
const CLOUD_PROJECT_NUMBER = Number(process.env.PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER) || 417249442161;
const MSG_DEVICE_LOCKED = 'এই ফোনে সর্বোচ্চ ২টি একাউন্ট চলবে। নতুন একাউন্ট খোলা যাবে না।';
const MSG_DEVICE_FULL = 'এই ফোনে ইতিমধ্যে ২টি একাউন্ট আছে। তৃতীয় একাউন্ট খোলা যাবে না।';
const MSG_CLONE = 'ক্লোন বা ডুয়াল অ্যাপে এই অ্যাপ চলবে না।';
const MSG_VPN = 'VPN বা ডাটা সেন্টারের নেটওয়ার্ক থেকে অ্যাক্সেস ২৪ ঘণ্টার জন্য বন্ধ আছে।';
const MSG_IP_HOLD = 'এই ইন্টারনেট থেকে অনেকগুলো একাউন্ট খোলা হয়েছে। ২৪ ঘণ্টা পরে আবার চেষ্টা করুন।';
const MSG_NOT_CONFIGURED =
  'সার্ভার এখনো সেটআপ হয়নি। (Server not configured: FIREBASE_SERVICE_ACCOUNT is missing.)';
const MSG_BLOCKED_EARN = 'এই ডিভাইসে আয় বন্ধ আছে। ডিভাইসের নিরাপত্তা যাচাই ব্যর্থ হয়েছে।';
const DAY_MS = 24 * 60 * 60 * 1000;

class AppError extends Error {
  constructor(status, code, message, extra) {
    super(message);
    this.status = status;
    this.code = code;
    this.detail = (extra && extra.detail) || '';
    this.retryAt = (extra && extra.retryAt) || 0;
  }
}

/* --------------------------------- helpers -------------------------------- */

function sha256(text) {
  return crypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
}

function base64UrlSha256(text) {
  return crypto.createHash('sha256').update(String(text), 'utf8').digest('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function safeEqual(a, b) {
  const left = Buffer.from(String(a || ''), 'utf8');
  const right = Buffer.from(String(b || ''), 'utf8');
  if (left.length !== right.length) return false;
  try {
    return crypto.timingSafeEqual(left, right);
  } catch (e) {
    return false;
  }
}

function cleanStr(value, max) {
  if (value === undefined || value === null) return '';
  return String(value).trim().slice(0, max || 200);
}

function toMs(value) {
  if (!value) return 0;
  if (typeof value.toMillis === 'function') return value.toMillis();
  if (value instanceof Date) return value.getTime();
  if (typeof value === 'number') return value;
  const parsed = Date.parse(String(value));
  return Number.isFinite(parsed) ? parsed : 0;
}

function ts(ms) {
  return admin.firestore.Timestamp.fromMillis(ms);
}

function iso(ms) {
  return ms ? new Date(ms).toISOString() : null;
}

function parseJsonArrayEnv(name) {
  const raw = process.env[name];
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : null;
  } catch (e) {
    console.error(name + ' is not valid JSON: ' + e.message);
    return null;
  }
}

function clientIp(req) {
  let ip = String(req.ip || (req.socket && req.socket.remoteAddress) || '').trim();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  return ip;
}

function isPrivateIp(ip) {
  if (!ip) return true;
  if (ip === '::1' || ip === '127.0.0.1') return true;
  if (ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('169.254.')) return true;
  if (ip.startsWith('fc') || ip.startsWith('fd') || ip.startsWith('fe80:')) return true;
  const m = /^172\.(\d+)\./.exec(ip);
  if (m) {
    const second = Number(m[1]);
    if (second >= 16 && second <= 31) return true;
  }
  return false;
}

/* ------------------------------- rate limiting ----------------------------- */

const rateBuckets = new Map();

function takeRateToken(key, windowMs, max, now) {
  if (rateBuckets.size > 5000) {
    for (const [k, v] of rateBuckets) {
      if (v.resetAt <= now) rateBuckets.delete(k);
    }
    if (rateBuckets.size > 5000) rateBuckets.clear();
  }
  let bucket = rateBuckets.get(key);
  if (!bucket || bucket.resetAt <= now) {
    bucket = { count: 0, resetAt: now + windowMs };
    rateBuckets.set(key, bucket);
  }
  bucket.count += 1;
  return {
    allowed: bucket.count <= max,
    remaining: Math.max(0, max - bucket.count),
    retryAfterSeconds: Math.max(1, Math.ceil((bucket.resetAt - now) / 1000))
  };
}

function rateLimit(options) {
  return function rateLimitMiddleware(req, res, next) {
    const now = Date.now();
    const key = options.scope + '|' + (options.keyFn ? options.keyFn(req) : clientIp(req));
    const result = takeRateToken(key, options.windowMs, options.max, now);
    res.setHeader('X-RateLimit-Limit', String(options.max));
    res.setHeader('X-RateLimit-Remaining', String(result.remaining));
    if (!result.allowed) {
      res.setHeader('Retry-After', String(result.retryAfterSeconds));
      return res.status(429).json({
        ok: false,
        code: 'RATE_LIMITED',
        error: 'অনেক বেশি অনুরোধ এসেছে। একটু পরে আবার চেষ্টা করুন।',
        retryAfterSeconds: result.retryAfterSeconds
      });
    }
    next();
  };
}

/* ------------------------------- IP reputation ----------------------------- */

const ipLookupCache = new Map();
const IP_CACHE_MS = 6 * 60 * 60 * 1000;

async function lookupIp(ip) {
  if (process.env.IP_LOOKUP_DISABLED === '1' || isPrivateIp(ip)) {
    return { blocked: false, checked: false };
  }
  const cached = ipLookupCache.get(ip);
  if (cached && cached.expiresAt > Date.now()) return cached.result;

  let result = { blocked: false, checked: false };
  try {
    const base = process.env.IP_API_URL || 'http://ip-api.com/json/';
    const url = base + encodeURIComponent(ip) + '?fields=status,proxy,hosting,country';
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2500);
    try {
      const res = await fetch(url, { signal: controller.signal });
      if (res.ok) {
        const data = await res.json();
        if (data && data.status === 'success') {
          result = {
            blocked: data.proxy === true || data.hosting === true,
            checked: true,
            country: cleanStr(data.country, 60)
          };
        }
      }
    } finally {
      clearTimeout(timer);
    }
  } catch (e) {
    // Lookup service down: do not block real users. Retry after a short cache.
    result = { blocked: false, checked: false };
  }

  if (ipLookupCache.size > 2000) ipLookupCache.clear();
  ipLookupCache.set(ip, { expiresAt: Date.now() + (result.checked ? IP_CACHE_MS : 5 * 60 * 1000), result });
  return result;
}

/* ---------------------------------- money --------------------------------- */

function pointsToTaka(points) {
  return Math.floor(Math.max(0, Number(points) || 0) / POINTS_PER_TAKA);
}

function usdToShares(payoutUsd, rate) {
  // 1 taka = 100 poisha = 100 points, so 1 point is 1 poisha.
  const grossPaise = Math.round(payoutUsd * rate * 100);
  const userPoints = Math.floor(grossPaise / 2);
  const ownerPoints = grossPaise - userPoints;
  return { grossPaise, userPoints, ownerPoints };
}

function normalizeBkash(raw) {
  let value = String(raw || '').replace(/[\s-]/g, '');
  if (/^\+?8801[3-9]\d{8}$/.test(value)) value = '0' + value.replace(/^\+?880/, '');
  if (!/^01[3-9]\d{8}$/.test(value)) return '';
  return value;
}

/* ------------------------------- fingerprint ------------------------------- */

function readFingerprint(body) {
  const f = body && body.fingerprint;
  if (!f || typeof f !== 'object') {
    throw new AppError(400, 'BAD_FINGERPRINT', 'ডিভাইসের তথ্য পাওয়া যায়নি। আবার চেষ্টা করুন।');
  }
  const out = {};
  for (const key of ['model', 'screen', 'timezone', 'locale']) {
    const value = cleanStr(f[key], 120);
    if (!value) throw new AppError(400, 'BAD_FINGERPRINT', 'ডিভাইসের তথ্য অসম্পূর্ণ। আবার চেষ্টা করুন।');
    out[key] = value;
  }
  return out;
}

function fingerprintHash(fingerprint) {
  return sha256([fingerprint.model, fingerprint.screen, fingerprint.timezone, fingerprint.locale].join('|'));
}

/* ---------------------------- daily allowance ----------------------------- */

const DHAKA_OFFSET_MS = 6 * 60 * 60 * 1000; // Asia/Dhaka is UTC+6 all year

function dhakaDay(now) {
  return new Date(now + DHAKA_OFFSET_MS).toISOString().slice(0, 10);
}

// Next midnight in Dhaka, as UTC milliseconds.
function dayResetAt(now) {
  const dayStart = Date.parse(dhakaDay(now) + 'T00:00:00.000Z') - DHAKA_OFFSET_MS;
  return dayStart + DAY_MS;
}

function newDeviceCode() {
  let out = '';
  for (let i = 0; i < DEVICE_CODE_LEN; i += 1) {
    out += DEVICE_CODE_ALPHABET[crypto.randomInt(0, DEVICE_CODE_ALPHABET.length)];
  }
  return out;
}

// Accepts "abcd efgh jkmn", "abcd-efgh-jkmn" or "ABCDEFGHJKMN".
function normalizeDeviceCode(raw) {
  return String(raw || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, DEVICE_CODE_LEN);
}

// device_locks documents written before this phase have a single `uid` field.
function lockUids(lock) {
  if (!lock) return [];
  if (Array.isArray(lock.uids)) {
    return lock.uids.filter((u) => typeof u === 'string' && u.length > 0);
  }
  return typeof lock.uid === 'string' && lock.uid ? [lock.uid] : [];
}

// Pure function. Daily rule: DAILY_EARN_MS (6 hours) of earning time per
// Dhaka calendar day, usable at any time; there is no forced break.
// Time counts while the app is active: `accrue` adds the gap since the last
// call only when that gap is at most ACTIVE_GAP_MS, so a long absence is not
// charged, but time spent on an offer in Chrome is charged.
// `changed` means the stored earn fields must be written back.
function effectiveSession(user, now, accrue) {
  const data = user || {};
  const today = dhakaDay(now);
  const storedDay = cleanStr(data.earnDay, 10);
  const newDay = storedDay !== today;
  let usedMs = newDay ? 0 : Math.max(0, Math.min(DAILY_EARN_MS, Number(data.earnUsedMs) || 0));
  const lastAt = newDay ? 0 : toMs(data.earnLastAt);
  if (accrue && lastAt > 0) {
    const delta = now - lastAt;
    if (delta > 0 && delta <= ACTIVE_GAP_MS) {
      usedMs = Math.min(DAILY_EARN_MS, usedMs + delta);
    }
  }
  const limitReached = usedMs >= DAILY_EARN_MS;
  const resetsAt = dayResetAt(now);
  const remainingMs = limitReached ? Math.max(0, resetsAt - now) : DAILY_EARN_MS - usedMs;
  return {
    state: limitReached ? 'limit' : 'earning',
    remainingMs,
    usedMs,
    resetsAt,
    day: today,
    changed: accrue && (newDay || usedMs !== (Number(data.earnUsedMs) || 0) || lastAt !== now)
  };
}

function sessionOut(session, now) {
  return {
    state: session.state,
    remainingSeconds: Math.max(0, Math.ceil(session.remainingMs / 1000)),
    usedSeconds: Math.floor(session.usedMs / 1000),
    limitSeconds: Math.floor(DAILY_EARN_MS / 1000),
    sessionStartAt: null,
    breakUntil: session.state === 'limit' ? iso(session.resetsAt) : null,
    resetsAt: iso(session.resetsAt),
    dailyLimit: session.state === 'limit',
    serverNow: iso(now),
    serverNowMs: now
  };
}

function earningBlockMessage(reason) {
  if (reason === 'root_detected') return 'ফোন রুট করা আছে বলে এই ডিভাইসে আয় বন্ধ আছে।';
  if (reason === 'emulator_detected') return 'এমুলেটরে অ্যাপ চলছে বলে এই ডিভাইসে আয় বন্ধ আছে।';
  if (reason === 'device_integrity_failed') return 'ডিভাইসের নিরাপত্তা যাচাই ব্যর্থ হয়েছে বলে আয় বন্ধ আছে।';
  return MSG_BLOCKED_EARN;
}

function userOut(user, uid) {
  const points = Math.max(0, Number(user && user.points) || 0);
  const blocked = !!(user && user.earningBlocked === true);
  return {
    uid,
    name: cleanStr(user && user.name, 80),
    email: cleanStr(user && user.email, 200),
    points,
    taka: pointsToTaka(points),
    totalPaidTaka: Number(user && user.totalPaidTaka) || 0,
    deviceId: cleanStr(user && user.deviceId, 128),
    deviceCode: cleanStr(user && user.deviceCode, 12),
    allowLogout: !!(user && user.allowLogout === true),
    holdUntil: iso(toMs(user && user.holdUntil)),
    bannedUntil: iso(toMs(user && user.bannedUntil)),
    earningBlocked: blocked,
    earningBlockedReason: blocked ? cleanStr(user.earningBlockedReason, 60) || 'device_risk' : '',
    earningBlockedMessage: blocked ? earningBlockMessage(cleanStr(user.earningBlockedReason, 60)) : ''
  };
}

/* ------------------------------ network settings --------------------------- */

function slugifyNetwork(name) {
  const slug = String(name || '').toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 28);
  return /^[a-z0-9][a-z0-9_-]{1,29}$/.test(slug) ? slug : '';
}

function validNetworkId(id) {
  return /^[a-z0-9][a-z0-9_-]{1,29}$/.test(String(id || ''));
}

function cleanNetworkName(name) {
  return cleanStr(String(name || '').replace(/\s+/g, ' '), 40);
}

// Convert stored networks (old string list or new object list) into objects.
function normalizeStoredNetworks(raw) {
  const doc = raw || {};
  const list = Array.isArray(doc.networks) ? doc.networks : [];
  const out = [];
  const seen = new Set();
  for (const item of list) {
    if (typeof item === 'string') {
      const id = item.toLowerCase().trim();
      if (!validNetworkId(id) || seen.has(id)) continue;
      seen.add(id);
      out.push({
        id,
        name: id === 'ogads' ? 'OGAds' : id,
        apiKey: id === 'ogads' ? cleanStr(doc.ogadsApiKey, 500) : '',
        postbackSecret: id === 'ogads' ? cleanStr(doc.postbackSecret, 500) : '',
        enabled: true,
        createdAt: null,
        updatedAt: null
      });
    } else if (item && typeof item === 'object') {
      const id = cleanStr(item.id, 30).toLowerCase();
      if (!validNetworkId(id) || seen.has(id)) continue;
      seen.add(id);
      out.push({
        id,
        name: cleanNetworkName(item.name || (id === 'ogads' ? 'OGAds' : id)) || id,
        apiKey: cleanStr(item.apiKey, 500),
        postbackSecret: cleanStr(item.postbackSecret, 500),
        enabled: item.enabled !== false,
        createdAt: item.createdAt || null,
        updatedAt: item.updatedAt || null
      });
    }
  }
  return out;
}

function defaultOgadsNetwork(raw) {
  return {
    id: 'ogads',
    name: 'OGAds',
    apiKey: cleanStr(raw && raw.ogadsApiKey, 500),
    postbackSecret: cleanStr(raw && raw.postbackSecret, 500),
    enabled: true,
    createdAt: null,
    updatedAt: null
  };
}

async function loadSettings(db) {
  const envKey = cleanStr(process.env.OGADS_API_KEY, 500);
  const envPostback = cleanStr(process.env.POSTBACK_SECRET, 500);
  const envBkash = cleanStr(process.env.BKASH_NUMBER, 40);

  let stored = {};
  if (db) {
    try {
      const snap = await db.doc('settings/ads_app').get();
      stored = snap.exists ? snap.data() || {} : {};
    } catch (e) {
      console.error('settings/ads_app read failed: ' + e.message);
    }
  }

  let networks = normalizeStoredNetworks(stored);
  // First run or legacy document without a usable list: keep OGAds as entry 1.
  if (!networks.length) networks = [defaultOgadsNetwork(stored)];

  for (const net of networks) {
    net.apiKeySource = net.apiKey ? 'firestore' : 'none';
    net.postbackSecretSource = net.postbackSecret ? 'firestore' : 'none';
    if (net.id === 'ogads') {
      if (envKey) {
        net.apiKey = envKey;
        net.apiKeySource = 'env';
      }
      if (envPostback) {
        net.postbackSecret = envPostback;
        net.postbackSecretSource = 'env';
      }
    }
  }

  const storedBkash = cleanStr(stored.bkashNumber, 40);
  return {
    bkashNumber: envBkash || storedBkash,
    bkashSource: envBkash ? 'env' : storedBkash ? 'firestore' : 'none',
    networks
  };
}

function publicBase(req) {
  const envBase = cleanStr(process.env.PUBLIC_BASE_URL, 300).replace(/\/+$/, '');
  if (/^https?:\/\//i.test(envBase)) return envBase;
  return req.protocol + '://' + req.get('host');
}

function buildPostbackUrl(req, networkId, secret) {
  const base = publicBase(req);
  const sec = encodeURIComponent(secret || 'POSTBACK_SECRET');
  return (
    base +
    '/postback/' +
    encodeURIComponent(networkId || 'ogads') +
    '?secret=' +
    sec +
    '&user={aff_sub4}&txn={aff_sub5}&payout={payout}&offer={offer_id}&ip={session_ip}'
  );
}

function adminState(req, settings) {
  const networks = settings.networks.map((net) => ({
    id: net.id,
    name: net.name,
    apiKey: net.apiKey,
    postbackSecret: net.postbackSecret,
    enabled: net.enabled !== false,
    apiKeySource: net.apiKeySource,
    postbackSecretSource: net.postbackSecretSource,
    postbackUrl: buildPostbackUrl(req, net.id, net.postbackSecret)
  }));
  return {
    settings: {
      bkashNumber: settings.bkashNumber,
      networks
    },
    sources: { bkashNumber: settings.bkashSource },
    postbackUrl: networks.length ? networks[0].postbackUrl : ''
  };
}

/* ---------------------------------- offers -------------------------------- */

const offersCache = new Map();
const OFFERS_CACHE_MS = 5 * 60 * 1000;

function normalizeOffers(raw, network) {
  const list = Array.isArray(raw) ? raw : raw && Array.isArray(raw.offers) ? raw.offers : [];
  const out = [];
  let index = 0;
  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    const url = cleanStr(item.url || item.tracking_link || item.trackingLink || item.link || item.offer_url || item.offerUrl, 2000);
    if (!/^https:\/\//i.test(url)) continue;
    const payoutRaw = item.payout !== undefined ? item.payout : item.amount !== undefined ? item.amount : item.revenue;
    const payoutUsd = Number(payoutRaw);
    const title = cleanStr(item.name || item.title || item.offer_name || item.offerName || 'অফার', 120) || 'অফার';
    const description = cleanStr(item.description || item.desc || item.instructions || item.ad_copy || '', 300);
    const image = cleanStr(item.image || item.image_url || item.icon || item.thumbnail || item.creative || '', 1000);
    const id = cleanStr(item.id || item.offer_id || item.offerId || item.campaign_id || 'offer-' + index, 100);
    out.push({
      id: id || 'offer-' + index,
      network,
      title,
      description,
      image: /^https:\/\//i.test(image) ? image : '',
      url,
      payoutUsd: Number.isFinite(payoutUsd) && payoutUsd > 0 ? payoutUsd : 0
    });
    index += 1;
  }
  return out;
}

async function fetchOgadsOffers(req, apiKey, ip) {
  const endpoint = cleanStr(process.env.OGADS_API_URL, 300) || 'https://appcomplete.org/api/v2';
  const params = new URLSearchParams();
  params.set('ip', ip || '127.0.0.1');
  params.set('user_agent', cleanStr(req.get('User-Agent'), 300) || 'k24-app');
  params.set('lang', 'bn');
  params.set('max', '20');
  params.set('ctype', cleanStr(process.env.OGADS_CTYPE, 20) || '1|2');
  params.set('aff_sub4', cleanStr(req.auth && req.auth.uid, 100));

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const res = await fetch(endpoint + (endpoint.includes('?') ? '&' : '?') + params.toString(), {
      headers: { Authorization: 'Bearer ' + apiKey, Accept: 'application/json' },
      signal: controller.signal
    });
    if (!res.ok) throw new Error('OGAds answered HTTP ' + res.status);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

// OGAds has a live Offer API adapter. Other networks in the list receive
// postbacks and have their own postback URL. OFFERS_JSON supplies fallback
// offers for the first enabled network when no live adapter is configured.
async function getRawOffers(req, settings, ip) {
  const enabled = settings.networks.filter((n) => n.enabled !== false);
  if (!enabled.length) return { network: '', raw: [], source: 'none' };
  const fallback = parseJsonArrayEnv('OFFERS_JSON') || [];
  const ogads = enabled.find((n) => n.id === 'ogads');
  const first = ogads || enabled[0];

  if (ogads && ogads.apiKey) {
    const cacheKey = sha256(cleanStr(ip, 80) + '|' + cleanStr(req.get('User-Agent'), 300)).slice(0, 32);
    const cached = offersCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      return { network: 'ogads', raw: cached.raw, source: 'ogads-cache' };
    }
    try {
      const raw = await fetchOgadsOffers(req, ogads.apiKey, ip);
      if (offersCache.size > 500) offersCache.clear();
      offersCache.set(cacheKey, { expiresAt: Date.now() + OFFERS_CACHE_MS, raw });
      return { network: 'ogads', raw, source: 'ogads' };
    } catch (e) {
      console.error('OGAds offer fetch failed: ' + e.message);
      return { network: first.id, raw: fallback, source: 'fallback' };
    }
  }
  return { network: first.id, raw: fallback, source: 'fallback' };
}

/* ---------------------------------- module -------------------------------- */

module.exports = function mountAds(app, options) {
  const consoleSecret = String((options && options.consoleSecret) || '');
  const router = express.Router();

  const firebase = {
    db: null, auth: null, credential: null, failed: null,
    accessToken: '', accessTokenExpiresAt: 0
  };

  function requireFirebase() {
    if (firebase.db && firebase.auth) return firebase;
    if (firebase.failed) {
      throw new AppError(503, 'NOT_CONFIGURED', MSG_NOT_CONFIGURED, {
        detail: 'FIREBASE_SERVICE_ACCOUNT could not be parsed: ' + firebase.failed.message
      });
    }
    const raw = process.env.FIREBASE_SERVICE_ACCOUNT;
    if (!raw) {
      throw new AppError(503, 'NOT_CONFIGURED', MSG_NOT_CONFIGURED, {
        detail: 'Set FIREBASE_SERVICE_ACCOUNT in Railway (the service-account JSON as one line).'
      });
    }
    try {
      const info = JSON.parse(raw);
      if (typeof info.private_key === 'string') info.private_key = info.private_key.replace(/\\n/g, '\n');
      if (!info.project_id || !info.client_email || !info.private_key) {
        throw new Error('project_id, client_email and private_key are required');
      }
      if (!admin.apps.length) {
        const credential = admin.credential.cert(info);
        admin.initializeApp({ credential, projectId: info.project_id });
        firebase.credential = credential;
      }
      firebase.db = admin.firestore();
      firebase.auth = admin.auth();
      return firebase;
    } catch (e) {
      firebase.failed = e;
      console.error('FIREBASE_SERVICE_ACCOUNT could not be used: ' + e.message);
      throw new AppError(503, 'NOT_CONFIGURED', MSG_NOT_CONFIGURED, {
        detail: 'FIREBASE_SERVICE_ACCOUNT could not be parsed: ' + e.message
      });
    }
  }

  function asyncRoute(handler) {
    return (req, res, next) => {
      Promise.resolve(handler(req, res, next)).catch(next);
    };
  }

  function sendError(res, err) {
    if (err instanceof AppError) {
      const body = { ok: false, error: err.message, code: err.code };
      if (err.detail) body.detail = err.detail;
      if (err.retryAt) body.retryAt = iso(err.retryAt);
      return res.status(err.status).json(body);
    }
    console.error('ads route failed:', err && err.stack ? err.stack : err);
    return res.status(500).json({
      ok: false,
      code: 'INTERNAL',
      error: 'সার্ভারে সমস্যা হয়েছে। একটু পরে আবার চেষ্টা করুন।'
    });
  }

  /* ------------------------------- rate limits ------------------------------ */

  router.use('/api', rateLimit({ scope: 'api', windowMs: 60000, max: 240 }));
  router.use('/postback', rateLimit({ scope: 'postback', windowMs: 60000, max: 180 }));
  router.use('/admin/ads', rateLimit({ scope: 'admin', windowMs: 60000, max: 240 }));

  const nonceLimiter = rateLimit({ scope: 'nonce', windowMs: 60000, max: 20 });
  const bindLimiter = rateLimit({ scope: 'bind', windowMs: 10 * 60 * 1000, max: 20 });
  const cashoutLimiter = rateLimit({ scope: 'cashout', windowMs: 10 * 60 * 1000, max: 15 });

  /* ------------------------------- middleware ------------------------------ */

  async function requireUser(req, res, next) {
    try {
      const fb = requireFirebase();
      const header = req.get('Authorization') || '';
      const match = /^Bearer\s+(.+)$/i.exec(header);
      if (!match) throw new AppError(401, 'AUTH_REQUIRED', 'আগে Google দিয়ে সাইন ইন করুন।');
      let decoded;
      try {
        decoded = await fb.auth.verifyIdToken(match[1]);
      } catch (e) {
        throw new AppError(401, 'AUTH_INVALID', 'সাইন-ইন মেয়াদ শেষ হয়েছে। আবার সাইন ইন করুন।');
      }
      req.auth = decoded;
      next();
    } catch (e) {
      next(e);
    }
  }

  // Console secret only: used by the web admin page (and claim-owner).
  function requireConsoleSecret(req, res, next) {
    if (!safeEqual(req.get('X-Console-Secret'), consoleSecret)) {
      return res.status(401).json({ ok: false, error: 'bad secret', code: 'BAD_SECRET' });
    }
    req.adminVia = 'console';
    next();
  }

  // Admin page sends X-Console-Secret. Admin Android app sends ONLY a Firebase
  // ID token. Token access needs the exact owner uid AND admin === true claim.
  function requireAdmin(req, res, next) {
    if (safeEqual(req.get('X-Console-Secret'), consoleSecret)) {
      req.adminVia = 'console';
      return next();
    }
    const header = req.get('Authorization') || '';
    const match = /^Bearer\s+(.+)$/i.exec(header);
    if (!match) {
      return res.status(401).json({ ok: false, code: 'AUTH_REQUIRED', error: 'Admin sign-in required.' });
    }
    (async () => {
      const fb = requireFirebase();
      let decoded;
      try {
        decoded = await fb.auth.verifyIdToken(match[1]);
      } catch (e) {
        throw new AppError(401, 'AUTH_INVALID', 'Admin sign-in expired. Sign in again.');
      }
      if (decoded.uid !== OWNER_UID || decoded.admin !== true) {
        throw new AppError(403, 'ADMIN_NOT_ALLOWED', 'Not allowed: the owner admin claim is missing.');
      }
      req.auth = decoded;
      req.adminVia = 'firebase';
      next();
    })().catch(next);
  }

  // Reads users/{uid} and checks the device hash and fingerprint hash that the
  // app sends. Both must match the values bound on the server.
  async function loadBoundUser(req, db) {
    const uid = req.auth.uid;
    const deviceId = cleanStr(req.get('X-Device-Id'), 128);
    const fpHash = cleanStr(req.get('X-Device-Fingerprint'), 128);
    const ref = db.doc('users/' + uid);
    const snap = await ref.get();
    if (!snap.exists) {
      throw new AppError(409, 'NOT_BOUND', 'এই ফোনটি এখনো যুক্ত হয়নি। আবার সাইন ইন করুন।');
    }
    const user = snap.data() || {};
    if (!deviceId || !fpHash || user.deviceId !== deviceId || user.fingerprintHash !== fpHash) {
      throw new AppError(403, 'DEVICE_MISMATCH', MSG_DEVICE_LOCKED);
    }
    return { uid, ref, user };
  }

  function ensureNotHeld(user, now) {
    const holdUntil = toMs(user.holdUntil);
    if (holdUntil > now) {
      throw new AppError(403, 'IP_HOLD', MSG_IP_HOLD, { retryAt: holdUntil });
    }
    const bannedUntil = toMs(user.bannedUntil);
    if (bannedUntil > now) {
      throw new AppError(403, 'VPN_BLOCKED', MSG_VPN, { retryAt: bannedUntil });
    }
  }

  // Blocks a VPN/datacenter IP for 24h, and the account that used it for 24h.
  // Both are timestamp checks, so the block lifts by itself when the time is over.
  async function guardIp(db, req, uid, now, user) {
    const ip = clientIp(req);
    const ipHash = sha256(ip);
    const ipRef = db.doc('ip_accounts/' + ipHash);
    const snap = await ipRef.get();
    const doc = snap.exists ? snap.data() || {} : {};
    const blockedUntil = toMs(doc.blockedUntil);
    if (blockedUntil > now) {
      throw new AppError(403, 'VPN_BLOCKED', MSG_VPN, { retryAt: blockedUntil });
    }
    if (user) ensureNotHeld(user, now);

    const lookup = await lookupIp(ip);
    if (lookup.blocked) {
      const until = now + VPN_BLOCK_MS;
      await ipRef.set(
        {
          blockedUntil: ts(until),
          vpnDetectedAt: ts(now),
          reason: 'vpn_or_datacenter',
          blockedIpHash: ipHash,
          updatedAt: ts(now)
        },
        { merge: true }
      );
      if (uid) {
        await db.doc('users/' + uid).set(
          {
            bannedUntil: ts(until),
            flags: admin.firestore.FieldValue.arrayUnion('vpn_blocked'),
            updatedAt: ts(now)
          },
          { merge: true }
        );
      }
      throw new AppError(403, 'VPN_BLOCKED', MSG_VPN, { retryAt: until });
    }
    return { ip, ipHash, ipDoc: doc };
  }

  async function persistSession(db, userRef, session, now) {
    await userRef.update({
      earnDay: session.day,
      earnUsedMs: session.usedMs,
      earnLastAt: ts(now),
      updatedAt: ts(now)
    });
  }

  async function loadPayouts(db, uid, max) {
    const snap = await db.collection('payouts').where('uid', '==', uid).limit(25).get();
    return snap.docs
      .map((d) => ({ id: d.id, ...(d.data() || {}) }))
      .sort((a, b) => toMs(b.requestedAt) - toMs(a.requestedAt))
      .slice(0, max || 5)
      .map((p) => ({
        id: p.id,
        taka: Number(p.taka) || 0,
        status: cleanStr(p.status, 20),
        requestedAt: iso(toMs(p.requestedAt)),
        paidAt: iso(toMs(p.paidAt)),
        note: cleanStr(p.note, 300)
      }));
  }

  /* ---------------------------- Play Integrity ----------------------------- */

  async function googleAccessToken() {
    const fb = requireFirebase();
    if (!fb.credential) {
      throw new AppError(503, 'INTEGRITY_UNAVAILABLE', 'ডিভাইস যাচাইয়ের সার্ভার সেটআপ অসম্পূর্ণ।', {
        detail: 'Service account credential is not available.'
      });
    }
    if (fb.accessToken && fb.accessTokenExpiresAt > Date.now() + 60000) return fb.accessToken;
    const token = await fb.credential.getAccessToken();
    fb.accessToken = token.access_token;
    fb.accessTokenExpiresAt = Date.now() + (Number(token.expires_in) || 3600) * 1000;
    return fb.accessToken;
  }

  async function decodeIntegrityToken(integrityToken) {
    let accessToken;
    try {
      accessToken = await googleAccessToken();
    } catch (e) {
      if (e instanceof AppError) throw e;
      throw new AppError(502, 'INTEGRITY_UNAVAILABLE', 'ডিভাইস যাচাই করা যায়নি। একটু পরে আবার চেষ্টা করুন।', {
        detail: 'Google access token failed: ' + e.message
      });
    }
    const url = 'https://playintegrity.googleapis.com/v1/' + encodeURIComponent(APP_PACKAGE) + ':decodeIntegrityToken';
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { Authorization: 'Bearer ' + accessToken, 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ integrityToken }),
        signal: controller.signal
      });
      const text = await res.text();
      let data = null;
      try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
      if (!res.ok || !data || !data.tokenPayloadExternal) {
        throw new AppError(502, 'INTEGRITY_UNAVAILABLE', 'ডিভাইস যাচাই করা যায়নি। একটু পরে আবার চেষ্টা করুন।', {
          detail: 'Play Integrity decode failed: HTTP ' + res.status
        });
      }
      return data.tokenPayloadExternal;
    } catch (e) {
      if (e instanceof AppError) throw e;
      throw new AppError(502, 'INTEGRITY_UNAVAILABLE', 'ডিভাইস যাচাই করা যায়নি। একটু পরে আবার চেষ্টা করুন।', {
        detail: 'Play Integrity request failed: ' + (e.message || 'network error')
      });
    } finally {
      clearTimeout(timer);
    }
  }

  async function consumeNonce(db, requestHash, uid, now) {
    const ref = db.doc('integrity_nonces/' + requestHash);
    return db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) return false;
      const data = snap.data() || {};
      if (data.uid !== uid) return false;
      if (data.usedAt) return false;
      if (toMs(data.expiresAt) <= now) return false;
      tx.update(ref, { usedAt: ts(now) });
      return true;
    });
  }

  // Verifies the Play Integrity token for uid. Returns { skipped, deviceOk }.
  // Hard failures (missing/invalid token, wrong package, bad/used/expired
  // request hash) throw. A failed device verdict only sets deviceOk=false so
  // the bind route can block earning without rejecting sign-in.
  async function verifyIntegrity(db, uid, now, integrityToken) {
    if (process.env.PLAY_INTEGRITY_REQUIRED === '0') {
      return { skipped: true, deviceOk: true, appRecognitionVerdict: 'SKIPPED', deviceRecognitionVerdict: [] };
    }
    const token = cleanStr(integrityToken, 20000);
    if (!token) {
      throw new AppError(403, 'INTEGRITY_REQUIRED', 'ডিভাইস যাচাই করা যায়নি। Google Play থেকে অ্যাপটি ইনস্টল করে আবার চেষ্টা করুন।');
    }

    const payload = await decodeIntegrityToken(token);
    const details = payload.requestDetails || {};
    const appIntegrity = payload.appIntegrity || {};
    const deviceIntegrity = payload.deviceIntegrity || {};

    const requestHash = cleanStr(details.requestHash, 200);
    if (!/^[A-Za-z0-9_-]{43}$/.test(requestHash)) {
      throw new AppError(403, 'INTEGRITY_FAILED', 'ডিভাইস যাচাই ব্যর্থ হয়েছে। আবার চেষ্টা করুন।');
    }
    if (cleanStr(details.requestPackageName, 200) !== APP_PACKAGE) {
      throw new AppError(403, 'INTEGRITY_FAILED', 'অ্যাপের প্যাকেজ যাচাই করা যায়নি।');
    }
    const tokenTime = Number(details.timestampMillis);
    if (!Number.isFinite(tokenTime) || Math.abs(now - tokenTime) > 10 * 60 * 1000) {
      throw new AppError(403, 'INTEGRITY_FAILED', 'ডিভাইস যাচাইয়ের সময় শেষ হয়েছে। আবার চেষ্টা করুন।');
    }

    const nonceOk = await consumeNonce(db, requestHash, uid, now);
    if (!nonceOk) {
      throw new AppError(403, 'INTEGRITY_FAILED', 'ডিভাইস যাচাইয়ের অনুরোধ পুরোনো বা আগে ব্যবহার হয়েছে। আবার চেষ্টা করুন।');
    }

    const verdict = cleanStr(appIntegrity.appRecognitionVerdict, 40);
    const allowSideload = process.env.PLAY_INTEGRITY_ALLOW_SIDELOAD === '1';
    const appOk = verdict === 'PLAY_RECOGNIZED' ||
      (allowSideload && (verdict === 'UNRECOGNIZED_VERSION' || verdict === 'UNEVALUATED'));
    if (!appOk) {
      throw new AppError(403, 'INTEGRITY_FAILED', 'অ্যাপের সাইন বা উৎস যাচাই করা যায়নি। Google Play থেকে অ্যাপটি ইনস্টল করুন।', {
        detail: 'appRecognitionVerdict=' + (verdict || 'missing')
      });
    }

    const verdicts = Array.isArray(deviceIntegrity.deviceRecognitionVerdict) ? deviceIntegrity.deviceRecognitionVerdict : [];
    const deviceOk = verdicts.includes('MEETS_DEVICE_INTEGRITY') || verdicts.includes('MEETS_STRONG_INTEGRITY');
    return { skipped: false, deviceOk, appRecognitionVerdict: verdict, deviceRecognitionVerdict: verdicts };
  }

  /* ------------------------- POST /api/integrity/nonce ---------------------- */

  router.post(
    '/api/integrity/nonce',
    nonceLimiter,
    requireUser,
    asyncRoute(async (req, res) => {
      const { db } = requireFirebase();
      const now = Date.now();
      const nonce = crypto.randomBytes(32).toString('hex');
      const requestHash = base64UrlSha256(nonce);
      await db.doc('integrity_nonces/' + requestHash).set({
        uid: req.auth.uid,
        createdAt: ts(now),
        expiresAt: ts(now + NONCE_MS),
        usedAt: null
      });
      res.json({
        ok: true,
        nonce,
        requestHash,
        cloudProjectNumber: CLOUD_PROJECT_NUMBER,
        expiresAt: iso(now + NONCE_MS)
      });
    })
  );

  /* ----------------------------- POST /api/device/bind ---------------------- */

  router.post(
    '/api/device/bind',
    bindLimiter,
    requireUser,
    asyncRoute(async (req, res) => {
      const { db } = requireFirebase();
      const uid = req.auth.uid;
      const now = Date.now();
      const body = req.body || {};

      if (body.clone === true || body.isClone === true) {
        throw new AppError(403, 'CLONE_DETECTED', MSG_CLONE);
      }

      const androidId = cleanStr(body.androidId, 128);
      if (!/^[A-Za-z0-9:_-]{8,128}$/.test(androidId)) {
        throw new AppError(400, 'BAD_DEVICE', 'ডিভাইসের আইডি পাওয়া যায়নি। আবার চেষ্টা করুন।');
      }
      const fingerprint = readFingerprint(body);
      const fpHash = fingerprintHash(fingerprint);
      const deviceId = sha256(androidId);
      const email = cleanStr(req.auth.email || body.email, 200);
      const name = cleanStr((req.auth && req.auth.name) || body.name, 80);

      const risk = body.deviceRisk && typeof body.deviceRisk === 'object' ? body.deviceRisk : {};
      const rooted = risk.rooted === true;
      const emulator = risk.emulator === true;

      // This can throw VPN_BLOCKED and write the 24h block before the transaction.
      const ipInfo = await guardIp(db, req, uid, now, null);

      // Play Integrity check (unless PLAY_INTEGRITY_REQUIRED=0). A bad device
      // verdict blocks earning; it does not stop the user from signing in.
      const integrity = await verifyIntegrity(db, uid, now, body.integrityToken);

      const lockRef = db.doc('device_locks/' + deviceId);
      const userRef = db.doc('users/' + uid);
      const ipRef = db.doc('ip_accounts/' + ipInfo.ipHash);

      const result = await db.runTransaction(async (tx) => {
        // All reads first (Firestore requirement).
        const lockSnap = await tx.get(lockRef);
        const userSnap = await tx.get(userRef);
        const ipSnap = await tx.get(ipRef);

        const lock = lockSnap.exists ? lockSnap.data() || {} : null;
        const existing = userSnap.exists ? userSnap.data() || {} : null;
        const ipDoc = ipSnap.exists ? ipSnap.data() || {} : {};
        const uids = Array.isArray(ipDoc.uids) ? ipDoc.uids.slice() : [];
        const holds = Array.isArray(ipDoc.holds) ? ipDoc.holds.slice() : [];

        if (existing) {
          const bannedUntil = toMs(existing.bannedUntil);
          if (bannedUntil > now) return { deny: 'VPN_BLOCKED', retryAt: bannedUntil };
          const heldUntil = toMs(existing.holdUntil);
          if (heldUntil > now) return { deny: 'IP_HOLD', retryAt: heldUntil };
        }

        // One account, one phone. One phone holds at most MAX_DEVICE_ACCOUNTS
        // (2) accounts; a third account on the same phone is refused.
        const existingLockUids = lockUids(lock);
        if (lock && !existingLockUids.includes(uid) && existingLockUids.length >= MAX_DEVICE_ACCOUNTS) {
          return { deny: 'DEVICE_LOCKED', deviceFull: true };
        }
        if (existing && existing.deviceId && existing.deviceId !== deviceId) return { deny: 'DEVICE_LOCKED' };
        const nextLockUids = existingLockUids.includes(uid) ? existingLockUids : existingLockUids.concat([uid]);
        // 12-character device code: one code per phone, stable for every account on it.
        const deviceCode = cleanStr(lock && lock.deviceCode, DEVICE_CODE_LEN) || newDeviceCode();

        // Max two accounts per IP. A third account is held for 24 hours, then
        // released once. More accounts from the same IP get a new 24h hold.
        let ipPatch = null;
        let holdUntil = 0;
        if (!uids.includes(uid)) {
          if (uids.length < MAX_ACCOUNTS_PER_IP) {
            uids.push(uid);
            ipPatch = { uids, holds, updatedAt: ts(now) };
          } else {
            const holdIndex = holds.findIndex((h) => h && h.uid === uid);
            const hold = holdIndex >= 0 ? holds[holdIndex] : null;
            const existingHoldUntil = hold ? toMs(hold.until) : 0;
            if (!hold) {
              holdUntil = now + IP_HOLD_MS;
              holds.push({ uid, until: ts(holdUntil), createdAt: ts(now) });
              ipPatch = { uids, holds, updatedAt: ts(now) };
            } else if (existingHoldUntil > now) {
              holdUntil = existingHoldUntil;
            } else {
              uids.push(uid);
              holds[holdIndex] = Object.assign({}, hold, { releasedAt: ts(now) });
              ipPatch = { uids, holds, updatedAt: ts(now) };
            }
          }
        }

        if (holdUntil) {
          if (ipPatch) tx.set(ipRef, ipPatch, { merge: true });
          tx.set(
            userRef,
            {
              uid,
              email: email || (existing && existing.email) || '',
              holdUntil: ts(holdUntil),
              createdAt: (existing && existing.createdAt) || ts(now),
              updatedAt: ts(now)
            },
            { merge: true }
          );
          return { deny: 'IP_HOLD', retryAt: holdUntil };
        }

        const session = effectiveSession(existing || {}, now, true);
        const ipHistory = existing && Array.isArray(existing.ipHistory) ? existing.ipHistory.slice(-19) : [];
        if (!ipHistory.includes(ipInfo.ipHash)) ipHistory.push(ipInfo.ipHash);

        // Root / emulator / failed device verdict: sticky earning block.
        // Only the owner's "reset device lock" clears it.
        const newFlags = [];
        if (rooted) newFlags.push('root_detected');
        if (emulator) newFlags.push('emulator_detected');
        if (!integrity.skipped && integrity.deviceOk === false) newFlags.push('device_integrity_failed');
        const wasBlocked = !!(existing && existing.earningBlocked === true);
        const nowBlocked = wasBlocked || newFlags.length > 0;
        const flags = Array.from(new Set([...(existing && Array.isArray(existing.flags) ? existing.flags : []), ...newFlags]));
        const blockedReason = wasBlocked
          ? (cleanStr(existing.earningBlockedReason, 60) || 'device_risk')
          : (newFlags[0] || '');

        const user = Object.assign({}, existing || {}, {
          uid,
          name: name || (existing && existing.name) || '',
          email: email || (existing && existing.email) || '',
          deviceId,
          deviceCode,
          allowLogout: !!(existing && existing.allowLogout === true),
          fingerprint,
          fingerprintHash: fpHash,
          points: existing && Number.isFinite(Number(existing.points)) ? Number(existing.points) : 0,
          totalPaidTaka: existing && Number.isFinite(Number(existing.totalPaidTaka)) ? Number(existing.totalPaidTaka) : 0,
          ipHistory,
          flags,
          earningBlocked: nowBlocked,
          earningBlockedReason: blockedReason || null,
          bannedUntil: (existing && existing.bannedUntil) || null,
          // A 24h IP hold that has expired is cleared here (merge:true needs an explicit null).
          holdUntil: null,
          // Daily earning allowance (replaces the old 2h earn / 2h break fields).
          earnDay: session.day,
          earnUsedMs: session.usedMs,
          earnLastAt: ts(now),
          breakUntil: null,
          sessionStartAt: null,
          createdAt: (existing && existing.createdAt) || ts(now),
          lastSeen: ts(now),
          updatedAt: ts(now),
          deviceBoundAt: (existing && existing.deviceBoundAt) || ts(now)
        });

        tx.set(
          lockRef,
          {
            uids: nextLockUids,
            deviceId,
            deviceCode,
            fingerprintHash: fpHash,
            uid: admin.firestore.FieldValue.delete(),
            boundAt: (lock && lock.boundAt) || ts(now),
            updatedAt: ts(now)
          },
          { merge: true }
        );
        tx.set(userRef, user, { merge: true });
        if (ipPatch) tx.set(ipRef, ipPatch, { merge: true });

        return { ok: true, user, session };
      });

      if (result.deny) {
        if (result.deny === 'DEVICE_LOCKED') {
          throw new AppError(409, 'DEVICE_LOCKED', result.deviceFull ? MSG_DEVICE_FULL : MSG_DEVICE_LOCKED, {
            detail: result.deviceFull ? 'device_account_limit' : 'device_mismatch'
          });
        }
        if (result.deny === 'IP_HOLD') {
          throw new AppError(403, 'IP_HOLD', MSG_IP_HOLD, { retryAt: result.retryAt });
        }
        throw new AppError(403, 'VPN_BLOCKED', MSG_VPN, { retryAt: result.retryAt });
      }

      res.json({
        ok: true,
        user: userOut(result.user, uid),
        session: sessionOut(result.session, now),
        serverNow: iso(now)
      });
    })
  );

  /* -------------------------- POST /api/session/heartbeat ------------------- */

  router.post(
    '/api/session/heartbeat',
    requireUser,
    asyncRoute(async (req, res) => {
      const { db } = requireFirebase();
      const now = Date.now();
      const bound = await loadBoundUser(req, db);
      const { uid, ref, user } = bound;

      await guardIp(db, req, uid, now, user);
      ensureNotHeld(user, now);

      const session = effectiveSession(user, now, true);
      if (session.changed) {
        await persistSession(db, ref, session, now);
      }
      await ref.update({ lastSeen: ts(now), updatedAt: ts(now) });

      const body = {
        ok: true,
        user: userOut(user, uid),
        session: sessionOut(session, now),
        serverNow: iso(now)
      };
      if (req.query.payouts === '1') body.payouts = await loadPayouts(db, uid, 5);
      res.json(body);
    })
  );

  /* ------------------------------- GET /api/offers -------------------------- */

  router.get(
    '/api/offers',
    requireUser,
    asyncRoute(async (req, res) => {
      const { db } = requireFirebase();
      const now = Date.now();
      const bound = await loadBoundUser(req, db);
      const { uid, ref, user } = bound;

      const ipInfo = await guardIp(db, req, uid, now, user);
      ensureNotHeld(user, now);

      const session = effectiveSession(user, now, true);
      if (session.changed) {
        await persistSession(db, ref, session, now);
      }
      await ref.update({ lastSeen: ts(now), updatedAt: ts(now) });

      if (user.earningBlocked === true) {
        return res.json({
          ok: true,
          offers: [],
          session: sessionOut(session, now),
          source: 'blocked',
          notice: userOut(user, uid).earningBlockedMessage,
          serverNow: iso(now)
        });
      }

      if (session.state === 'limit') {
        return res.json({
          ok: true,
          offers: [],
          session: sessionOut(session, now),
          source: 'none',
          notice: 'আজকের ৬ ঘণ্টা আয়ের সময় শেষ হয়েছে। কাল আবার অফার আসবে।',
          serverNow: iso(now)
        });
      }

      const settings = await loadSettings(db);
      const rate = Number(process.env.USD_BDT_RATE) > 0 ? Number(process.env.USD_BDT_RATE) : 120;
      const { network, raw, source } = await getRawOffers(req, settings, ipInfo.ip);
      const normalized = normalizeOffers(raw, network);

      // Rotate the order in a stable way per user and per hour. Every offer
      // link carries the user id (aff_sub4) and a fresh click nonce (aff_sub5).
      const shift = normalized.length ? (Math.floor(now / 3600000) + parseInt(sha256(uid).slice(0, 6), 16)) % normalized.length : 0;
      const rotated = normalized.slice(shift).concat(normalized.slice(0, shift));

      const offers = [];
      for (const offer of rotated) {
        let url;
        try {
          const parsed = new URL(offer.url);
          parsed.searchParams.set('aff_sub4', uid);
          parsed.searchParams.set('aff_sub5', crypto.randomBytes(12).toString('hex'));
          url = parsed.toString();
        } catch (e) {
          continue;
        }
        const share = offer.payoutUsd > 0 ? usdToShares(offer.payoutUsd, rate).userPoints : 0;
        offers.push({
          id: offer.id,
          network: offer.network,
          title: offer.title,
          description: offer.description,
          image: offer.image,
          url,
          estPoints: share,
          payoutUsd: offer.payoutUsd
        });
      }

      res.json({
        ok: true,
        offers,
        session: sessionOut(session, now),
        source,
        notice: offers.length ? '' : (source === 'none' ? 'এখন কোনো নেটওয়ার্ক চালু নেই।' : 'এখন কোনো অফার নেই। একটু পরে আবার দেখুন।'),
        serverNow: iso(now)
      });
    })
  );

  /* ------------------------------ POST /api/cashout ------------------------- */

  router.post(
    '/api/cashout',
    cashoutLimiter,
    requireUser,
    asyncRoute(async (req, res) => {
      const { db } = requireFirebase();
      const now = Date.now();
      const bound = await loadBoundUser(req, db);
      const { uid, ref, user } = bound;

      await guardIp(db, req, uid, now, user);
      ensureNotHeld(user, now);

      const bkashNumber = normalizeBkash(req.body && req.body.bkashNumber);
      if (!bkashNumber) {
        throw new AppError(400, 'BAD_BKASH', 'সঠিক bKash নম্বর দিন (যেমন 01XXXXXXXXX)।');
      }

      // Cash-out also needs a fresh Play Integrity token when enabled. A failed
      // device verdict does not block cash-out of already earned points.
      await verifyIntegrity(db, uid, now, req.body && req.body.integrityToken);

      const payoutRef = db.collection('payouts').doc();
      const result = await db.runTransaction(async (tx) => {
        const snap = await tx.get(ref);
        if (!snap.exists) throw new AppError(409, 'NOT_BOUND', 'এই ফোনটি এখনো যুক্ত হয়নি। আবার সাইন ইন করুন।');
        const fresh = snap.data() || {};
        const bannedUntil = toMs(fresh.bannedUntil);
        if (bannedUntil > now) throw new AppError(403, 'VPN_BLOCKED', MSG_VPN, { retryAt: bannedUntil });
        const holdUntil = toMs(fresh.holdUntil);
        if (holdUntil > now) throw new AppError(403, 'IP_HOLD', MSG_IP_HOLD, { retryAt: holdUntil });

        const points = Math.max(0, Math.floor(Number(fresh.points) || 0));
        const taka = pointsToTaka(points);
        if (taka < MIN_CASHOUT_TAKA) {
          throw new AppError(
            400,
            'MIN_CASHOUT',
            'সর্বনিম্ন ৫০ টাকা (৫০০০ পয়েন্ট) হলে ক্যাশ আউট করা যাবে। আপনার আছে ' + points + ' পয়েন্ট।'
          );
        }

        const remaining = points - taka * POINTS_PER_TAKA;
        tx.update(ref, { points: remaining, updatedAt: ts(now), lastSeen: ts(now) });
        tx.set(payoutRef, {
          uid,
          email: cleanStr(fresh.email, 200),
          taka,
          bkashNumber,
          status: 'requested',
          requestedAt: ts(now),
          paidAt: null,
          note: ''
        });
        return { taka, remaining };
      });

      res.json({
        ok: true,
        payout: {
          id: payoutRef.id,
          taka: result.taka,
          bkashNumber,
          status: 'requested',
          requestedAt: iso(now)
        },
        points: result.remaining,
        message: 'অনুরোধ জমা হয়েছে: ' + result.taka + ' টাকা। টাকা মাসে একবার bKash-এ পাঠানো হবে।',
        serverNow: iso(now)
      });
    })
  );

  /* ------------------------------ POST /api/logout -------------------------- */

  // Logout is OFF for every user by default. It works only when the owner set
  // allowLogout = true for this user in the admin app. The account stays bound
  // to the phone, so the same Google account can sign in again.
  router.post(
    '/api/logout',
    requireUser,
    asyncRoute(async (req, res) => {
      const { db } = requireFirebase();
      const uid = req.auth.uid;
      const now = Date.now();
      const ref = db.doc('users/' + uid);
      const snap = await ref.get();
      if (!snap.exists) {
        throw new AppError(409, 'NOT_BOUND', 'এই ফোনটি এখনো যুক্ত হয়নি। আবার সাইন ইন করুন।');
      }
      const user = snap.data() || {};
      if (user.allowLogout !== true) {
        throw new AppError(403, 'LOGOUT_NOT_ALLOWED', 'এই একাউন্টে লগ আউট বন্ধ আছে। অ্যাডমিন অনুমতি দিলে লগ আউট করা যাবে।');
      }
      await ref.update({ lastLogoutAt: ts(now), updatedAt: ts(now) });
      res.json({ ok: true, message: 'লগ আউট হয়েছে। আবার লগ ইন করা যাবে।', serverNow: iso(now) });
    })
  );

  /* ----------------------------- /postback/:network ------------------------- */

  async function handlePostback(req, res) {
    const { db } = requireFirebase();
    const now = Date.now();
    const network = cleanStr(req.params.network, 30).toLowerCase();
    const settings = await loadSettings(db);
    const net = validNetworkId(network) ? settings.networks.find((n) => n.id === network) : null;

    if (!net) {
      return res.status(404).json({ ok: false, error: 'unknown network', code: 'UNKNOWN_NETWORK' });
    }
    if (net.enabled === false) {
      return res.status(403).json({ ok: false, error: 'network is disabled', code: 'NETWORK_DISABLED' });
    }
    if (!net.postbackSecret) {
      return res.status(503).json({
        ok: false,
        error: 'postback secret is not set for this network',
        code: 'POSTBACK_NOT_CONFIGURED'
      });
    }

    const source = Object.assign({}, req.query || {}, req.body || {});
    const givenSecret = cleanStr(source.secret || req.get('X-Postback-Secret'), 500);
    if (!safeEqual(givenSecret, net.postbackSecret)) {
      return res.status(401).json({ ok: false, error: 'bad postback secret', code: 'BAD_SECRET' });
    }

    const rawUid = cleanStr(source.user || source.uid || source.aff_sub4, 200);
    const rawTxn = cleanStr(
      source.txn || source.transaction_id || source.txid || source.conversion_id || source.aff_sub5 || '',
      200
    );
    const rawPayout = cleanStr(source.payout || source.amount || source.revenue || '', 40);
    const rawOffer = cleanStr(source.offer || source.offer_id || source.offerId || '', 100);
    const userIp = cleanStr(source.ip || source.session_ip || clientIp(req), 80);
    const currency = cleanStr(source.currency || 'USD', 10).toUpperCase();

    // Never credit a conversion with a placeholder macro still in it.
    if (!rawUid || /[{}]/.test(rawUid)) {
      return res.status(400).json({ ok: false, error: 'user is missing (check the {aff_sub4} macro)', code: 'BAD_USER' });
    }
    if (!rawTxn || /[{}]/.test(rawTxn)) {
      return res.status(400).json({ ok: false, error: 'txn is missing (check the {aff_sub5} macro)', code: 'BAD_TXN' });
    }
    if (currency !== 'USD') {
      return res.status(400).json({ ok: false, error: 'only USD payout is supported', code: 'BAD_CURRENCY' });
    }
    const payoutUsd = Number(rawPayout);
    if (!Number.isFinite(payoutUsd) || payoutUsd <= 0 || payoutUsd > 1000) {
      return res.status(400).json({ ok: false, error: 'payout is missing or not valid', code: 'BAD_PAYOUT' });
    }

    const rate = Number(process.env.USD_BDT_RATE) > 0 ? Number(process.env.USD_BDT_RATE) : 120;
    const shares = usdToShares(payoutUsd, rate);
    if (shares.userPoints <= 0) {
      return res.status(400).json({ ok: false, error: 'payout is too small to credit', code: 'BAD_PAYOUT' });
    }

    // Idempotency key: network + transaction id. Unsafe characters are hashed.
    const safeTxn = /^[A-Za-z0-9_.:-]{1,180}$/.test(rawTxn) && rawTxn !== '.' && rawTxn !== '..';
    const txnKey = network + '_' + (safeTxn ? rawTxn : 'h_' + sha256(rawTxn));
    const postbackRef = db.doc('postbacks/' + txnKey);
    const userRef = db.doc('users/' + rawUid);
    const ledgerRef = db.collection('ledger').doc();
    const ownerLedgerRef = db.collection('ledger').doc();

    const result = await db.runTransaction(async (tx) => {
      const postbackSnap = await tx.get(postbackRef);
      if (postbackSnap.exists) {
        return { duplicate: true, status: (postbackSnap.data() || {}).status || 'credited' };
      }

      const userSnap = await tx.get(userRef);
      if (!userSnap.exists) {
        tx.set(postbackRef, {
          network, networkTxnId: rawTxn, uid: rawUid, offerId: rawOffer, payoutUsd, ip: userIp,
          status: 'rejected', reason: 'user_not_found', createdAt: ts(now), processedAt: ts(now)
        });
        return { credited: false, reason: 'user_not_found' };
      }

      const user = userSnap.data() || {};
      const session = effectiveSession(user, now, false);

      const reject = (reason, extra) => {
        tx.set(postbackRef, Object.assign({
          network, networkTxnId: rawTxn, uid: rawUid, offerId: rawOffer, payoutUsd, ip: userIp,
          status: 'rejected', reason, createdAt: ts(now), processedAt: ts(now)
        }, extra || {}));
        return { credited: false, reason };
      };

      if (!user.deviceId) return reject('not_bound');
      if (toMs(user.bannedUntil) > now) return reject('vpn_blocked');
      if (toMs(user.holdUntil) > now) return reject('ip_hold');
      if (user.earningBlocked === true) return reject('earning_blocked');
      if (session.state === 'limit') return reject('daily_limit', { resetsAt: ts(session.resetsAt) });

      const currentPoints = Math.max(0, Math.floor(Number(user.points) || 0));
      const newPoints = currentPoints + shares.userPoints;
      tx.update(userRef, { points: newPoints, updatedAt: ts(now) });

      const common = {
        uid: rawUid,
        deltaPoints: shares.userPoints,
        source: 'user_share',
        network,
        networkTxnId: rawTxn,
        ip: userIp,
        createdAt: ts(now),
        offerId: rawOffer,
        payoutUsd,
        taka: shares.userPoints / POINTS_PER_TAKA
      };
      tx.set(ledgerRef, common);
      tx.set(
        ownerLedgerRef,
        Object.assign({}, common, { deltaPoints: shares.ownerPoints, source: 'owner_share', taka: shares.ownerPoints / POINTS_PER_TAKA })
      );

      tx.set(postbackRef, {
        network,
        networkTxnId: rawTxn,
        uid: rawUid,
        offerId: rawOffer,
        payoutUsd,
        ip: userIp,
        status: 'credited',
        grossTaka: shares.grossPaise / POINTS_PER_TAKA,
        userSharePoints: shares.userPoints,
        ownerSharePoints: shares.ownerPoints,
        ledgerUser: ledgerRef.id,
        ledgerOwner: ownerLedgerRef.id,
        createdAt: ts(now),
        processedAt: ts(now)
      });

      return { credited: true, points: shares.userPoints, ownerPoints: shares.ownerPoints, newPoints };
    });

    if (result.duplicate) {
      return res.json({ ok: true, duplicate: true, credited: false, status: result.status });
    }
    if (!result.credited) {
      // 200 so the network does not retry a conversion we recorded as rejected.
      return res.json({ ok: true, duplicate: false, credited: false, status: 'rejected', reason: result.reason });
    }
    res.json({
      ok: true,
      duplicate: false,
      credited: true,
      status: 'credited',
      points: result.points,
      ownerPoints: result.ownerPoints,
      taka: result.points / POINTS_PER_TAKA
    });
  }

  router.get('/postback/:network', asyncRoute(handlePostback));
  router.post('/postback/:network', asyncRoute(handlePostback));

  /* ----------------------------- network storage ---------------------------- */

  async function saveNetworks(db, mutator) {
    const ref = db.doc('settings/ads_app');
    await db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      const raw = snap.exists ? snap.data() || {} : {};
      let networks = normalizeStoredNetworks(raw);
      if (!networks.length) networks = [defaultOgadsNetwork(raw)];
      const next = mutator(networks);
      tx.set(ref, { networks: next, updatedAt: admin.firestore.FieldValue.serverTimestamp() }, { merge: true });
    });
  }

  function netIdParam(req) {
    const id = cleanStr(req.params.id, 30).toLowerCase();
    if (!validNetworkId(id)) throw new AppError(400, 'BAD_NETWORK_ID', 'Network id is not valid.');
    return id;
  }

  /* ------------------------------ admin: identity --------------------------- */

  router.get(
    '/admin/ads/me',
    requireAdmin,
    asyncRoute(async (req, res) => {
      res.json({
        ok: true,
        via: req.adminVia,
        uid: req.auth ? req.auth.uid : 'console-secret',
        email: req.auth ? cleanStr(req.auth.email, 200) : ''
      });
    })
  );

  // Console secret only. Sets the custom claim the admin app needs. The owner
  // must already exist in Firebase Auth (sign in once with the owner Gmail).
  router.post(
    '/admin/ads/claim-owner',
    rateLimit({ scope: 'claim-owner', windowMs: 10 * 60 * 1000, max: 10 }),
    requireConsoleSecret,
    asyncRoute(async (req, res) => {
      const fb = requireFirebase();
      let user;
      try {
        user = await fb.auth.getUser(OWNER_UID);
      } catch (e) {
        if (e && e.code === 'auth/user-not-found') {
          throw new AppError(404, 'OWNER_NOT_IN_FIREBASE', 'Owner account is not in Firebase Auth yet. Sign in once with the owner Gmail in the admin app, then press this button again.');
        }
        throw e;
      }
      const claims = Object.assign({}, user.customClaims || {}, { admin: true });
      await fb.auth.setCustomUserClaims(OWNER_UID, claims);
      res.json({ ok: true, uid: OWNER_UID, email: cleanStr(user.email, 200), claim: { admin: true }, message: 'Admin claim set. Sign out and sign in again in the admin app.' });
    })
  );

  /* ------------------------------ admin: settings --------------------------- */

  router.get(
    '/admin/ads/settings',
    requireAdmin,
    asyncRoute(async (req, res) => {
      const { db } = requireFirebase();
      const settings = await loadSettings(db);
      res.json(Object.assign({ ok: true }, adminState(req, settings)));
    })
  );

  router.post(
    '/admin/ads/settings',
    requireAdmin,
    asyncRoute(async (req, res) => {
      const { db } = requireFirebase();
      const body = req.body || {};
      const patch = { updatedAt: admin.firestore.FieldValue.serverTimestamp() };

      if (body.bkashNumber !== undefined) {
        const raw = cleanStr(body.bkashNumber, 40);
        if (raw) {
          const normalized = normalizeBkash(raw);
          if (!normalized) {
            throw new AppError(400, 'BAD_BKASH', 'bKash number must be 11 digits, for example 01712345678.');
          }
          patch.bkashNumber = normalized;
        } else {
          patch.bkashNumber = '';
        }
      }

      // Backward compatibility for callers that still send the old OGAds fields.
      if (body.ogadsApiKey !== undefined || body.postbackSecret !== undefined) {
        await saveNetworks(db, (networks) => {
          const ogads = networks.find((n) => n.id === 'ogads');
          if (!ogads) return networks;
          if (body.ogadsApiKey !== undefined) ogads.apiKey = cleanStr(body.ogadsApiKey, 500);
          if (body.postbackSecret !== undefined) {
            const secret = cleanStr(body.postbackSecret, 500);
            if (secret && secret.length < MIN_SECRET_LEN) {
              throw new AppError(400, 'WEAK_SECRET', 'The postback secret must be at least 16 characters.');
            }
            ogads.postbackSecret = secret;
          }
          ogads.updatedAt = ts(Date.now());
          return networks;
        });
      }

      if (Object.keys(patch).length > 1) {
        await db.doc('settings/ads_app').set(patch, { merge: true });
      }
      const settings = await loadSettings(db);
      res.json(Object.assign({ ok: true, note: 'Environment variables in Railway win over values saved here.' }, adminState(req, settings)));
    })
  );

  /* --------------------------- admin: network manager ----------------------- */

  router.post(
    '/admin/ads/networks',
    requireAdmin,
    asyncRoute(async (req, res) => {
      const { db } = requireFirebase();
      const body = req.body || {};
      const name = cleanNetworkName(body.name);
      if (name.length < 2) throw new AppError(400, 'BAD_NAME', 'Network name must be 2 to 40 characters.');
      const apiKey = cleanStr(body.apiKey, 500);
      if (apiKey.length < 4) throw new AppError(400, 'BAD_API_KEY', 'API key is required (at least 4 characters).');
      const postbackSecret = cleanStr(body.postbackSecret, 500);
      if (postbackSecret.length < MIN_SECRET_LEN) {
        throw new AppError(400, 'WEAK_SECRET', 'Postback secret must be at least 16 characters.');
      }
      if (body.enabled !== undefined && typeof body.enabled !== 'boolean') {
        throw new AppError(400, 'BAD_ENABLED', 'enabled must be true or false.');
      }
      const enabled = body.enabled !== false;
      const now = Date.now();
      let createdId = '';

      await saveNetworks(db, (networks) => {
        if (networks.length >= MAX_NETWORKS) {
          throw new AppError(400, 'TOO_MANY_NETWORKS', 'You can add at most ' + MAX_NETWORKS + ' networks.');
        }
        const base = slugifyNetwork(name) || ('net-' + crypto.randomBytes(4).toString('hex'));
        let id = base;
        let suffix = 2;
        while (networks.some((n) => n.id === id)) {
          id = (base.slice(0, 27) + '-' + suffix).slice(0, 30);
          suffix += 1;
        }
        createdId = id;
        networks.push({ id, name, apiKey, postbackSecret, enabled, createdAt: ts(now), updatedAt: ts(now) });
        return networks;
      });

      const settings = await loadSettings(db);
      res.json(Object.assign({ ok: true, id: createdId }, adminState(req, settings)));
    })
  );

  router.post(
    '/admin/ads/networks/:id',
    requireAdmin,
    asyncRoute(async (req, res) => {
      const { db } = requireFirebase();
      const id = netIdParam(req);
      const body = req.body || {};
      const now = Date.now();

      if (body.name !== undefined) {
        const name = cleanNetworkName(body.name);
        if (name.length < 2) throw new AppError(400, 'BAD_NAME', 'Network name must be 2 to 40 characters.');
      }
      if (body.apiKey !== undefined && cleanStr(body.apiKey, 500) !== '' && cleanStr(body.apiKey, 500).length < 4) {
        throw new AppError(400, 'BAD_API_KEY', 'API key must be at least 4 characters.');
      }
      let newSecret = null;
      if (body.postbackSecret !== undefined) {
        const secret = cleanStr(body.postbackSecret, 500);
        if (secret && secret.length < MIN_SECRET_LEN) {
          throw new AppError(400, 'WEAK_SECRET', 'Postback secret must be at least 16 characters.');
        }
        if (secret) newSecret = secret;
      }
      if (body.enabled !== undefined && typeof body.enabled !== 'boolean') {
        throw new AppError(400, 'BAD_ENABLED', 'enabled must be true or false.');
      }

      await saveNetworks(db, (networks) => {
        const net = networks.find((n) => n.id === id);
        if (!net) throw new AppError(404, 'NETWORK_NOT_FOUND', 'Network not found: ' + id);
        if (body.name !== undefined) net.name = cleanNetworkName(body.name);
        if (body.apiKey !== undefined) {
          const apiKey = cleanStr(body.apiKey, 500);
          if (apiKey) net.apiKey = apiKey;
        }
        if (newSecret) net.postbackSecret = newSecret;
        if (body.enabled !== undefined) net.enabled = body.enabled;
        net.updatedAt = ts(now);
        return networks;
      });

      const settings = await loadSettings(db);
      res.json(Object.assign({ ok: true, id }, adminState(req, settings)));
    })
  );

  router.post(
    '/admin/ads/networks/:id/delete',
    requireAdmin,
    asyncRoute(async (req, res) => {
      const { db } = requireFirebase();
      const id = netIdParam(req);
      await saveNetworks(db, (networks) => {
        const index = networks.findIndex((n) => n.id === id);
        if (index < 0) throw new AppError(404, 'NETWORK_NOT_FOUND', 'Network not found: ' + id);
        if (networks.length <= 1) throw new AppError(400, 'LAST_NETWORK', 'At least one network must stay.');
        networks.splice(index, 1);
        return networks;
      });
      const settings = await loadSettings(db);
      res.json(Object.assign({ ok: true, deleted: id }, adminState(req, settings)));
    })
  );

  /* --------------------------------- admin: users --------------------------- */

  router.get(
    '/admin/ads/users',
    requireAdmin,
    asyncRoute(async (req, res) => {
      const { db } = requireFirebase();
      const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 500, 1), 1000);
      const qRaw = cleanStr(req.query.q, 80);
      const q = qRaw.toLowerCase();
      const qCode = normalizeDeviceCode(qRaw);
      const snap = await db.collection('users').limit(limit).get();
      const now = Date.now();

      // Device account count comes from device_locks.uids (max 2 per phone).
      const deviceIds = Array.from(new Set(
        snap.docs.map((d) => cleanStr((d.data() || {}).deviceId, 128)).filter(Boolean)
      ));
      const lockMap = new Map();
      if (deviceIds.length) {
        try {
          const docs = await db.getAll(...deviceIds.map((id) => db.doc('device_locks/' + id)));
          for (const d of docs) if (d.exists) lockMap.set(d.id, d.data() || {});
        } catch (e) {
          console.error('device_locks read failed: ' + e.message);
        }
      }

      const users = snap.docs
        .map((doc) => {
          const u = doc.data() || {};
          const points = Math.max(0, Number(u.points) || 0);
          const holdMs = toMs(u.holdUntil);
          const bannedMs = toMs(u.bannedUntil);
          const deviceId = cleanStr(u.deviceId, 128);
          const lock = deviceId ? lockMap.get(deviceId) : null;
          const uids = lockUids(lock);
          const accountCount = deviceId ? (uids.length || 1) : 0;
          const deviceCode = cleanStr(u.deviceCode, DEVICE_CODE_LEN) || cleanStr(lock && lock.deviceCode, DEVICE_CODE_LEN);
          return {
            uid: doc.id,
            name: cleanStr(u.name, 80),
            email: cleanStr(u.email, 200),
            points,
            taka: pointsToTaka(points),
            totalPaidTaka: Number(u.totalPaidTaka) || 0,
            deviceId,
            deviceCode,
            deviceAccountCount: accountCount,
            deviceAccountLimit: MAX_DEVICE_ACCOUNTS,
            deviceFull: !!deviceId && accountCount >= MAX_DEVICE_ACCOUNTS,
            allowLogout: u.allowLogout === true,
            fingerprint: u.fingerprint || null,
            lastSeen: iso(toMs(u.lastSeen) || toMs(u.updatedAt)),
            createdAt: iso(toMs(u.createdAt)),
            holdUntil: holdMs > now ? iso(holdMs) : null,
            bannedUntil: bannedMs > now ? iso(bannedMs) : null,
            blocked: bannedMs > now || holdMs > now,
            earningBlocked: u.earningBlocked === true,
            earningBlockedReason: u.earningBlocked === true ? cleanStr(u.earningBlockedReason, 60) : '',
            flags: Array.isArray(u.flags) ? u.flags.slice(0, 20) : []
          };
        })
        .filter((u) => {
          if (!q) return true;
          if (qCode.length >= 4 && u.deviceCode && u.deviceCode === qCode) return true;
          return u.name.toLowerCase().includes(q) ||
            u.email.toLowerCase().includes(q) ||
            u.uid.toLowerCase() === q ||
            (u.deviceId && u.deviceId.startsWith(q));
        })
        .sort((a, b) => (Date.parse(b.lastSeen || 0) || 0) - (Date.parse(a.lastSeen || 0) || 0));
      res.json({ ok: true, users, count: users.length, query: qRaw });
    })
  );

  router.post(
    '/admin/ads/users/:uid/reset-device',
    requireAdmin,
    asyncRoute(async (req, res) => {
      const { db } = requireFirebase();
      const uid = cleanStr(req.params.uid, 128);
      if (!uid || uid.includes('/')) throw new AppError(400, 'BAD_UID', 'uid is required');
      const userRef = db.doc('users/' + uid);
      const now = Date.now();

      const result = await db.runTransaction(async (tx) => {
        const userSnap = await tx.get(userRef);
        if (!userSnap.exists) return { missing: true };
        const user = userSnap.data() || {};
        const deviceId = cleanStr(user.deviceId, 128);
        let lockRemoved = false;
        let remainingAccounts = 0;
        if (deviceId) {
          const lockRef = db.doc('device_locks/' + deviceId);
          const lockSnap = await tx.get(lockRef);
          const lock = lockSnap.exists ? lockSnap.data() || {} : null;
          // Only this user leaves the device lock. Another account on the same
          // phone keeps its slot and the phone keeps its device code.
          const remaining = lockUids(lock).filter((u) => u !== uid);
          remainingAccounts = remaining.length;
          if (lock) {
            if (remaining.length) {
              tx.set(
                lockRef,
                { uids: remaining, uid: admin.firestore.FieldValue.delete(), updatedAt: ts(now) },
                { merge: true }
              );
            } else {
              tx.delete(lockRef);
              lockRemoved = true;
            }
          }
        }
        // Owner reset also clears an earning block (root/emulator/integrity).
        const oldFlags = Array.isArray(user.flags) ? user.flags : [];
        const flags = oldFlags.filter((f) => !['root_detected', 'emulator_detected', 'device_integrity_failed'].includes(f));
        // Firestore requires all reads before writes; get() above is the last read.
        tx.update(userRef, {
          deviceId: admin.firestore.FieldValue.delete(),
          deviceCode: admin.firestore.FieldValue.delete(),
          fingerprint: admin.firestore.FieldValue.delete(),
          fingerprintHash: admin.firestore.FieldValue.delete(),
          deviceBoundAt: admin.firestore.FieldValue.delete(),
          earningBlocked: admin.firestore.FieldValue.delete(),
          earningBlockedReason: admin.firestore.FieldValue.delete(),
          flags,
          updatedAt: ts(now)
        });
        return { missing: false, lockRemoved, deviceId, remainingAccounts };
      });

      if (result.missing) throw new AppError(404, 'USER_NOT_FOUND', 'User not found: ' + uid);
      res.json({
        ok: true,
        uid,
        lockRemoved: result.lockRemoved,
        deviceAccountCount: result.remainingAccounts,
        message: 'Device lock and earning block reset. Accounts left on that phone: ' + result.remainingAccounts + '/' + MAX_DEVICE_ACCOUNTS + '.'
      });
    })
  );

  // Owner-only switch. Default is OFF (no logout in the user app).
  router.post(
    '/admin/ads/users/:uid/allow-logout',
    requireAdmin,
    asyncRoute(async (req, res) => {
      const { db } = requireFirebase();
      const uid = cleanStr(req.params.uid, 128);
      if (!uid || uid.includes('/')) throw new AppError(400, 'BAD_UID', 'uid is required');
      const allow = req.body && req.body.allow;
      if (typeof allow !== 'boolean') throw new AppError(400, 'BAD_ALLOW', 'allow must be true or false.');
      const now = Date.now();
      const ref = db.doc('users/' + uid);
      const snap = await ref.get();
      if (!snap.exists) throw new AppError(404, 'USER_NOT_FOUND', 'User not found: ' + uid);
      await ref.update({ allowLogout: allow, allowLogoutAt: ts(now), updatedAt: ts(now) });
      res.json({
        ok: true,
        uid,
        allowLogout: allow,
        message: allow
          ? 'Logout ON: this user can log out and log in again.'
          : 'Logout OFF: this user cannot log out.'
      });
    })
  );

  /* -------------------------------- admin: payouts -------------------------- */

  router.get(
    '/admin/ads/payouts',
    requireAdmin,
    asyncRoute(async (req, res) => {
      const { db } = requireFirebase();
      const status = cleanStr(req.query.status, 20) || 'requested';
      let query = db.collection('payouts');
      if (['requested', 'paid', 'rejected'].includes(status)) query = query.where('status', '==', status);
      const snap = await query.limit(200).get();
      const payouts = snap.docs
        .map((doc) => {
          const p = doc.data() || {};
          return {
            id: doc.id,
            uid: cleanStr(p.uid, 128),
            email: cleanStr(p.email, 200),
            taka: Number(p.taka) || 0,
            bkashNumber: cleanStr(p.bkashNumber, 40),
            status: cleanStr(p.status, 20),
            requestedAt: iso(toMs(p.requestedAt)),
            paidAt: iso(toMs(p.paidAt)),
            note: cleanStr(p.note, 300)
          };
        })
        .sort((a, b) => (Date.parse(b.requestedAt || 0) || 0) - (Date.parse(a.requestedAt || 0) || 0));
      res.json({ ok: true, status, payouts, count: payouts.length });
    })
  );

  router.post(
    '/admin/ads/payouts/:id/status',
    requireAdmin,
    asyncRoute(async (req, res) => {
      const { db } = requireFirebase();
      const id = cleanStr(req.params.id, 128);
      if (!/^[A-Za-z0-9_-]{1,128}$/.test(id)) throw new AppError(400, 'BAD_PAYOUT_ID', 'payout id is not valid');
      const nextStatus = cleanStr(req.body && req.body.status, 20).toLowerCase();
      if (!['paid', 'rejected'].includes(nextStatus)) {
        throw new AppError(400, 'BAD_STATUS', 'status must be "paid" or "rejected"');
      }
      const note = cleanStr(req.body && req.body.note, 300);
      const now = Date.now();
      const payoutRef = db.doc('payouts/' + id);

      const result = await db.runTransaction(async (tx) => {
        const payoutSnap = await tx.get(payoutRef);
        if (!payoutSnap.exists) return { missing: true };
        const payout = payoutSnap.data() || {};
        if (payout.status === 'paid') return { alreadyPaid: true, payout };
        if (payout.status === 'rejected') return { alreadyRejected: true, payout };

        const userRef = db.doc('users/' + cleanStr(payout.uid, 128));
        const userSnap = await tx.get(userRef); // last read before writes

        tx.update(payoutRef, {
          status: nextStatus,
          paidAt: nextStatus === 'paid' ? ts(now) : null,
          note,
          processedAt: ts(now)
        });
        if (nextStatus === 'paid' && userSnap.exists) {
          const user = userSnap.data() || {};
          tx.update(userRef, {
            totalPaidTaka: (Number(user.totalPaidTaka) || 0) + (Number(payout.taka) || 0),
            lastPaidAt: ts(now),
            updatedAt: ts(now)
          });
        }
        return { ok: true, taka: Number(payout.taka) || 0, uid: payout.uid || '', status: nextStatus };
      });

      if (result.missing) throw new AppError(404, 'PAYOUT_NOT_FOUND', 'Payout not found: ' + id);
      if (result.alreadyPaid) return res.json({ ok: true, alreadyPaid: true, status: 'paid' });
      if (result.alreadyRejected) throw new AppError(409, 'ALREADY_REJECTED', 'This payout is already rejected.');
      res.json({ ok: true, alreadyPaid: false, status: result.status, taka: result.taka, uid: result.uid });
    })
  );

  /* --------------------------- small route 404s ----------------------------- */

  router.use('/api', (req, res) => res.status(404).json({ ok: false, error: 'no such endpoint', code: 'NOT_FOUND' }));
  router.use('/postback', (req, res) => res.status(404).json({ ok: false, error: 'no such endpoint', code: 'NOT_FOUND' }));
  router.use('/admin/ads', (req, res) => res.status(404).json({ ok: false, error: 'no such endpoint', code: 'NOT_FOUND' }));

  // eslint-disable-next-line no-unused-vars
  router.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    if (err && err.type === 'entity.parse.failed') {
      return res.status(400).json({ ok: false, error: 'body must be JSON', code: 'BAD_JSON' });
    }
    return sendError(res, err);
  });

  app.use(router);
};
