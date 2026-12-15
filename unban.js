// unban.js — owner-only "remove ban" route for the k24 Ads App.
// POST /admin/ads/users/:uid/unban
// Accepts either X-Console-Secret (web admin page) or the owner's Firebase
// Bearer token with the admin=true custom claim (CSCODEX ADMIN app).
// Clears users/:uid bannedUntil, holdUntil, bannedIpHash, vpn_blocked flag,
// and the matching ip_accounts block (same blockedUntil timestamp).
'use strict';

const crypto = require('crypto');
const admin = require('firebase-admin');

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
  return String(value === undefined || value === null ? '' : value).trim().slice(0, max || 200);
}

function toMs(value) {
  if (!value) return 0;
  if (typeof value.toMillis === 'function') return value.toMillis();
  if (value instanceof Date) return value.getTime();
  const n = Number(value);
  return Number.isFinite(n) ? n : 0;
}

function getDb() {
  const raw = process.env.FIREBASE_SERVICE_ACCOUNT;
  if (!raw) throw new Error('FIREBASE_SERVICE_ACCOUNT is missing');
  if (admin.apps && admin.apps.length) return admin.firestore();
  let parsed = raw.trim();
  if (parsed.startsWith("'") || parsed.startsWith('"')) parsed = parsed.slice(1, -1);
  const cred = JSON.parse(parsed);
  if (typeof cred.private_key === 'string') cred.private_key = cred.private_key.replace(/\\n/g, '\n');
  admin.initializeApp({ credential: admin.credential.cert(cred) });
  return admin.firestore();
}

module.exports = function mountUnban(app, opts) {
  const consoleSecret = (opts && opts.consoleSecret) || '';

  async function requireAdmin(req, res, next) {
    if (safeEqual(req.get('X-Console-Secret'), consoleSecret)) return next();
    const header = req.get('Authorization') || '';
    const match = /^Bearer\s+(.+)$/i.exec(header);
    if (!match) return res.status(401).json({ ok: false, code: 'AUTH_REQUIRED', error: 'Admin sign-in required.' });
    try {
      getDb();
      const decoded = await admin.auth().verifyIdToken(match[1]);
      const ownerUid = String(process.env.OWNER_UID || '').trim() || 'qUZTS31AyqbpGRpiTeAKV7wVlVo1';
      if (decoded.uid !== ownerUid || decoded.admin !== true) {
        return res.status(403).json({ ok: false, code: 'ADMIN_NOT_ALLOWED', error: 'Not allowed: the owner admin claim is missing.' });
      }
      return next();
    } catch (e) {
      return res.status(401).json({ ok: false, code: 'AUTH_INVALID', error: 'Admin sign-in expired. Sign in again.' });
    }
  }

  app.post('/admin/ads/users/:uid/unban', requireAdmin, async (req, res) => {
    try {
      const db = getDb();
      const uid = cleanStr(req.params.uid, 128);
      if (!uid || uid.includes('/')) {
        return res.status(400).json({ ok: false, code: 'BAD_UID', error: 'uid is required' });
      }
      const userRef = db.doc('users/' + uid);
      const snap = await userRef.get();
      if (!snap.exists) {
        return res.status(404).json({ ok: false, code: 'USER_NOT_FOUND', error: 'User not found: ' + uid });
      }
      const user = snap.data() || {};
      const bannedMs = toMs(user.bannedUntil);
      const oldFlags = Array.isArray(user.flags) ? user.flags : [];
      const flags = oldFlags.filter((f) => f !== 'vpn_blocked');
      const now = Date.now();

      await userRef.update({
        bannedUntil: admin.firestore.FieldValue.delete(),
        holdUntil: admin.firestore.FieldValue.delete(),
        bannedIpHash: admin.firestore.FieldValue.delete(),
        flags,
        updatedAt: admin.firestore.Timestamp.fromMillis(now)
      });

      let ipCleared = 0;
      try {
        if (bannedMs > 0) {
          const ipSnap = await db
            .collection('ip_accounts')
            .where('blockedUntil', '==', admin.firestore.Timestamp.fromMillis(bannedMs))
            .limit(20)
            .get();
          for (const doc of ipSnap.docs) {
            await doc.ref.update({
              blockedUntil: admin.firestore.FieldValue.delete(),
              vpnDetectedAt: admin.firestore.FieldValue.delete(),
              updatedAt: admin.firestore.Timestamp.fromMillis(now)
            });
            ipCleared += 1;
          }
        }
      } catch (e) {
        console.warn('unban: ip_accounts clear failed:', e && e.message);
      }

      return res.json({
        ok: true,
        uid,
        ipCleared,
        message: 'Ban removed. The user can use the app again.'
      });
    } catch (e) {
      console.error('unban failed:', e && e.stack ? e.stack : e);
      return res.status(500).json({
        ok: false,
        code: 'INTERNAL',
        error: 'সার্ভারে সমস্যা হয়েছে। একটু পরে আবার চেষ্টা করুন।'
      });
    }
  });
};
