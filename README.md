# cloud-console-server

Back-end for the Cloud Console site and the **two k24 Android apps** (user app `com.k24.rewards`, admin app `com.k24.rewards.admin`). It runs console commands, serves the app API, network postbacks and the Ads App admin routes. Every console call needs the console secret.

## 1. Put it on Railway

1. Railway → **New Project** → **Deploy from GitHub repo** → `GWJIHAD/cloud-console-server`.
2. **Variables** → add `CONSOLE_SECRET` (long random, 16+ chars) and `ALLOW_ORIGIN` (your site URL, comma list, or `*`).
3. **Settings** → **Networking** → **Generate Domain**. It looks like `https://cloud-console-server-production.up.railway.app`.

### Required for the k24 apps

| Variable | Meaning |
| --- | --- |
| `FIREBASE_SERVICE_ACCOUNT` | Firebase service-account JSON **as one line**. Needed by `/api/*` and `/admin/ads/*`. Without it those routes answer `503 NOT_CONFIGURED`. |
| `OWNER_UID` | Optional. Default `qUZTS31AyqbpGRpiTeAKV7wVLVo1`. Admin Bearer tokens are accepted only for this uid AND custom claim `admin === true`. |
| `PLAY_INTEGRITY_REQUIRED` | `1` (default) enforces Play Integrity on `/api/device/bind` and `/api/cashout`. `0` skips it (local tests / emergency pause only). |
| `PLAY_INTEGRITY_ALLOW_SIDELOAD` | Optional `1`: accept `UNRECOGNIZED_VERSION` / `UNEVALUATED` app verdicts (non-Play installs). Default strict `PLAY_RECOGNIZED`. |
| `PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER` | Optional, default `417249442161` (k24-consol). |
| `APP_PACKAGE_NAME` | Optional, default `com.k24.rewards`. Package name verified in Play Integrity tokens. |

### Networks, postbacks and money

Networks live in Firestore `settings/ads_app.networks` as objects `{id, name, apiKey, postbackSecret, enabled, createdAt, updatedAt}`. The web admin page and the admin app add/edit/disable/delete them. OGAds is entry 1. The server reads this list for offers, postbacks and admin responses. Env overrides apply only to OGAds and bKash:

| Variable | Meaning |
| --- | --- |
| `OGADS_API_KEY` | OGAds Offer API v2 key (env wins over the saved OGAds key). |
| `POSTBACK_SECRET` | OGAds postback secret override (16+ chars, env wins over the saved OGAds secret). Other networks always use their own saved secret. |
| `BKASH_NUMBER` | Env override for the admin-page bKash number. |
| `OGADS_API_URL` | Optional, default `https://appcomplete.org/api/v2`. |
| `OGADS_CTYPE` | Optional Offer API filter, default `1\|2`. |
| `USD_BDT_RATE` | Default `120`. |
| `PUBLIC_BASE_URL` | Optional, used to build postback URLs. |
| `OFFERS_JSON` | Optional fallback JSON array of offers: `[{"id":"1","title":"...","description":"...","url":"https://...","payout":0.50}]`. |
| `IP_API_URL` | Optional. Primary country lookup URL, default `https://ipwho.is/` (HTTPS, no key). The client IP is appended. |
| `IP_COUNTRY_URL` | Optional. Fallback country lookup URL, default `https://api.country.is/`. Used only when the primary fails. |
| `IP_LOOKUP_TIMEOUT_MS` | Optional, default `3000`. |
| `ALLOWED_COUNTRY` | Optional, default `BD` (Bangladesh). Only this country code may use the app. |
| `IP_LOOKUP_DISABLED=1` | Optional, skip the country lookup for local tests. |

`OFFER_NETWORKS` is no longer used. Legacy `settings/ads_app` fields (`ogadsApiKey`, `postbackSecret`, string `networks: ["ogads"]`) are migrated automatically when read/saved.

## 2. Make a long random secret

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Use separate random values for `CONSOLE_SECRET`, OGAds postback secret and each new network's postback secret (each at least 16 chars).

## 3. Routes

**User app** (Firebase ID token `Authorization: Bearer <token>`, plus `X-Device-Id` and `X-Device-Fingerprint` after bind):
- `POST /api/integrity/nonce` — one-time nonce + request hash for Play Integrity (5 min TTL, single use, per uid)
- `POST /api/device/who` — **no auth**. Body `{androidId, fingerprint}`. Returns `{bound, email, deviceCode}` for a phone that already has a `device_locks` entry, else `{bound:false}`. The user app uses it on the sign-in screen to sign in again with the same bound Gmail automatically and to refuse a different Gmail.
- `POST /api/device/bind` — **one Gmail per phone**: `device_locks/{deviceId}` holds one `uid` + `email`; any other Gmail gets `409 DEVICE_LOCKED` (`detail: device_bound_other_email`, message asks for the bound Gmail). The same Gmail on the same phone is always allowed. One Gmail stays on one phone. Bangladesh-only network check (`403 FOREIGN_NETWORK`). Play Integrity token, root/emulator flags (`deviceRisk`), optional `name`; returns `earningBlocked`, `deviceCode` (12 chars) and `allowLogout`. No IP account limit and no 24h IP/VPN ban is written; old `bannedUntil`/`holdUntil` fields are cleared on bind.
- `POST /api/session/heartbeat` — server clock, daily earning allowance (6h per Dhaka day, any time), optional `?payouts=1`
- `GET /api/offers` — rotated network offers, empty when the daily limit is reached (`state: "limit"`) or `earningBlocked`. The user app opens offer links in its own WebView (`AdBrowserActivity`), not in Chrome.
- `POST /api/cashout` — manual bKash request (min 50 taka), Play Integrity token required when enforced
- `POST /api/logout` — checks `users/{uid}.allowLogout`; `403 LOGOUT_NOT_ALLOWED` when off (default), `200` when the owner turned it on

**Daily earning rule:** each user gets `DAILY_EARN_MS` = 6 hours per Asia/Dhaka calendar day (`earnDay`, `earnUsedMs`, `earnLastAt` on `users/{uid}`), usable at any time; there is no forced break. A gap between calls counts as earning time only when it is at most 20 minutes (so time in the in-app browser counts, a long absence does not). At the limit the session state is `limit` and `remainingSeconds` counts down to the next Dhaka midnight. On `bind` the old `sessionStartAt`/`breakUntil` fields are cleared.

**Country rule (Bangladesh only):** `guardNetwork` runs on bind, heartbeat, offers and cashout. The client IP is the leftmost valid `X-Forwarded-For` entry (Railway puts the real client first); private IPs skip the lookup. The country comes from `IP_API_URL` (default `https://ipwho.is/<ip>`, HTTPS, no key) with `IP_COUNTRY_URL` (`https://api.country.is/<ip>`) as fallback. If the country is known and not `BD` → `403 FOREIGN_NETWORK` with a Bangla message. Lookup failure → allow (fail-open). Proxy/hosting flags from free databases are **not** used (they wrongly flagged normal BD mobile IPs). The check is stateless: nothing is written to `ip_accounts` and no 24-hour ban is stored, so a normal Bangladeshi user can never be locked out.

**Postback:** `GET|POST /postback/:networkId` with that network's `secret` + `user`, `txn`, `payout` (optional `offer`, `ip`, `currency=USD`). Unknown network → 404, disabled → 403, wrong/missing secret → 401, unreplaced `{...}` macro or bad payout → 400, daily-limit/earning-block → 200 `{credited:false, reason}` (recorded as rejected, idempotent). Only valid postbacks credit points. `user` matches the user's `aff_sub4`, `txn` matches `aff_sub5` (unique per conversion). Postbacks are not country-checked (they come from network servers).

**Admin** — web page sends `X-Console-Secret`; admin Android app sends **only** a Firebase Bearer token. Token access requires `uid == OWNER_UID` AND claim `admin === true`; anyone else gets `403 ADMIN_NOT_ALLOWED`.
- `GET /admin/ads/me` — access check (`{via, uid, email}`)
- `POST /admin/ads/claim-owner` — **console secret only**; sets custom claim `admin=true` for `OWNER_UID` (404 if the owner has not signed in once)
- `GET /admin/ads/settings`, `POST /admin/ads/settings` — read settings; save bKash number; legacy OGAds key/secret accepted
- `POST /admin/ads/networks` — add network `{name, apiKey, postbackSecret, enabled}` (name 2–40 chars, key 4+, secret 16+, max 15 networks, unique slug id)
- `POST /admin/ads/networks/:id` — edit `{name?, apiKey?, postbackSecret?, enabled?}`; blank apiKey/secret keeps the current value
- `POST /admin/ads/networks/:id/delete` — delete network; the last network cannot be deleted (`LAST_NETWORK`)
- `GET /admin/ads/users?q=...&limit=...` — every user (defaults to 500, max 1000): `name`, `email`, `deviceId`, `deviceCode` (12 chars), `deviceAccountCount` / `deviceAccountLimit` (now **1**) / `deviceFull`, `allowLogout`, points/taka, lastSeen, hold/ban, `earningBlocked`, flags. `q` matches the Device ID (spaces/dashes/lowercase ok), name, email, uid or device hash.
- `POST /admin/ads/users/:uid/reset-device` — removes this user from `device_locks/{deviceId}`, deletes the lock when empty (it always is for a 1/1 phone), clears the user's device id, bound device code, fingerprint and `earningBlocked`. This also releases the bound Gmail so a new Gmail can be bound on that phone.
- `POST /admin/ads/users/:uid/allow-logout` — body `{"allow": true|false}`; the per-user logout switch (default `false`). Owner only.
- `GET /admin/ads/payouts?status=requested`
- `POST /admin/ads/payouts/:id/status` with `{"status":"paid"}` or `{"status":"rejected"}`; marking paid is idempotent and adds to `totalPaidTaka`

Existing routes are unchanged: `GET /health`, `POST /exec`, `GET /ls`, `GET /cat`, `POST /rm`.

**Rate limits (per IP, in-memory):** `/api` 240/min; nonce 20/min; device/who 120/min; bind 20/10min; cashout 15/10min; `/postback` 180/min; `/admin/ads` 240/min; claim-owner 10/10min. HTTP 429 returns `code=RATE_LIMITED`, `retryAfterSeconds` and `Retry-After`.

**Security notes:** `X-Console-Secret` still unlocks `/exec`, `/ls`, `/cat`, `/rm`; keep it long and out of both APKs. Admin app access is revoked by removing the `admin` custom claim or changing `OWNER_UID`. Points, balances, locks, ledger, payouts, postbacks, IP records, settings/ads_app and integrity nonces are server-only in Firestore rules.

Money rule: 100 points = 1 taka. A postback payout is USD, converted with `USD_BDT_RATE`; half goes to the user as points and half to the owner ledger. `points = floor(payout × rate × 50)`. Points are credited only from a valid, idempotent postback.

**Firestore fields (all server-only):** `device_locks/{deviceId}` stores `uids` (one uid), `email` (bound Gmail), `deviceCode` (12 chars, `A-Z` and `2-9`, no `0/O/1/I/L`), `deviceId`, `fingerprintHash`, `boundAt`. Legacy `uid` locks and legacy 2-uid locks are accepted and rewritten to one uid on the next bind. `users/{uid}` stores `name`, `email`, `deviceId`, `deviceCode`, `allowLogout`, `lastLogoutAt`, `earnDay`, `earnUsedMs`, `earnLastAt`, points, flags. `holdUntil`/`bannedUntil`/`ip_accounts` are no longer written or enforced (legacy values are cleared on bind; `unban.js` still clears them). `firestore.rules` needs no change: these documents were already server-only.

## 4. Test with curl

```sh
curl https://YOUR-DOMAIN/health

curl -X POST https://YOUR-DOMAIN/exec \
  -H "X-Console-Secret: YOUR_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"cmd":"ls -la","cwd":".","timeout":30000}'

curl https://YOUR-DOMAIN/admin/ads/settings -H "X-Console-Secret: YOUR_SECRET"
curl -X POST https://YOUR-DOMAIN/admin/ads/claim-owner -H "X-Console-Secret: YOUR_SECRET" -H "Content-Type: application/json" -d '{}'
```

A wrong or missing secret gives `401`.

## 5. Admin page

Open `admin.html` → **Server** (My Server): enter the API base URL and secret → **Save** → **Test connection**. Then **Ads App**: **Set owner admin claim**, bKash number, **Ad networks → + Add network**; each network card has Edit / Disable / Delete, its postback URL and **Copy postback URL**. Users, **Reset device lock**, and pending payouts with **Paid** are in the same tab.

## 6. Local tests and limits

The server logic was tested with Firebase Auth + Firestore emulators (56 integration tests) with `PLAY_INTEGRITY_REQUIRED=0`, `IP_LOOKUP_DISABLED=1` and a fake service account. Real Play Integrity decode, real OGAds API, real VPN lookup and Railway env overrides were not exercised locally. Railway's free trial runs out; after that Railway asks for a card.

---

## v3 additions (offer guide, rewarded video, link locker, redeem codes, website)

New user/app routes (all before the console secret guard):

| Route | Purpose |
| --- | --- |
| `GET /api/offers` | Now also returns `steps` (numbered Bangla guide) per offer. `payoutUsd` is no longer sent to the client. |
| `POST /api/rewarded/start` | Starts a rewarded video session. Body `{lockerSessionId?}`. Returns `sessionId`, `token`, `durationSec`, `points`, `pageUrl` (server page with the ad tag + countdown). |
| `GET /api/rewarded/status?sid=` | Polls a rewarded session (`pending` / `credited` / `expired`). |
| `GET|POST /api/ads/rewarded/callback` | The ONLY place rewarded video points are added. Needs `sid` + `token` (session token, or `REWARDED_CALLBACK_SECRET` for an S2S provider callback). Server checks the session duration, credits once, writes a ledger row, respects the daily ad limit. |
| `GET /ads/rewarded.html?sid=&token=` | Server-rendered rewarded ad page (ad tag + visible countdown + calls the callback after the timer). |
| `POST /api/locker/start` | Body `{link}`. Accepts https only. Creates a 30-minute locker session and returns `pageUrl` (`/ads/locker.html`, CPAGrip locker id 1924404), `sessionId`, `token`, reward info. |
| `GET /api/locker/status?sid=&token=` | Returns `locked` / `unlocked` / `expired`, the link, `redeemCode`, `userPoints`. |
| `GET /ads/locker.html?sid=&token=` | Server-rendered CPAGrip Content Locker page (`script_include.php?id=1924404`) that polls the status. |
| `GET /api/redeem/info?code=` | Public info for a share link (`/r/K24-XXXX-XXXX`). |
| `GET /api/redeem/my` | Codes of the signed-in user (device-bound). |
| `POST /api/redeem/claim` | Body `{code}`. Device-bound, single-use, server credits the code's points once, writes a ledger row. |
| `GET /admin/ads/redeem-codes` | Admin: list codes (filter `status`, `q`). |
| `POST /admin/ads/redeem-codes/settings` | Admin: default points / expiry days for new codes. |
| `POST /admin/ads/redeem-codes/:code` | Admin: set exact `points` and `expiryDays` / `extendHours` / `expiresAt` for one code. |

How unlock and redeem codes work:

- A credited offer postback (`GET|POST /postback/:network`) automatically creates a device-bound single-use redeem code (`K24-XXXX-XXXX`) for that user. The app shows it in the **Smoll Earning** tab and in a dialog (heartbeat field `codes`).
- A link locker unlocks only when the server sees completion: a CPAGrip postback whose `txn` / `aff_sub5` / `subid` / `sid` is the locker session id (and `user`/`aff_sub4` is the same uid), or a rewarded video started with `lockerSessionId` whose callback succeeds. The unlock also creates a redeem code (`source: link`).
- The app timer never credits. Rewarded points, offer points and redeem points are all written only by the server.
- Codes are generated by the server only. Admin can view them and change points or expiry, but cannot create codes manually.

Review fixes included:

- **Late postback after limit/break**: `/api/offers` stores `lastOfferAt` and `lastOfferUsedMs`. A postback for a click made during an earning session is still credited when it arrives after the daily limit (or a legacy `break` state).
- **Cash-out with `PLAY_INTEGRITY_REQUIRED=0`**: `verifyIntegrity` returns `{skipped:true}` before checking the token, so cash-out works with an empty/absent integrity token.
- **`payoutUsd`** is omitted from the `/api/offers` payload.
- **Website (X-Client: web)**: `X-Client: web` requests without device headers use the account's bound phone (`users/{uid}.deviceId` must exist, so the user must have signed in to the app once). Device rules for the app are unchanged.

New / relevant environment variables (all optional):

| Variable | Default | Meaning |
| --- | --- | --- |
| `REWARD_POINTS` | `10` | Points per finished rewarded video (server credits). |
| `REWARD_AD_SECONDS` | `15` | Rewarded video duration shown and checked by the server. |
| `REWARD_DAILY_LIMIT` | `20` | Rewarded videos per user per Dhaka day. |
| `REWARD_AD_HTML` | Monetag tag zone `324709` | Ad tag HTML for the rewarded page. |
| `REWARDED_CALLBACK_SECRET` | none | Optional shared secret for a provider S2S callback (`token=...`). |
| `CPAGRIP_LOCKER_ID` | `1924404` | CPAGrip Content Locker id. |
| `CPAGRIP_AFF_ID` | `2569540` | CPAGrip Aff ID (shown to the app). |
| `REDEEM_DEFAULT_POINTS` | `50` | Default points for a new redeem code (admin can change). |
| `REDEEM_EXPIRY_DAYS` | `7` | Default expiry days (admin can change). |
| `SHORT_LINK_BASE` | `https://cscodex1.freebuff.app/r` | Base for share links (`<base>/<CODE>`). Set to your `earnlinks.in` short domain when ready. |

For CPAGrip postbacks: add a network `cpagrip` in Ads App settings, then paste the postback URL from the admin page into CPAGrip with `user={aff_sub4}` and `txn={aff_sub5}` (or pass the locker session as the sub id). The locker page URL also carries `aff_sub4=<uid>`/`aff_sub5=<sessionId>`. CPAGrip locker postbacks without a payout still unlock the link (they do not add USD-based points).
