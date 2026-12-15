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
| `IP_API_URL` | Optional, default `http://ip-api.com/json/`. |
| `IP_LOOKUP_DISABLED=1` | Optional, skip VPN/datacenter lookup for local tests. |

`OFFER_NETWORKS` is no longer used. Legacy `settings/ads_app` fields (`ogadsApiKey`, `postbackSecret`, string `networks: ["ogads"]`) are migrated automatically when read/saved.

## 2. Make a long random secret

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Use separate random values for `CONSOLE_SECRET`, OGAds postback secret and each new network's postback secret (each at least 16 chars).

## 3. Routes

**User app** (Firebase ID token `Authorization: Bearer <token>`, plus `X-Device-Id` and `X-Device-Fingerprint` after bind):
- `POST /api/integrity/nonce` — one-time nonce + request hash for Play Integrity (5 min TTL, single use, per uid)
- `POST /api/device/bind` — device lock, IP lock, Play Integrity token, root/emulator flags (`deviceRisk`); returns `earningBlocked`
- `POST /api/session/heartbeat` — server clock, 2h earn / 2h break, optional `?payouts=1`
- `GET /api/offers` — rotated network offers, empty when break or `earningBlocked`
- `POST /api/cashout` — manual bKash request (min 50 taka), Play Integrity token required when enforced

**Postback:** `GET|POST /postback/:networkId` with that network's `secret` + `user`, `txn`, `payout` (optional `offer`, `ip`, `currency=USD`). Unknown network → 404, disabled → 403, wrong/missing secret → 401, unreplaced `{...}` macro or bad payout → 400, break/earning-block/banned → 200 `{credited:false, reason}` (recorded as rejected, idempotent). Only valid postbacks credit points. `user` matches the user's `aff_sub4`, `txn` matches `aff_sub5` (unique per conversion).

**Admin** — web page sends `X-Console-Secret`; admin Android app sends **only** a Firebase Bearer token. Token access requires `uid == OWNER_UID` AND claim `admin === true`; anyone else gets `403 ADMIN_NOT_ALLOWED`.
- `GET /admin/ads/me` — access check (`{via, uid, email}`)
- `POST /admin/ads/claim-owner` — **console secret only**; sets custom claim `admin=true` for `OWNER_UID` (404 if the owner has not signed in once)
- `GET /admin/ads/settings`, `POST /admin/ads/settings` — read settings; save bKash number; legacy OGAds key/secret accepted
- `POST /admin/ads/networks` — add network `{name, apiKey, postbackSecret, enabled}` (name 2–40 chars, key 4+, secret 16+, max 15 networks, unique slug id)
- `POST /admin/ads/networks/:id` — edit `{name?, apiKey?, postbackSecret?, enabled?}`; blank apiKey/secret keeps the current value
- `POST /admin/ads/networks/:id/delete` — delete network; the last network cannot be deleted (`LAST_NETWORK`)
- `GET /admin/ads/users` — users with points, device/fingerprint, lastSeen, hold/ban, `earningBlocked`, `earningBlockedReason`, flags
- `POST /admin/ads/users/:uid/reset-device` — remove device lock, clear device id/fingerprint and clear `earningBlocked` (root/emulator/Play Integrity flags)
- `GET /admin/ads/payouts?status=requested`
- `POST /admin/ads/payouts/:id/status` with `{"status":"paid"}` or `{"status":"rejected"}`; marking paid is idempotent and adds to `totalPaidTaka`

Existing routes are unchanged: `GET /health`, `POST /exec`, `GET /ls`, `GET /cat`, `POST /rm`.

**Rate limits (per IP, in-memory):** `/api` 240/min; nonce 20/min; bind 20/10min; cashout 15/10min; `/postback` 180/min; `/admin/ads` 240/min; claim-owner 10/10min. HTTP 429 returns `code=RATE_LIMITED`, `retryAfterSeconds` and `Retry-After`.

**Security notes:** `X-Console-Secret` still unlocks `/exec`, `/ls`, `/cat`, `/rm`; keep it long and out of both APKs. Admin app access is revoked by removing the `admin` custom claim or changing `OWNER_UID`. Points, balances, locks, ledger, payouts, postbacks, IP records, settings/ads_app and integrity nonces are server-only in Firestore rules.

Money rule: 100 points = 1 taka. A postback payout is USD, converted with `USD_BDT_RATE`; half goes to the user as points and half to the owner ledger. `points = floor(payout × rate × 50)`. Points are credited only from a valid, idempotent postback.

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
