# cloud-console-server

The back-end for the Cloud Console site and the **k24 rewards app**. It runs real
shell commands and file reads on the machine where it runs, and it serves the
app API, network postbacks and the Ads App admin routes. Every console call needs
the console secret.

## 1. Put it on Railway

1. Open Railway and make a **New Project** → **Deploy from GitHub repo**.
2. Pick the repo `GWJIHAD/cloud-console-server`.
3. Open **Variables** and add:
   - `CONSOLE_SECRET` — a long random value (see below).
   - `ALLOW_ORIGIN` — your site URL, for example `https://cloud-console-gray.vercel.app`.
     Use a comma-separated list for more sites, or `*` to allow all.
4. Open **Settings** → **Networking** → **Generate Domain**.
5. Copy that domain. It looks like `https://cloud-console-server-production.up.railway.app`.

Optional variables: `CONSOLE_ROOT` (folder for `/ls`, `/cat`, `/rm`; default is the
process working folder) and `PORT` (default `8080`).

### k24 app variables (optional for the console, required for the app)

| Variable | Meaning |
| --- | --- |
| `FIREBASE_SERVICE_ACCOUNT` | Firebase service-account JSON as one line. Needed by `/api/*` and `/admin/ads/*`. Without it the server still starts and those routes answer `503 NOT_CONFIGURED`. |
| `POSTBACK_SECRET` | Secret in the network postback URL. If not set, the server reads it from `settings/ads_app` (saved in the admin page). Env wins. |
| `OGADS_API_KEY` | OGAds Offer API v2 key. Env wins over the admin page. |
| `OGADS_API_URL` | Optional, default `https://appcomplete.org/api/v2`. |
| `OGADS_CTYPE` | Optional Offer API filter, default `1\|2` (CPI + CPA). |
| `OFFER_NETWORKS` | Optional comma list, default `ogads`. |
| `OFFERS_JSON` | Optional fallback JSON array of offers: `[{"id":"1","title":"...","description":"...","url":"https://...","payout":0.50}]`. |
| `USD_BDT_RATE` | Default `120`. |
| `BKASH_NUMBER` | Optional; shown in the Ads App admin tab. |
| `PUBLIC_BASE_URL` | Optional; used to build the postback URL. |
| `IP_LOOKUP_DISABLED=1` | Optional; skip the VPN/datacenter lookup for local tests. |
| `IP_API_URL` | Optional; default `http://ip-api.com/json/`. |

## 2. Make a long random secret

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Copy the line it prints. Paste it in Railway as `CONSOLE_SECRET`.
Do not reuse it anywhere else. Make a separate random value for `POSTBACK_SECRET`.

## 3. Test it with curl

Health needs no secret:

```sh
curl https://YOUR-DOMAIN/health
```

Run a command (use the same secret you put in Railway):

```sh
curl -X POST https://YOUR-DOMAIN/exec \
  -H "X-Console-Secret: YOUR_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"cmd":"ls -la","cwd":".","timeout":30000}'
```

Admin Ads App settings (needs `FIREBASE_SERVICE_ACCOUNT`):

```sh
curl https://YOUR-DOMAIN/admin/ads/settings -H "X-Console-Secret: YOUR_SECRET"
```

A wrong or missing secret gives `401`.

## 4. Connect the site

Open your site, then `admin.html` → **My Server**:

- **API base URL**: the Railway domain, with no slash at the end,
  for example `https://cloud-console-server-production.up.railway.app`.
- **Secret key**: the same value as `CONSOLE_SECRET`.

Press **Save**, then **Test connection**. A green result means the site reached
the server. The new **Ads App** tab uses the same saved URL and secret.

## 5. k24 app routes

- App routes use a Firebase ID token: `Authorization: Bearer <token>`, plus `X-Device-Id` and `X-Device-Fingerprint` after bind.
  - `POST /api/device/bind`
  - `POST /api/session/heartbeat`
  - `GET /api/offers`
  - `POST /api/cashout`
- Postback: `GET|POST /postback/:network` (`secret`, `user`, `txn`, `payout`).
- Admin (uses `X-Console-Secret`):
  - `GET /admin/ads/settings`, `POST /admin/ads/settings`
  - `GET /admin/ads/users`
  - `POST /admin/ads/users/:uid/reset-device`
  - `GET /admin/ads/payouts?status=requested`
  - `POST /admin/ads/payouts/:id/status` with `{"status":"paid"}` or `{"status":"rejected"}`
- Existing routes are unchanged: `GET /health`, `POST /exec`, `GET /ls`, `GET /cat`, `POST /rm`.

Money rule: 100 points = 1 taka. A postback payout is USD, converted with
`USD_BDT_RATE`; half goes to the user as points and half to the owner ledger.
`100 points = 1 taka` means 1 point = 1 poisha, so `points = floor(payout × rate × 50)`.
Points are credited only from a valid, idempotent postback.

## 6. Note about Railway

The Railway free trial runs out; after that Railway asks for a card.
