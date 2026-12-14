# cloud-console-server

The back-end for the Cloud Console site. It runs real shell commands and file
reads on the machine where it runs. Every call needs the secret.

## 1. Put it on Railway

1. Open Railway and make a **New Project** → **Deploy from GitHub repo**.
2. Pick the repo `GWJIHAD/cloud-console-server`.
3. Open **Variables** and add:
   - `CONSOLE_SECRET` — a long random value (see below).
   - `ALLOW_ORIGIN` — your site URL, for example `https://cloud-console.vercel.app`.
     Use a comma-separated list for more sites, or `*` to allow all.
4. Open **Settings** → **Networking** → **Generate Domain**.
5. Copy that domain. It looks like `https://cloud-console-server-production.up.railway.app`.

Optional variables: `CONSOLE_ROOT` (folder for `/ls`, `/cat`, `/rm`; default is the
process working folder) and `PORT` (default `8080`).

## 2. Make a long random secret

```sh
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```

Copy the line it prints. Paste it in Railway as `CONSOLE_SECRET`.
Do not reuse it anywhere else.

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

A wrong or missing secret gives `401`.

## 4. Connect the site

Open your site, then `admin.html` → **My Server**:

- **API base URL**: the Railway domain, with no slash at the end,
  for example `https://cloud-console-server-production.up.railway.app`.
- **Secret key**: the same value as `CONSOLE_SECRET`.

Press **Save**, then **Test connection**. A green result means the site reached
the server.

## 5. Note about Railway

The Railway free trial runs out; after that Railway asks for a card.
