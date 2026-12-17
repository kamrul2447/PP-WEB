# Pulse Player Cloudflare API

This folder contains the Cloudflare Worker API that connects the Pulse Player Android app and the PP Admin web panel. It is a separate Worker from the existing `pp-web` static website, so the current website and APK download remain untouched.

## API destination

The Worker is intended to be deployed as `pp-api`:

- Base URL: `https://pp-api.alomkamrul2082.workers.dev`
- Admin panel origin: `https://ppadmin.netlify.app`
- API prefix: `/api`

The Android app uses `X-App-Key` and the existing Permanent Backend v2 paths. The admin panel signs in with its password and receives an eight-hour bearer token. The API returns the exact response fields consumed by the current Android `AdminApiClient`.

## Cloudflare setup

1. Create a D1 database named `pulse-player-db`.
2. Open the D1 console and run `worker/schema.sql`.
3. Create a Worker named `pp-api` and deploy `worker/index.js` as its module entry point.
4. Add a D1 binding named `DB` pointing to `pulse-player-db`.
5. Add these Worker environment variables/secrets:
   - `ADMIN_ORIGIN` = `https://ppadmin.netlify.app`
   - `ADMIN_PASSWORD` = a unique, strong admin password (secret)
   - `AUTH_SECRET` = at least 32 random characters (secret)
   - `APP_API_KEY` = at least 24 random characters (secret in Worker settings; this same value is compiled into the Android APK at build time)
6. Deploy, then test `POST /api/health` with `X-App-Key: <APP_API_KEY>`.

The admin panel must be published at the origin configured in `ADMIN_ORIGIN`. If its Netlify primary domain changes, update this Worker variable as well.

## Connection rules

- Browser requests carrying an `Origin` header are accepted only from `ADMIN_ORIGIN`. CORS is restrictive and does not use a wildcard.
- Admin operations require a signed bearer token issued after the admin password is checked. Login is rate-limited per client IP in D1.
- Android app endpoints require `X-App-Key` and a registered 32-character installation ID.
- Admin-only secrets are never included in app configuration or responses.

**Security limitation:** an API key embedded in an Android APK can be extracted and replayed. It identifies the app client but cannot prove that a request came from an unmodified, official Pulse Player installation. Strong app attestation (for example, Play Integrity verification) should be a later hardening step. Do not describe CORS or the embedded key as perfect device authentication.

## Android build

The PulsePlayer repository already has the Permanent Backend v2 client. Build with:

```powershell
$env:PULSE_BACKEND_MODE = "permanent"
$env:PULSE_PERMANENT_BACKEND_URL = "https://pp-api.alomkamrul2082.workers.dev"
$env:PULSE_APP_API_KEY = "<same APP_API_KEY value>"
.\gradlew.bat :app:assembleDebug -PpulseWebMock=false
```

The API key is deliberately not committed to GitHub. It is injected only at build time.

## Admin panel

The AP-PP admin static page calls the same Worker at `/api/admin/*`. Its browser origin must match `ADMIN_ORIGIN`. Device registration, heartbeat, app configuration, payment requests and admin subscription changes all share this API and D1 database.

## API contract

App: `POST /api/device-register`, `/api/device-heartbeat`, `/api/install-event`, `/api/app-config`, `/api/subscription/request`.

Admin: `POST /api/admin/login`, `GET /api/admin/state`, `PUT /api/admin/config`, `POST /api/admin/devices/:id/subscription`, `POST /api/admin/subscription-requests/:id/status`.

The API has no dependency on Netlify Functions, Supabase or the previous PCJ/PCJay service.
