# CyberShield AI — public website starter

A responsive black/red cybersecurity website with account registration/sign-in, private per-user scan history, username-pattern checks, URL-pattern checks, and PDF reports.

## Important accuracy and privacy notes
- Instagram/Facebook do not provide unrestricted public access to arbitrary account internals by username. The account module is a **username-pattern heuristic**, not a real account authenticity check. It does not scrape profiles, access private data, or claim to verify identity.
- The website module checks URL structure and hostname resolution. It does not crawl a site, certify safety, or query a third-party threat-intelligence database.
- Risk scores are indicators, not proof. A low score does not mean a site/account is safe.
- User scan history is scoped to the signed-in user. Never add a public endpoint that lists every user's scans.
- This is a deployment-ready **starter**, not a completed independent security audit. Before real public launch, have an experienced adult/developer review it and complete the hardening checklist below.

## Run locally (Windows)
1. Install Python 3.11 or 3.12.
2. Extract this ZIP; open a terminal in the extracted folder.
3. Create a virtual environment (optional but recommended):
   `py -m venv .venv`
   `.venv\Scripts\activate`
4. Install dependencies:
   `py -m pip install -r requirements.txt`
5. Copy `.env.example` to `.env`, set a unique long `APP_SECRET`, and load environment variables in your terminal (or use a dotenv runner).
6. Start:
   `py -m uvicorn api_server:app --host 127.0.0.1 --port 8000`
7. Open `http://127.0.0.1:8000`.

For a quick local run without a .env loader, set `APP_SECRET` in your terminal before starting. PowerShell:
`$env:APP_SECRET = "your-long-random-secret-here"`

## Deployment
- Deploy this folder as a Docker web service. `render.yaml` is a starting blueprint; choose a paid persistent PostgreSQL plan appropriate to expected usage.
- Set a strong random `APP_SECRET` as a secret environment variable. Do not use the local fallback in production.
- Set `DATABASE_URL` to managed PostgreSQL. Keep database credentials private.
- Serve the site and API from the same HTTPS origin. If split across domains, set `ALLOWED_ORIGINS` to the exact frontend origin(s), never `*` with credentials.
- Configure custom domain and HTTPS in the hosting provider.
- A parent/guardian should help with hosting/domain accounts, billing and public launch because account providers may require an adult.
- After deployment, test registration, sign-in, scans, report downloads, and that one user cannot view another user's reports.

## Before public launch (required hardening)
1. Replace the in-memory rate limiter with a Redis-backed limiter; current rate limits reset on restart and are per process.
2. Add email verification, password reset, account deletion, session revocation, and a documented privacy policy/terms.
3. Add CSRF protection if switching to cookie-based authentication; review token storage and XSS protections. Current bearer token is stored in browser localStorage, so a successful same-origin script injection could expose it.
4. Add CAPTCHA/abuse controls, request logging with sensitive data redacted, monitoring, backups, and database migration tooling.
5. Add security headers (CSP, HSTS, X-Content-Type-Options, frame restrictions), dependency scanning and independent penetration testing.
6. Review URL validation against DNS rebinding and special IP ranges; the current check is a basic SSRF guard, not a complete guarantee.
7. Add account lockout / recovery processes and age-appropriate privacy compliance for the regions where you operate.
8. Review data retention and deletion; tell users what is stored and for how long.

## Main API
- `POST /api/auth/register`
- `POST /api/auth/login`
- `GET /api/me`
- `POST /api/scan/account`
- `POST /api/scan/website`
- `GET /api/history` (authenticated; own records only)
- `GET /api/report/{scan_id}` (authenticated; own report only)
- `GET /api/health`

## Configuration
See `.env.example`. API keys are not needed for this starter. If reputation providers are integrated later, keep all keys on the server and document provider coverage/limitations.


## Profile photo review (important limitation)
The profile-photo module accepts JPG, PNG and WEBP uploads up to 5 MB. It checks basic image validity, dimensions and readable metadata for a few known AI-tool signatures. It is **not an AI-image detector** and cannot reliably classify an image as AI-generated or human-created. Metadata is often removed by social platforms and can be edited. For real AI-image classification, connect a validated model/API and test it against a representative labelled dataset. Upload only images you are allowed to use. Uploaded bytes are processed in memory and are not saved as image files.
