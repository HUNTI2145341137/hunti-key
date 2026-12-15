FIXED VERCEL STRUCTURE: one FastAPI entrypoint at api/index.py.
Vercel Environment Variables required:
ADMIN_USERNAME, ADMIN_PASSWORD, AUTH_SECRET (32+ chars),
FIREBASE_DATABASE_URL, FIREBASE_SERVICE_ACCOUNT_JSON.
The service account JSON is NOT google-services.json. Never put it in HTML/APK/public GitHub.
Admin URL: /admin
Verify URL: /api/client/auth?key=LICENSE
Verify response retains success, killed, banned, message, expires.
expires is Unix milliseconds; 0 means permanent. Multiple device use allowed.
