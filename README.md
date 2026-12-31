# Flex AppSec Guard

FinTech payment authorization, cross-tenant IDOR verification, HMAC-SHA256 settlement idempotency, and CI/CD PR security gate built for Flex (`getflex.com`).

## Features
- **Split-Bill BOLA/IDOR Probe (`POST /api/authz/probe`)**: Verifies server-side `owner_user_id` ownership assertions and admin RBAC boundaries across Flex Rent, Flex Auto, and PMS payout routes.
- **Settlement Webhook Guard (`POST /api/webhook/verify`)**: Validates HMAC-SHA256 signatures with `crypto.timingSafeEqual` and blocks duplicate Column N.A. / Lead Bank settlement replays.
- **CI/CD PR Gate (`POST /api/ci/fix`)**: Flags missing `requireOwner()` middleware in pull requests before merge.

## Run Locally
```bash
npm test
npm start
```
