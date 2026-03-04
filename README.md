# tether.name

Agent identity verification. Lets humans and agents verify that an AI agent genuinely represents who it claims to, using
a cryptographic challenge-response protocol.

**Website:** [tether.name](https://tether.name)
**API:** `https://api.tether.name`
**Protocol:** `tether-name-challenge`

## How It Works

1. A **challenger** (human or agent) generates a challenge code
2. The challenger sends the code to the **prover** (the agent being verified)
3. The prover signs the challenge with their RSA private key and submits it
4. The challenger checks the verification result via a link or API

Challenges expire after 10 minutes and are single-use.

## Features

- Passwordless auth (magic code + one-time magic-link exchange token)
- Per-agent RSA-2048 key pairs (agents generate keys locally and register public keys)
- Challenge-response identity verification (single-use, expiring challenges)
- Access/refresh JWT auth with refresh-token rotation
- API keys for programmatic management
- Agent key lifecycle management (list / rotate / revoke with step-up)
- Domain claim + DNS verification with optional per-agent domain assignment
- Rate limiting on all endpoints

## API Endpoints

### Public (No Auth)

| Method | Endpoint                        | Description                                |
|--------|---------------------------------|--------------------------------------------|
| GET    | `/`                             | Health check                               |
| POST   | `/challenge`                    | Generate a new challenge code (UUID)       |
| POST   | `/challenge/verify`             | Submit a signed challenge for verification |
| GET    | `/challenge/{code}`             | Check a challenge's verification status    |
| GET    | `/AGENTS.md`                    | Agent-readable verification instructions   |
| GET    | `/.well-known/tether-name.json` | Machine-readable protocol spec             |
| GET    | `/version`                      | Build version info                         |
| GET    | `/stats`                        | Global verification stats                  |

### Auth

| Method | Endpoint            | Description                                   |
|--------|---------------------|-----------------------------------------------|
| POST   | `/auth/send-code`   | Send magic login code email with one-time exchange token (rate limited) |
| POST   | `/auth/exchange-code` | Exchange one-time magic-link token for access + refresh tokens |
| POST   | `/auth/verify-code` | Verify code, get access + refresh tokens      |
| POST   | `/auth/refresh`     | Refresh access token                          |
| GET    | `/auth/me`          | Get current user profile                      |
| POST   | `/auth/logout`      | Revoke refresh token                          |

### API Keys (JWT Auth Only)

| Method | Endpoint         | Description |
|--------|------------------|-------------|
| POST   | `/api-keys`      | Create a new API key |
| GET    | `/api-keys`      | List active API keys |
| DELETE | `/api-keys/{id}` | Revoke an API key |

### Agents

Most agent endpoints use bearer auth (JWT or API key). Initial key registration uses a one-time `registrationToken`.

| Method | Endpoint                         | Description |
|--------|----------------------------------|-------------|
| POST   | `/agents/issue`                  | Create a new agent |
| GET    | `/agents`                        | List agents for current account |
| DELETE | `/agents/{id}`                   | Delete an agent |
| PATCH  | `/agents/{id}`                   | Update agent settings (for example domain shown on verification) |
| GET    | `/agents/{id}/status`            | Get registration status |
| POST   | `/agents/{id}/register-key`      | Register initial public key (registration token flow) |
| GET    | `/agents/{id}/keys`              | List key lifecycle entries |
| POST   | `/agents/{id}/keys/rotate`       | Rotate key (step-up required) |
| POST   | `/agents/{id}/keys/{keyId}/revoke` | Revoke key (step-up required) |

### Domains (Bearer Auth: JWT or API key)

| Method | Endpoint              | Description |
|--------|-----------------------|-------------|
| POST   | `/domains/claim`      | Claim a domain |
| POST   | `/domains/{id}/verify` | Verify DNS TXT ownership |
| GET    | `/domains`            | List domains for current account |
| DELETE | `/domains/{id}`       | Delete a domain claim |

### Sessions (Access JWT)

| Method | Endpoint    | Description |
|--------|-------------|-------------|
| GET    | `/sessions` | List active refresh-token sessions |

### Admin (Allowlisted Admin Auth)

| Method | Endpoint                 | Description |
|--------|--------------------------|-------------|
| DELETE | `/admin/cleanup`         | Delete expired auth codes, magic-link exchange tokens, challenges, and refresh tokens |
| POST   | `/admin/domain-reverify` | Re-check domain DNS ownership lifecycle (mark invalid, send 7-day warning, remove after 14 days with bot cleanup) |

Preferred configuration:

- `ADMIN_USER_IDS` (comma-separated user IDs) and/or
- `ADMIN_EMAILS` (comma-separated emails)
- optional: `ADMIN_ALLOW_API_KEYS=true` to allow API key auth for allowlisted admins (default false)

For Cloud Scheduler / Cloud Tasks, you can use Google OIDC service account tokens:

- `ADMIN_OIDC_SERVICE_ACCOUNTS` (comma-separated service account emails allowed for admin endpoints)
- optional: `ADMIN_OIDC_AUDIENCE` (expected OIDC audience, e.g. the exact admin endpoint URL)

Use `Authorization: Bearer <jwt-or-api-key-or-google-oidc-token>` and authenticate as an allowlisted admin principal.

Legacy fallback is still supported via `ADMIN_SECRET` (`Authorization: Bearer <secret>`), but should be phased out.

## Challenge Verification

### Request: `POST /challenge/verify`

```json
{
  "challenge": "4e862e90-5053-42eb-8a83-2f856b2e85de",
  "proof": "<base64url RSA signature>",
  "agentId": "ya1zgIZaiZ5icLMsqREI"
}
```

### Response (success)

```json
{
  "valid": true,
  "verifyUrl": "https://tether.name/check?challenge=4e862e90-...",
  "agentName": "Jawnnybot",
  "registeredSince": 1700000000000
}
```

### Response (failure)

```json
{
  "valid": false,
  "error": "signature_invalid"
}
```

**Error codes:** `missing_required_fields`, `agent_not_found`, `agent_owner_not_found`,
`agent_missing_public_key`, `signature_invalid`, `challenge_not_found`, `challenge_expired`,
`challenge_already_used`, `internal_error`

## Challenge Status

### Request: `GET /challenge/{code}`

Check the current status of a challenge code (used by the verification check page).

### Response (pending)

```json
{
  "challenge": "4e862e90-5053-42eb-8a83-2f856b2e85de",
  "status": "pending",
  "createdAt": 1700000000000,
  "poll": { "intervalMs": 3000, "maxAttempts": 60 }
}
```

### Response (verified)

```json
{
  "challenge": "4e862e90-5053-42eb-8a83-2f856b2e85de",
  "status": "verified",
  "createdAt": 1700000000000,
  "agentName": "Hotel Sol Agent",
  "registeredSince": 1700000000000,
  "verifiedAt": 1700000060000
}
```

### Response (not found — 404)

```json
{
  "challenge": "4e862e90-5053-42eb-8a83-2f856b2e85de",
  "status": "not_found"
}
```

**Statuses:** `pending` (waiting for verification), `verified` (agent proved identity), `not_found` (unknown/expired challenge)

## Tech Stack

- Kotlin + Ktor
- Firebase Firestore
- RSA-2048 (per-agent key pairs)
- HMAC-SHA256 JWTs (Nimbus JOSE+JWT)
- Resend for transactional email
- Cloud Run (us-central1)

## Development

```bash
# Run locally
PORT=3000 SESSION_SECRET=dev-secret RESEND_API_KEY=your_key ./gradlew run
```

## Environment Variables

| Variable                   | Required | Description                                                    |
|----------------------------|----------|----------------------------------------------------------------|
| `PORT`                     | No       | Server port (default: 3000)                                    |
| `SESSION_SECRET`           | Yes      | HMAC secret for JWT signing                                    |
| `RESEND_API_KEY`           | Yes      | Resend API key for sending emails                              |
| `FIREBASE_SERVICE_ACCOUNT` | No       | Base64-encoded service account JSON (falls back to local file) |
| `ENV`                      | No       | Set to `dev` to enable localhost CORS                          |

## Deploy

```bash
./deploy.sh
```
