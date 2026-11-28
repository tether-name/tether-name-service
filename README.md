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
| `FIREBASE_SERVICE_ACCOUNT` | Yes in production | Raw or base64 service account JSON; local disk fallback for development |
| `ENV`                      | No       | Set to `dev` to enable localhost CORS                          |

## Deploy

```bash
./deploy.sh
```


### Private runtime credentials

Production builds receive the existing `ADMIN_SECRET`, `FIREBASE_SERVICE_ACCOUNT`,
`RESEND_API_KEY`, and `SESSION_SECRET` from GitHub Actions repository secrets. The
workflow builds a private fat JAR with `-PembedServerSecrets=true` and
`SERVER_SECRETS_FILE`, embedding exactly those four values in
`/tether-runtime-secrets.json`. Session-signing bytes are preserved exactly so
existing sessions remain valid. Nonblank environment variables override bundled
values for local development.

`GOOGLE_APPLICATION_CREDENTIALS` supplies deployment authentication as raw service
account JSON and is never included as an extra runtime value. The existing account
is reused; no keys are rotated. Local Firebase credentials may be read from
`src/main/resources/tether-name-firebase-adminsdk.json`, but that ignored file is
excluded from ordinary resources and JARs. Credential parse failures omit input
values and underlying parser errors.

Run **Deploy server** on `main`, or use `./deploy.sh`, to build and deploy with the
configured Actions secrets. Cloud Run secret bindings are cleared during deploy,
and deployment verifies that the two existing Scheduler authorization headers
match the Actions admin secret. Their schedules, targets, methods, and credentials
remain unchanged; Scheduler stores the token directly and does not call Secret Manager.

This repository is public. Production JARs and images contain extractable private
credentials and must stay in private Artifact Registry; never publish them as
GitHub release or Actions artifacts. PR checks use synthetic inputs only and do
not receive production secrets. Credentialed builds disable build/configuration
caches, use a temporary Docker builder, and remove generated private files.

After retirement of the old Secret Manager resources, older Cloud Run revisions
that reference them require restored secrets for rollback. For later key changes,
update the matching Actions secret and deploy again. If changing `ADMIN_SECRET`,
update both Scheduler headers to the matching bearer value before deploying; the
preflight check stops a mismatch. No rotation is required for this migration.

Local verification (synthetic credentials only):

```bash
python3 scripts/test-prepare-runtime-secrets.py
./gradlew test --no-configuration-cache
bash scripts/check-server-secret-packaging.sh
```
