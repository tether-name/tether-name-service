# TESTING.md

This service uses a layered test strategy focused on trust-critical behavior.

## Run tests

```bash
./gradlew test
./gradlew clean test --no-daemon
```

## Test layout

- `src/test/kotlin/name/tether/util/*`
  - Pure utility validation and parsing tests.
- `src/test/kotlin/name/tether/work/*`
  - Crypto/auth helper unit tests.
- `src/test/kotlin/name/tether/network/*`
  - Route-level and flow-level tests.

## Integration route modes

`Application.tetherModule(...)` supports isolated test route modes:

- `CHALLENGE_VERIFY_ONLY`
- `AUTH_ONLY`
- `API_KEY_ONLY`
- `AGENT_DOMAIN_ONLY`
- `FULL` (production wiring)

These let tests run without external Firestore/DNS dependencies.

## Shared testkit

Reusable fixtures live in `src/test/kotlin/name/tether/testkit`:

- `TestJson.kt` — shared JSON parser
- `TestAuth.kt` — standard auth lambdas
- `TestModuleConfig.kt` — concise test module config builder
- `InMemoryChallengeStore.kt` — challenge lifecycle fake
- `AuthIntegrationFixture.kt` — in-memory auth/session store + email fake
- `ApiKeyIntegrationFixture.kt` — in-memory API key store + key secret fake
- `AgentDomainIntegrationFixture.kt` — in-memory agent/domain store + DNS verifier fake

## Current trust-focused coverage

- Challenge verification lifecycle and anti-replay behavior
- Signature validation path (including real RSA signature flow)
- Auth send/verify/refresh/logout/session endpoints
- API key create/list/revoke + account limit guard
- Agent issue/list/status/delete + public key registration
- Domain claim/verify/list/delete + ownership conflict handling

## Adding new tests

When adding a new endpoint test:

1. Prefer route-level `testApplication` tests.
2. Use existing `testkit` fixtures first; extend them instead of duplicating fakes.
3. Keep one behavioral concern per test file/class (e.g., lifecycle, limits, conflicts).
4. Validate both HTTP status and response contract fields.
5. Ensure tests are deterministic (inject time/random/auth where needed).
