package name.tether

import io.ktor.http.*
import io.ktor.serialization.kotlinx.json.*
import io.ktor.server.application.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.ktor.server.plugins.contentnegotiation.*
import io.ktor.server.plugins.cors.routing.*
import io.ktor.server.plugins.ratelimit.*
import io.ktor.server.plugins.statuspages.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import kotlinx.serialization.json.Json
import name.tether.network.*
import name.tether.util.NetworkUtils
import name.tether.work.Firebasis
import kotlin.time.Duration.Companion.minutes

enum class TetherRouteMode {
    FULL,
    CHALLENGE_VERIFY_ONLY,
    AUTH_ONLY,
    AGENT_DOMAIN_ONLY,
    API_KEY_ONLY,
}

data class TetherResponders(
    val challengeResponder: ChallengeResponder = ChallengeResponder(),
    val authSendCodeResponder: AuthSendCodeResponder = AuthSendCodeResponder(),
    val authExchangeCodeResponder: AuthExchangeCodeResponder = AuthExchangeCodeResponder(),
    val authVerifyCodeResponder: AuthVerifyCodeResponder = AuthVerifyCodeResponder(),
    val authRefreshResponder: AuthRefreshResponder = AuthRefreshResponder(),
    val authMeResponder: AuthMeResponder = AuthMeResponder(),
    val authLogoutResponder: AuthLogoutResponder = AuthLogoutResponder(),
    val sessionsResponder: SessionsResponder = SessionsResponder(),
    val apiKeyCreateResponder: ApiKeyCreateResponder = ApiKeyCreateResponder(),
    val apiKeyListResponder: ApiKeyListResponder = ApiKeyListResponder(),
    val apiKeyRevokeResponder: ApiKeyRevokeResponder = ApiKeyRevokeResponder(),
    val agentIssueResponder: AgentIssueResponder = AgentIssueResponder(),
    val agentsListResponder: AgentsListResponder = AgentsListResponder(),
    val agentDeleteResponder: AgentDeleteResponder = AgentDeleteResponder(),
    val agentUpdateResponder: AgentUpdateResponder = AgentUpdateResponder(),
    val agentStatusResponder: AgentStatusResponder = AgentStatusResponder(),
    val registerKeyResponder: RegisterKeyResponder = RegisterKeyResponder(),
    val agentKeysListResponder: AgentKeysListResponder = AgentKeysListResponder(),
    val agentKeyRotateResponder: AgentKeyRotateResponder = AgentKeyRotateResponder(),
    val agentKeyRevokeResponder: AgentKeyRevokeResponder = AgentKeyRevokeResponder(),
    val domainClaimResponder: DomainClaimResponder = DomainClaimResponder(),
    val domainsListResponder: DomainsListResponder = DomainsListResponder(),
    val domainDeleteResponder: DomainDeleteResponder = DomainDeleteResponder(),
    val domainVerifyResponder: DomainVerifyResponder = DomainVerifyResponder(),
)

data class TetherModuleConfig(
    val isDev: Boolean = System.getenv("ENV") == "dev",
    val routeMode: TetherRouteMode = TetherRouteMode.FULL,
    val responders: TetherResponders = TetherResponders(),
)

fun main() {
    Firebasis.initialize()

    val port = System.getenv("PORT")?.toIntOrNull() ?: 3000
    val isDev = System.getenv("ENV") == "dev"

    embeddedServer(Netty, port = port, host = "0.0.0.0") {
        tetherModule(TetherModuleConfig(isDev = isDev))
    }.start(wait = true)
}

fun Application.tetherModule(config: TetherModuleConfig = TetherModuleConfig()) {
    install(ContentNegotiation) {
        json(Json {
            ignoreUnknownKeys = true
            prettyPrint = true
            isLenient = true
        })
    }

    install(StatusPages) {
        exception<Throwable> { call, cause ->
            val stackSnippet = cause.stackTraceToString().lines().take(10).joinToString("\n")
            System.err.println("🔥 UNHANDLED: ${cause::class.simpleName}: ${cause.message}\n$stackSnippet")
            call.respond(HttpStatusCode.InternalServerError, "Internal server error")
        }
    }

    install(CORS) {
        allowHost("tether.name", schemes = listOf("https"))
        if (config.isDev) {
            allowHost("localhost:5173", schemes = listOf("http"))
        }
        allowCredentials = true
        allowHeader(HttpHeaders.ContentType)
        allowHeader(HttpHeaders.Authorization)
        allowHeader(AuthSessionCookie.SESSION_MODE_HEADER)
        allowMethod(HttpMethod.Post)
        allowMethod(HttpMethod.Get)
        allowMethod(HttpMethod.Delete)
        allowMethod(HttpMethod.Patch)
    }

    install(RateLimit) {
        register(RateLimitName("auth-send-code")) {
            rateLimiter(limit = 5, refillPeriod = 10.minutes)
            requestKey { call ->
                NetworkUtils.extractClientIp(call)
            }
        }
        register(RateLimitName("challenge")) {
            rateLimiter(limit = 20, refillPeriod = 1.minutes)
            requestKey { call ->
                NetworkUtils.extractClientIp(call)
            }
        }
        register(RateLimitName("challenge-verify")) {
            rateLimiter(limit = 30, refillPeriod = 1.minutes)
            requestKey { call ->
                NetworkUtils.extractClientIp(call)
            }
        }
        register(RateLimitName("challenge-status")) {
            rateLimiter(limit = 60, refillPeriod = 1.minutes)
            requestKey { call ->
                NetworkUtils.extractClientIp(call)
            }
        }
        register(RateLimitName("auth-verify-code")) {
            rateLimiter(limit = 5, refillPeriod = 10.minutes)
            requestKey { call ->
                NetworkUtils.extractClientIp(call)
            }
        }
        register(RateLimitName("auth-refresh")) {
            rateLimiter(limit = 10, refillPeriod = 1.minutes)
            requestKey { call ->
                NetworkUtils.extractClientIp(call)
            }
        }
        register(RateLimitName("api-key")) {
            rateLimiter(limit = 10, refillPeriod = 1.minutes)
            requestKey { call ->
                NetworkUtils.extractClientIp(call)
            }
        }
        register(RateLimitName("agents")) {
            rateLimiter(limit = 20, refillPeriod = 1.minutes)
            requestKey { call ->
                NetworkUtils.extractClientIp(call)
            }
        }
        register(RateLimitName("agent-status")) {
            rateLimiter(limit = 60, refillPeriod = 1.minutes)
            requestKey { call ->
                NetworkUtils.extractClientIp(call)
            }
        }
        register(RateLimitName("register-key")) {
            rateLimiter(limit = 5, refillPeriod = 10.minutes)
            requestKey { call ->
                NetworkUtils.extractClientIp(call)
            }
        }
        register(RateLimitName("key-rotate")) {
            rateLimiter(limit = 3, refillPeriod = 10.minutes)
            requestKey { call ->
                NetworkUtils.extractClientIp(call)
            }
        }
        register(RateLimitName("key-revoke")) {
            rateLimiter(limit = 3, refillPeriod = 10.minutes)
            requestKey { call ->
                NetworkUtils.extractClientIp(call)
            }
        }
        register(RateLimitName("domains")) {
            rateLimiter(limit = 10, refillPeriod = 1.minutes)
            requestKey { call ->
                NetworkUtils.extractClientIp(call)
            }
        }
        register(RateLimitName("domain-verify")) {
            rateLimiter(limit = 5, refillPeriod = 1.minutes)
            requestKey { call ->
                NetworkUtils.extractClientIp(call)
            }
        }
        register(RateLimitName("admin")) {
            rateLimiter(limit = 5, refillPeriod = 1.minutes)
            requestKey { call ->
                NetworkUtils.extractClientIp(call)
            }
        }
    }

    routing {
        get("/") {
            call.respond("OK")
        }

        when (config.routeMode) {
            TetherRouteMode.FULL -> registerFullRoutes(config.responders)
            TetherRouteMode.CHALLENGE_VERIFY_ONLY -> registerChallengeVerifyOnlyRoutes(config.responders.challengeResponder)
            TetherRouteMode.AUTH_ONLY -> registerAuthOnlyRoutes(config.responders)
            TetherRouteMode.AGENT_DOMAIN_ONLY -> registerAgentDomainOnlyRoutes(config.responders)
            TetherRouteMode.API_KEY_ONLY -> registerApiKeyOnlyRoutes(config.responders)
        }
    }
}

private fun Route.registerChallengeVerifyOnlyRoutes(challengeResponder: ChallengeResponder) {
    rateLimit(RateLimitName("challenge-verify")) {
        post("/challenge/verify") {
            challengeResponder.respond(call)
        }
    }
}

private fun Route.registerAuthOnlyRoutes(responders: TetherResponders) {
    registerAuthRoutes(responders)
}

private fun Route.registerAuthRoutes(responders: TetherResponders) {
    rateLimit(RateLimitName("auth-send-code")) {
        post("/auth/send-code") {
            responders.authSendCodeResponder.respond(call)
        }
    }

    rateLimit(RateLimitName("auth-verify-code")) {
        post("/auth/exchange-code") {
            responders.authExchangeCodeResponder.respond(call)
        }
    }

    rateLimit(RateLimitName("auth-verify-code")) {
        post("/auth/verify-code") {
            responders.authVerifyCodeResponder.respond(call)
        }
    }

    rateLimit(RateLimitName("auth-refresh")) {
        post("/auth/refresh") {
            responders.authRefreshResponder.respond(call)
        }
    }

    get("/auth/me") {
        responders.authMeResponder.respond(call)
    }

    post("/auth/logout") {
        responders.authLogoutResponder.respond(call)
    }

    get("/sessions") {
        responders.sessionsResponder.respond(call)
    }
}

private fun Route.registerApiKeyOnlyRoutes(responders: TetherResponders) {
    registerApiKeyRoutes(responders)
}

private fun Route.registerApiKeyRoutes(responders: TetherResponders) {
    // API Key management
    rateLimit(RateLimitName("api-key")) {
        post("/api-keys") {
            responders.apiKeyCreateResponder.respond(call)
        }
    }

    get("/api-keys") {
        responders.apiKeyListResponder.respond(call)
    }

    delete("/api-keys/{id}") {
        responders.apiKeyRevokeResponder.respond(call)
    }
}

private fun Route.registerAgentDomainOnlyRoutes(responders: TetherResponders) {
    registerAgentDomainRoutes(responders)
}

private fun Route.registerAgentDomainRoutes(responders: TetherResponders) {
    rateLimit(RateLimitName("agents")) {
        get("/agents") {
            responders.agentsListResponder.respond(call)
        }

        delete("/agents/{id}") {
            responders.agentDeleteResponder.respond(call)
        }

        patch("/agents/{id}") {
            responders.agentUpdateResponder.respond(call)
        }

        post("/agents/issue") {
            responders.agentIssueResponder.respond(call)
        }
    }

    rateLimit(RateLimitName("agent-status")) {
        get("/agents/{id}/status") {
            responders.agentStatusResponder.respond(call)
        }

        get("/agents/{id}/keys") {
            responders.agentKeysListResponder.respond(call)
        }
    }

    rateLimit(RateLimitName("register-key")) {
        post("/agents/{id}/register-key") {
            responders.registerKeyResponder.respond(call)
        }
    }

    rateLimit(RateLimitName("key-rotate")) {
        post("/agents/{id}/keys/rotate") {
            responders.agentKeyRotateResponder.respond(call)
        }
    }

    rateLimit(RateLimitName("key-revoke")) {
        post("/agents/{id}/keys/{keyId}/revoke") {
            responders.agentKeyRevokeResponder.respond(call)
        }
    }

    // Domain endpoints
    rateLimit(RateLimitName("domains")) {
        post("/domains/claim") {
            responders.domainClaimResponder.respond(call)
        }

        get("/domains") {
            responders.domainsListResponder.respond(call)
        }

        delete("/domains/{id}") {
            responders.domainDeleteResponder.respond(call)
        }
    }

    rateLimit(RateLimitName("domain-verify")) {
        post("/domains/{id}/verify") {
            responders.domainVerifyResponder.respond(call)
        }
    }
}

private fun Route.registerFullRoutes(responders: TetherResponders) {
    registerAuthRoutes(responders)
    registerApiKeyRoutes(responders)
    registerAgentDomainRoutes(responders)

    // Challenge endpoints — all rate-limited
    rateLimit(RateLimitName("challenge")) {
        post("/challenge") {
            responders.challengeResponder.respond(call)
        }
    }

    rateLimit(RateLimitName("challenge-verify")) {
        post("/challenge/verify") {
            responders.challengeResponder.respond(call)
        }
    }

    rateLimit(RateLimitName("challenge-status")) {
        get("/challenge/{code}") {
            ChallengeStatusResponder().respond(call)
        }
    }

    // AGENTS.md - Agent-readable instructions
    get("/AGENTS.md") {
        AgentsMdResponder().respond(call)
    }

    // Well-known endpoint
    get("/.well-known/tether-name.json") {
        WellKnownResponder().respond(call)
    }

    rateLimit(RateLimitName("challenge-status")) {
        get("/stats") {
            StatsResponder().respond(call)
        }
    }

    get("/version") {
        VersionResponder().respond(call)
    }

    rateLimit(RateLimitName("admin")) {
        delete("/admin/cleanup") {
            AdminCleanupResponder().respond(call)
        }

        post("/admin/domain-reverify") {
            AdminDomainReverifyResponder().respond(call)
        }
    }
}
