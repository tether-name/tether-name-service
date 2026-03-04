package name.tether.work

import com.google.auth.oauth2.GoogleCredentials
import com.google.cloud.firestore.FieldValue
import com.google.cloud.firestore.Firestore
import com.google.cloud.firestore.Query
import com.google.firebase.FirebaseApp
import com.google.firebase.FirebaseOptions
import com.google.firebase.cloud.FirestoreClient
import name.tether.model.AgentKey
import name.tether.model.ApiKey
import name.tether.model.RegisteredAgent
import name.tether.model.User
import name.tether.model.VerifiedDomain
import java.util.*

object Firebasis {

    private val credentials by lazy {
        val env = System.getenv("FIREBASE_SERVICE_ACCOUNT")?.trim()
        if (env != null) {
            // Try to decode as base64 first, fall back to raw JSON
            val json = try {
                String(Base64.getDecoder().decode(env))
            } catch (_: Exception) {
                env
            }
            GoogleCredentials.fromStream(json.byteInputStream())
        } else {
            val stream = Firebasis::class.java.classLoader.getResourceAsStream("tether-name-firebase-adminsdk.json")
                ?: error("No FIREBASE_SERVICE_ACCOUNT env var and no local service account file found")
            GoogleCredentials.fromStream(stream)
        }
    }

    private val firestore: Firestore by lazy { FirestoreClient.getFirestore() }

    private fun authCodeDocId(email: String, codeHash: String): String = "${email}_${codeHash}"

    private fun asLong(value: Any?): Long {
        return when (value) {
            is Number -> value.toLong()
            is String -> value.toLongOrNull() ?: 0L
            else -> 0L
        }
    }

    fun initialize() {
        println("🔥🔥🔥 Firebase is taking off...🚀🚀🚀")
        val options = FirebaseOptions.builder()
            .setCredentials(credentials)
            .build()

        FirebaseApp.initializeApp(options)
    }

    suspend fun createUser(user: User): String {
        val docRef = firestore.collection("users").document()
        val userWithId = user.copy(id = docRef.id)
        docRef.set(userWithId).await()
        return docRef.id
    }

    suspend fun getUserByEmail(email: String): User? {
        val query = firestore.collection("users").whereEqualTo("email", email).limit(1)
        val snapshot = query.get().await()
        return if (snapshot.isEmpty) null
        else snapshot.documents[0].toObject(User::class.java)
    }

    suspend fun getUserById(userId: String): User? {
        val doc = firestore.collection("users").document(userId).get().await()
        return if (doc.exists()) doc.toObject(User::class.java) else null
    }

    // Auth code functions for magic code flow
    // Codes are SHA-256 hashed before storage so they aren't readable if Firestore is compromised
    suspend fun storeAuthCode(code: String, email: String, expiresAt: Long) {
        val codeHash = CryptoService.hashApiKey(code)
        val authCodeData = mapOf(
            "email" to email,
            "codeHash" to codeHash,
            "expiresAt" to expiresAt,
            "createdAt" to System.currentTimeMillis()
        )
        firestore.collection("authCodes")
            .document(authCodeDocId(email, codeHash))
            .set(authCodeData)
            .await()
    }

    suspend fun getAuthCode(email: String, code: String): Map<String, Any>? {
        val codeHash = CryptoService.hashApiKey(code)
        val doc = firestore.collection("authCodes").document(authCodeDocId(email, codeHash)).get().await()
        return if (doc.exists()) {
            val data = doc.data
            val expiresAt = asLong(data?.get("expiresAt"))
            if (System.currentTimeMillis() > expiresAt) {
                // Code expired, delete only this specific code
                deleteAuthCode(email, code)
                null
            } else {
                data
            }
        } else null
    }

    suspend fun consumeAuthCode(email: String, code: String): Boolean {
        val codeHash = CryptoService.hashApiKey(code)
        return consumeAuthCodeByHash(email, codeHash)
    }

    suspend fun consumeAuthCodeByHash(email: String, codeHash: String): Boolean {
        val docRef = firestore.collection("authCodes").document(authCodeDocId(email, codeHash))
        return firestore.runTransaction<Boolean> { transaction ->
            val snapshot = transaction.get(docRef).get()
            if (!snapshot.exists()) return@runTransaction false

            val expiresAt = asLong(snapshot.get("expiresAt"))
            transaction.delete(docRef)
            if (System.currentTimeMillis() > expiresAt) return@runTransaction false
            true
        }.await()
    }

    suspend fun deleteAuthCode(email: String, code: String? = null) {
        if (code != null) {
            // Delete specific auth code using the document ID format (hashed)
            val codeHash = CryptoService.hashApiKey(code)
            firestore.collection("authCodes").document(authCodeDocId(email, codeHash)).delete().await()
        } else {
            // Delete all auth codes for this email by querying and deleting
            val query = firestore.collection("authCodes").whereEqualTo("email", email)
            val snapshot = query.get().await()
            snapshot.documents.forEach { doc ->
                doc.reference.delete().await()
            }
        }
    }

    suspend fun storeAuthCodeExchangeToken(token: String, email: String, code: String, expiresAt: Long) {
        val tokenHash = CryptoService.hashApiKey(token)
        val codeHash = CryptoService.hashApiKey(code)
        val data = mapOf(
            "email" to email,
            "codeHash" to codeHash,
            "expiresAt" to expiresAt,
            "createdAt" to System.currentTimeMillis(),
        )
        firestore.collection("authCodeExchangeTokens")
            .document(tokenHash)
            .set(data)
            .await()
    }

    suspend fun consumeAuthCodeExchangeToken(token: String): AuthCodeExchangeToken? {
        val tokenHash = CryptoService.hashApiKey(token)
        val tokenRef = firestore.collection("authCodeExchangeTokens").document(tokenHash)

        return firestore.runTransaction<AuthCodeExchangeToken?> { transaction ->
            val snapshot = transaction.get(tokenRef).get()
            if (!snapshot.exists()) return@runTransaction null

            val email = snapshot.getString("email") ?: ""
            val codeHash = snapshot.getString("codeHash") ?: ""
            val expiresAt = asLong(snapshot.get("expiresAt"))

            transaction.delete(tokenRef)

            if (email.isBlank() || codeHash.isBlank()) return@runTransaction null
            if (System.currentTimeMillis() > expiresAt) return@runTransaction null

            AuthCodeExchangeToken(
                email = email,
                codeHash = codeHash,
                expiresAt = expiresAt,
            )
        }.await()
    }

    suspend fun getLatestAuthCodeForEmail(email: String): Map<String, Any>? {
        val query = firestore.collection("authCodes")
            .whereEqualTo("email", email)
            .orderBy("createdAt", Query.Direction.DESCENDING)
            .limit(1)
        val snapshot = query.get().await()
        return if (snapshot.isEmpty) null else snapshot.documents[0].data
    }

    suspend fun storeAgent(agent: RegisteredAgent): String {
        val docRef = firestore.collection("agents").document()
        val agentWithId = agent.copy(id = docRef.id)
        docRef.set(agentWithId).await()
        return docRef.id
    }

    suspend fun storeAgentWithinLimit(agent: RegisteredAgent, maxAgentsPerAccount: Int): String {
        val agentsCollection = firestore.collection("agents")
        return firestore.runTransaction<String> { transaction ->
            val existing = transaction.get(
                agentsCollection.whereEqualTo("userId", agent.userId)
            ).get()

            if (existing.documents.size >= maxAgentsPerAccount) {
                throw AgentLimitExceededException()
            }

            val docRef = agentsCollection.document()
            val agentWithId = agent.copy(id = docRef.id)
            transaction.set(docRef, agentWithId)
            docRef.id
        }.await()
    }

    suspend fun getAgentById(agentId: String): RegisteredAgent? {
        val doc = firestore.collection("agents").document(agentId).get().await()
        return if (doc.exists()) doc.toObject(RegisteredAgent::class.java) else null
    }

    suspend fun getAgentsByUser(userId: String): List<RegisteredAgent> {
        val query = firestore.collection("agents").whereEqualTo("userId", userId)
        val snapshot = query.get().await()
        return snapshot.documents.mapNotNull { it.toObject(RegisteredAgent::class.java) }
    }

    suspend fun deleteAgent(agentId: String, userId: String): Boolean {
        val doc = firestore.collection("agents").document(agentId).get().await()
        if (!doc.exists() || doc.getString("userId") != userId) return false
        firestore.collection("agents").document(agentId).delete().await()
        return true
    }

    suspend fun updateAgentDomainId(agentId: String, userId: String, domainId: String): Boolean {
        val docRef = firestore.collection("agents").document(agentId)
        return firestore.runTransaction<Boolean> { transaction ->
            val snapshot = transaction.get(docRef).get()
            if (!snapshot.exists()) return@runTransaction false

            val ownerId = snapshot.getString("userId") ?: ""
            if (ownerId != userId) return@runTransaction false

            transaction.update(docRef, "domainId", domainId)
            true
        }.await()
    }

    suspend fun updateAgentPublicKey(agentId: String, publicKey: String) {
        firestore.collection("agents")
            .document(agentId)
            .update(
                mapOf(
                    "publicKey" to publicKey,
                    "registrationToken" to "",
                    "registrationTokenExpiry" to 0L
                )
            )
            .await()
    }

    /**
     * Atomically registers a public key on an agent, ensuring no key was set concurrently.
     * Returns true if the key was set, false if someone else beat us to it.
     * Also creates the first key lifecycle record in agentKeys.
     */
    suspend fun atomicRegisterKey(agentId: String, publicKey: String): Boolean {
        val agentRef = firestore.collection("agents").document(agentId)
        val keysCol = firestore.collection("agentKeys")
        val now = System.currentTimeMillis()

        return firestore.runTransaction<Boolean> { transaction ->
            val snapshot = transaction.get(agentRef).get()
            if (!snapshot.exists()) return@runTransaction false

            val existingKey = snapshot.getString("publicKey") ?: ""
            if (existingKey.isNotBlank()) return@runTransaction false

            val userId = snapshot.getString("userId") ?: return@runTransaction false

            val keyRef = keysCol.document()
            transaction.set(
                keyRef,
                mapOf(
                    "id" to keyRef.id,
                    "agentId" to agentId,
                    "userId" to userId,
                    "publicKey" to publicKey,
                    "status" to "active",
                    "createdAt" to now,
                    "activatedAt" to now,
                    "graceUntil" to 0L,
                    "revokedAt" to 0L,
                    "revokedReason" to ""
                )
            )

            transaction.update(
                agentRef,
                mapOf(
                    "publicKey" to publicKey,
                    "registrationToken" to "",
                    "registrationTokenExpiry" to 0L
                )
            )
            true
        }.await()
    }

    suspend fun getAgentKeys(agentId: String): List<AgentKey> {
        val query = firestore.collection("agentKeys")
            .whereEqualTo("agentId", agentId)
        val snapshot = query.get().await()
        return snapshot.documents
            .mapNotNull { it.toObject(AgentKey::class.java) }
            .sortedByDescending { it.createdAt }
    }

    suspend fun getVerifiablePublicKeysForAgent(
        agent: RegisteredAgent,
        nowMillis: Long = System.currentTimeMillis(),
    ): List<String> {
        val keys = getAgentKeys(agent.id)

        val fromLifecycle = keys
            .filter { key ->
                when (key.status) {
                    "active" -> true
                    "grace" -> key.graceUntil == 0L || nowMillis <= key.graceUntil
                    else -> false
                }
            }
            .map { it.publicKey }
            .filter { it.isNotBlank() }
            .distinct()

        return fromLifecycle
    }

    suspend fun rotateAgentKey(
        agentId: String,
        userId: String,
        newPublicKey: String,
        gracePeriodHours: Int,
        reason: String,
        nowMillis: Long,
    ): AgentDomainStore.RotateKeyResult? {
        val agentRef = firestore.collection("agents").document(agentId)
        val keysCol = firestore.collection("agentKeys")
        val graceUntil = nowMillis + (gracePeriodHours.toLong() * 60L * 60L * 1000L)

        return firestore.runTransaction<AgentDomainStore.RotateKeyResult?> { transaction ->
            val agentSnap = transaction.get(agentRef).get()
            if (!agentSnap.exists()) return@runTransaction null

            val ownerId = agentSnap.getString("userId") ?: return@runTransaction null
            if (ownerId != userId) return@runTransaction null

            val query = keysCol.whereEqualTo("agentId", agentId)
            val keySnap = transaction.get(query).get()

            val activeOrGrace = keySnap.documents.filter {
                val status = it.getString("status") ?: ""
                status == "active" || status == "grace"
            }

            val previousDoc = activeOrGrace
                .sortedByDescending { it.getLong("activatedAt") ?: 0L }
                .firstOrNull { (it.getString("status") ?: "") == "active" }
                ?: activeOrGrace.sortedByDescending { it.getLong("activatedAt") ?: 0L }.firstOrNull()

            val previousKeyId = previousDoc?.id
            if (previousDoc != null) {
                transaction.update(
                    previousDoc.reference,
                    mapOf(
                        "status" to "grace",
                        "graceUntil" to graceUntil,
                        "revokedReason" to if (reason.isBlank()) "rotated" else reason,
                    )
                )
            }

            val newRef = keysCol.document()
            transaction.set(
                newRef,
                mapOf(
                    "id" to newRef.id,
                    "agentId" to agentId,
                    "userId" to ownerId,
                    "publicKey" to newPublicKey,
                    "status" to "active",
                    "createdAt" to nowMillis,
                    "activatedAt" to nowMillis,
                    "graceUntil" to 0L,
                    "revokedAt" to 0L,
                    "revokedReason" to ""
                )
            )

            transaction.update(agentRef, "publicKey", newPublicKey)

            AgentDomainStore.RotateKeyResult(
                previousKeyId = previousKeyId,
                newKeyId = newRef.id,
                graceUntil = if (previousKeyId != null) graceUntil else 0L,
            )
        }.await()
    }

    suspend fun revokeAgentKey(
        agentId: String,
        userId: String,
        keyId: String,
        reason: String,
        nowMillis: Long,
    ): AgentDomainStore.RevokeKeyResult? {
        val agentRef = firestore.collection("agents").document(agentId)
        val keyRef = firestore.collection("agentKeys").document(keyId)
        val keysCol = firestore.collection("agentKeys")

        return firestore.runTransaction<AgentDomainStore.RevokeKeyResult?> { transaction ->
            val agentSnap = transaction.get(agentRef).get()
            if (!agentSnap.exists()) return@runTransaction null

            val ownerId = agentSnap.getString("userId") ?: return@runTransaction null
            if (ownerId != userId) return@runTransaction null

            val keySnap = transaction.get(keyRef).get()
            if (!keySnap.exists()) return@runTransaction null
            if (keySnap.getString("agentId") != agentId) return@runTransaction null

            val oldStatus = keySnap.getString("status") ?: ""
            if (oldStatus == "revoked") {
                return@runTransaction AgentDomainStore.RevokeKeyResult(revoked = true)
            }

            // Firestore transactions require all reads before writes.
            // Preload sibling key docs now, then apply updates.
            val remainingSnap = transaction.get(keysCol.whereEqualTo("agentId", agentId)).get()
            val activeDocs = remainingSnap.documents.filter {
                it.id != keyId && (it.getString("status") ?: "") == "active"
            }

            transaction.update(
                keyRef,
                mapOf(
                    "status" to "revoked",
                    "revokedAt" to nowMillis,
                    "graceUntil" to 0L,
                    "revokedReason" to if (reason.isBlank()) "manual_revoke" else reason,
                )
            )

            if (activeDocs.isNotEmpty()) {
                val active = activeDocs.maxByOrNull { it.getLong("activatedAt") ?: 0L }
                val activeKey = active?.getString("publicKey") ?: ""
                if (activeKey.isNotBlank()) {
                    transaction.update(agentRef, "publicKey", activeKey)
                }
                return@runTransaction AgentDomainStore.RevokeKeyResult(revoked = true)
            }

            // Promote a valid grace key if no active key remains.
            val graceDoc = remainingSnap.documents
                .filter { it.id != keyId && (it.getString("status") ?: "") == "grace" }
                .filter {
                    val graceUntil = it.getLong("graceUntil") ?: 0L
                    graceUntil == 0L || nowMillis <= graceUntil
                }
                .maxByOrNull { it.getLong("activatedAt") ?: 0L }

            if (graceDoc != null) {
                transaction.update(
                    graceDoc.reference,
                    mapOf(
                        "status" to "active",
                        "graceUntil" to 0L,
                    )
                )
                val promotedKey = graceDoc.getString("publicKey") ?: ""
                if (promotedKey.isNotBlank()) {
                    transaction.update(agentRef, "publicKey", promotedKey)
                }
                return@runTransaction AgentDomainStore.RevokeKeyResult(
                    revoked = true,
                    promotedKeyId = graceDoc.id,
                )
            }

            // No remaining usable keys.
            transaction.update(agentRef, "publicKey", "")
            AgentDomainStore.RevokeKeyResult(revoked = true)
        }.await()
    }

    suspend fun updateAgentLastVerified(agentId: String) {
        firestore.collection("agents")
            .document(agentId)
            .update("lastVerifiedAt", System.currentTimeMillis())
            .await()
    }

    // Challenge functions
    suspend fun createChallenge(code: String, expiresAt: Long) {
        val challengeData = mapOf(
            "code" to code,
            "expiresAt" to expiresAt,
            "createdAt" to System.currentTimeMillis()
        )
        firestore.collection("challenges")
            .document(code)
            .set(challengeData)
            .await()
    }

    suspend fun getChallenge(code: String): Map<String, Any>? {
        val doc = firestore.collection("challenges").document(code).get().await()
        return if (doc.exists()) {
            val data = doc.data
            val expiresAt = data?.get("expiresAt") as? Long ?: 0
            if (System.currentTimeMillis() > expiresAt) {
                // Challenge expired, delete it
                deleteChallenge(code)
                null
            } else {
                data
            }
        } else null
    }

    suspend fun deleteChallenge(code: String) {
        firestore.collection("challenges").document(code).delete().await()
    }

    enum class ChallengeClaimResult {
        SUCCESS, NOT_FOUND, EXPIRED, ALREADY_USED
    }

    data class ChallengeClaimOutcome(
        val result: ChallengeClaimResult,
        val data: Map<String, Any>? = null
    )

    /**
     * Atomically verifies a challenge using a Firestore transaction.
     * Returns an outcome indicating success with data, or a specific failure reason.
     * The transaction ensures only one concurrent request can claim a challenge.
     */
    suspend fun atomicVerifyChallenge(
        code: String,
        updateData: Map<String, Any?>
    ): ChallengeClaimOutcome {
        val docRef = firestore.collection("challenges").document(code)
        return firestore.runTransaction<ChallengeClaimOutcome> { transaction ->
            val snapshot = transaction.get(docRef).get()
            if (!snapshot.exists()) return@runTransaction ChallengeClaimOutcome(ChallengeClaimResult.NOT_FOUND)

            val data = snapshot.data ?: return@runTransaction ChallengeClaimOutcome(ChallengeClaimResult.NOT_FOUND)

            // Check expiry
            val expiresAt = data["expiresAt"] as? Long ?: 0
            if (System.currentTimeMillis() > expiresAt) return@runTransaction ChallengeClaimOutcome(ChallengeClaimResult.EXPIRED)

            // Check if already consumed by any flow (verification, step-up, etc).
            val existingStatus = data["status"] as? String
            if (!existingStatus.isNullOrBlank() && existingStatus != "pending") {
                return@runTransaction ChallengeClaimOutcome(ChallengeClaimResult.ALREADY_USED)
            }

            // Atomically update
            transaction.update(docRef, updateData)
            ChallengeClaimOutcome(ChallengeClaimResult.SUCCESS, data)
        }.await()
    }

    suspend fun getChallengeStatus(code: String): Map<String, Any?>? {
        val doc = firestore.collection("challenges").document(code).get().await()
        return if (doc.exists()) doc.data else null
    }

    suspend fun consumeChallengeForStepUp(
        challenge: String,
        agentId: String,
        userId: String,
        nowMillis: Long,
    ): Boolean {
        val docRef = firestore.collection("challenges").document(challenge)
        return firestore.runTransaction<Boolean> { transaction ->
            val snapshot = transaction.get(docRef).get()
            if (!snapshot.exists()) return@runTransaction false

            val data = snapshot.data ?: return@runTransaction false
            val expiresAt = data["expiresAt"] as? Long ?: 0
            if (nowMillis > expiresAt) return@runTransaction false

            val status = data["status"] as? String
            if (!status.isNullOrBlank() && status != "pending") return@runTransaction false

            transaction.update(
                docRef,
                mapOf(
                    "status" to "consumed",
                    "consumedAt" to nowMillis,
                    "consumedFor" to "key_step_up",
                    "agentId" to agentId,
                    "userId" to userId,
                )
            )
            true
        }.await()
    }

    suspend fun recordAgentKeyEvent(
        agentId: String,
        userId: String,
        eventType: String,
        keyId: String,
        actor: String,
        reason: String,
        metadata: Map<String, Any?> = emptyMap(),
    ) {
        val eventRef = firestore.collection("agentKeyEvents").document()
        val cleanMetadata = metadata.filterValues { it != null }

        val event = mutableMapOf<String, Any>(
            "id" to eventRef.id,
            "agentId" to agentId,
            "userId" to userId,
            "eventType" to eventType,
            "keyId" to keyId,
            "actor" to actor,
            "reason" to reason,
            "createdAt" to System.currentTimeMillis(),
        )

        if (cleanMetadata.isNotEmpty()) {
            event["metadata"] = cleanMetadata
        }

        eventRef.set(event).await()
    }

    suspend fun incrementStat(field: String) {
        val updates = mapOf(field to FieldValue.increment(1.toLong()))
        firestore.collection("meta").document("stats")
            .update(updates)
            .await()
    }

    suspend fun getStats(): Map<String, Long> {
        val doc = firestore.collection("meta").document("stats").get().await()
        return if (doc.exists()) {
            mapOf(
                "totalVerifications" to (doc.getLong("totalVerifications") ?: 0L),
                "totalAgentsRegistered" to (doc.getLong("totalAgentsRegistered") ?: 0L),
                "totalDomainsVerified" to (doc.getLong("totalDomainsVerified") ?: 0L)
            )
        } else {
            mapOf(
                "totalVerifications" to 0L,
                "totalAgentsRegistered" to 0L,
                "totalDomainsVerified" to 0L
            )
        }
    }

    suspend fun storeRefreshToken(
        userId: String,
        tokenId: String,
        expiresAt: Long,
        userAgent: String? = null,
        ipAddress: String? = null
    ) {
        val now = System.currentTimeMillis()
        val data = mutableMapOf<String, Any>(
            "userId" to userId,
            "tokenId" to tokenId,
            "expiresAt" to expiresAt,
            "createdAt" to now,
            "lastUsedAt" to now
        )
        userAgent?.let { data["userAgent"] = it }
        ipAddress?.let { data["ipAddress"] = it }
        firestore.collection("refreshTokens")
            .document(tokenId)
            .set(data)
            .await()
    }

    suspend fun getActiveSessionsByUser(userId: String): List<Map<String, Any>> {
        val query = firestore.collection("refreshTokens").whereEqualTo("userId", userId)
        val snapshot = query.get().await()
        val now = System.currentTimeMillis()
        return snapshot.documents
            .mapNotNull { it.data }
            .filter { (it["expiresAt"] as? Long ?: 0) > now }
    }

    suspend fun getRefreshToken(tokenId: String): Map<String, Any>? {
        val doc = firestore.collection("refreshTokens").document(tokenId).get().await()
        return if (doc.exists()) doc.data else null
    }

    suspend fun deleteRefreshToken(tokenId: String) {
        firestore.collection("refreshTokens").document(tokenId).delete().await()
    }

    // API Key functions
    suspend fun storeApiKey(apiKey: ApiKey): String {
        val docRef = firestore.collection("apiKeys").document()
        val apiKeyWithId = apiKey.copy(id = docRef.id)
        docRef.set(apiKeyWithId).await()
        return docRef.id
    }

    suspend fun storeApiKeyWithinLimit(apiKey: ApiKey, maxActiveKeysPerAccount: Int): String {
        val apiKeysCollection = firestore.collection("apiKeys")
        return firestore.runTransaction<String> { transaction ->
            val existing = transaction.get(
                apiKeysCollection
                    .whereEqualTo("userId", apiKey.userId)
                    .whereEqualTo("revoked", false)
            ).get()

            if (existing.documents.size >= maxActiveKeysPerAccount) {
                throw ApiKeyLimitExceededException()
            }

            val docRef = apiKeysCollection.document()
            val apiKeyWithId = apiKey.copy(id = docRef.id)
            transaction.set(docRef, apiKeyWithId)
            docRef.id
        }.await()
    }

    suspend fun getApiKeysByUser(userId: String): List<ApiKey> {
        val query = firestore.collection("apiKeys")
            .whereEqualTo("userId", userId)
            .whereEqualTo("revoked", false)
        val snapshot = query.get().await()
        return snapshot.documents.mapNotNull { it.toObject(ApiKey::class.java) }
    }

    suspend fun getApiKeyByHash(keyHash: String): ApiKey? {
        val query = firestore.collection("apiKeys")
            .whereEqualTo("keyHash", keyHash)
            .limit(1)
        val snapshot = query.get().await()
        return if (snapshot.isEmpty) null
        else snapshot.documents[0].toObject(ApiKey::class.java)
    }

    suspend fun revokeApiKey(keyId: String, userId: String): Boolean {
        val doc = firestore.collection("apiKeys").document(keyId).get().await()
        if (!doc.exists() || doc.getString("userId") != userId) return false
        firestore.collection("apiKeys").document(keyId)
            .update("revoked", true)
            .await()
        return true
    }

    suspend fun updateApiKeyLastUsed(keyId: String) {
        firestore.collection("apiKeys").document(keyId)
            .update("lastUsedAt", System.currentTimeMillis())
            .await()
    }

    // Domain functions
    suspend fun storeDomain(domain: VerifiedDomain): String {
        val docRef = firestore.collection("domains").document()
        val domainWithId = domain.copy(id = docRef.id)
        docRef.set(domainWithId).await()
        return docRef.id
    }

    suspend fun getDomainById(domainId: String): VerifiedDomain? {
        val doc = firestore.collection("domains").document(domainId).get().await()
        return if (doc.exists()) doc.toObject(VerifiedDomain::class.java) else null
    }

    suspend fun getDomainsByUser(userId: String): List<VerifiedDomain> {
        val query = firestore.collection("domains").whereEqualTo("userId", userId)
        val snapshot = query.get().await()
        return snapshot.documents.mapNotNull { it.toObject(VerifiedDomain::class.java) }
    }

    suspend fun getDomainByName(domain: String): VerifiedDomain? {
        val query = firestore.collection("domains")
            .whereEqualTo("domain", domain)
            .limit(1)
        val snapshot = query.get().await()
        return if (snapshot.isEmpty) null
        else snapshot.documents[0].toObject(VerifiedDomain::class.java)
    }

    suspend fun getVerifiedDomainByUser(userId: String): VerifiedDomain? {
        val query = firestore.collection("domains")
            .whereEqualTo("userId", userId)
            .whereEqualTo("verified", true)
            .limit(1)
        val snapshot = query.get().await()
        return if (snapshot.isEmpty) null
        else snapshot.documents[0].toObject(VerifiedDomain::class.java)
    }

    suspend fun updateDomainVerified(domainId: String, verified: Boolean) {
        val now = System.currentTimeMillis()
        val updates = mutableMapOf<String, Any>(
            "verified" to verified,
            "lastCheckedAt" to now
        )
        if (verified) {
            updates["verifiedAt"] = now
        }
        firestore.collection("domains")
            .document(domainId)
            .update(updates)
            .await()
    }

    /**
     * Reverification lifecycle helper: mark domain currently valid and clear invalid-tracking fields.
     */
    suspend fun markDomainValid(domainId: String) {
        val now = System.currentTimeMillis()
        firestore.collection("domains")
            .document(domainId)
            .update(
                mapOf(
                    "verified" to true,
                    "verifiedAt" to now,
                    "lastCheckedAt" to now,
                    "invalidSince" to 0L,
                    "warningSentAt" to 0L,
                )
            )
            .await()
    }

    /**
     * Reverification lifecycle helper: mark domain invalid while preserving first-seen invalid time.
     */
    suspend fun markDomainInvalid(domainId: String, invalidSince: Long, warningSentAt: Long) {
        val now = System.currentTimeMillis()
        firestore.collection("domains")
            .document(domainId)
            .update(
                mapOf(
                    "verified" to false,
                    "lastCheckedAt" to now,
                    "invalidSince" to invalidSince,
                    "warningSentAt" to warningSentAt,
                )
            )
            .await()
    }

    suspend fun getAllVerifiedDomains(): List<VerifiedDomain> {
        val query = firestore.collection("domains").whereEqualTo("verified", true)
        val snapshot = query.get().await()
        return snapshot.documents.mapNotNull { it.toObject(VerifiedDomain::class.java) }
    }

    suspend fun getAllDomains(): List<VerifiedDomain> {
        val snapshot = firestore.collection("domains").get().await()
        return snapshot.documents.mapNotNull { it.toObject(VerifiedDomain::class.java) }
    }

    /**
     * Atomically claims a domain if no one else has claimed it.
     * Uses a deterministic document ID based on the domain name to prevent duplicates.
     * If already claimed by the same user, returns the existing domain ID.
     */
    suspend fun atomicClaimDomain(domain: VerifiedDomain): Pair<String, Boolean> {
        return atomicClaimDomain(domain, Int.MAX_VALUE)
    }

    /**
     * Atomically claims a domain and enforces a per-account domain limit in the same transaction.
     */
    suspend fun atomicClaimDomain(domain: VerifiedDomain, maxDomainsPerAccount: Int): Pair<String, Boolean> {
        // Use a deterministic document ID based on the domain name
        val docId = domain.domain.replace(".", "_")
        val docRef = firestore.collection("domains").document(docId)
        val domainsCollection = firestore.collection("domains")

        return firestore.runTransaction<Pair<String, Boolean>> { transaction ->
            val snapshot = transaction.get(docRef).get()

            if (snapshot.exists()) {
                val existingUserId = snapshot.getString("userId") ?: ""
                if (existingUserId == domain.userId) {
                    // Already claimed by this user
                    return@runTransaction Pair(docId, false) // false = not newly created
                } else {
                    throw DomainAlreadyClaimedException()
                }
            }

            val userDomains = transaction.get(
                domainsCollection.whereEqualTo("userId", domain.userId)
            ).get()
            if (userDomains.documents.size >= maxDomainsPerAccount) {
                throw DomainLimitExceededException()
            }

            // Create new domain claim
            val domainWithId = domain.copy(id = docId)
            transaction.set(docRef, domainWithId)
            Pair(docId, true) // true = newly created
        }.await()
    }

    class DomainAlreadyClaimedException : Exception("Domain already claimed by another account")
    class DomainLimitExceededException : Exception("Domain limit exceeded")
    class AgentLimitExceededException : Exception("Agent limit exceeded")
    class ApiKeyLimitExceededException : Exception("API key limit exceeded")

    suspend fun deleteDomain(domainId: String, userId: String): Boolean {
        val doc = firestore.collection("domains").document(domainId).get().await()
        if (!doc.exists() || doc.getString("userId") != userId) return false
        firestore.collection("domains").document(domainId).delete().await()
        return true
    }

    /** Delete expired auth codes, challenges, and refresh tokens. Returns count of deleted documents. */
    suspend fun cleanupExpired(): Map<String, Int> {
        val now = System.currentTimeMillis()
        var authCodesDeleted = 0
        var authCodeExchangeTokensDeleted = 0
        var challengesDeleted = 0
        var refreshTokensDeleted = 0

        // Clean up expired auth codes
        val authCodes = firestore.collection("authCodes")
            .whereLessThan("expiresAt", now)
            .get().await()
        for (doc in authCodes.documents) {
            doc.reference.delete().await()
            authCodesDeleted++
        }

        // Clean up expired auth code exchange tokens
        val exchangeTokens = firestore.collection("authCodeExchangeTokens")
            .whereLessThan("expiresAt", now)
            .get().await()
        for (doc in exchangeTokens.documents) {
            doc.reference.delete().await()
            authCodeExchangeTokensDeleted++
        }

        // Clean up expired challenges
        val challenges = firestore.collection("challenges")
            .whereLessThan("expiresAt", now)
            .get().await()
        for (doc in challenges.documents) {
            doc.reference.delete().await()
            challengesDeleted++
        }

        // Clean up expired refresh tokens
        val refreshTokens = firestore.collection("refreshTokens")
            .whereLessThan("expiresAt", now)
            .get().await()
        for (doc in refreshTokens.documents) {
            doc.reference.delete().await()
            refreshTokensDeleted++
        }

        return mapOf(
            "authCodesDeleted" to authCodesDeleted,
            "authCodeExchangeTokensDeleted" to authCodeExchangeTokensDeleted,
            "challengesDeleted" to challengesDeleted,
            "refreshTokensDeleted" to refreshTokensDeleted
        )
    }
}
