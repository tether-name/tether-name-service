package name.tether.work

import com.google.api.core.ApiFuture
import com.google.api.core.ApiFutureCallback
import com.google.api.core.ApiFutures
import com.google.common.util.concurrent.MoreExecutors
import io.ktor.server.request.*
import io.ktor.server.routing.*
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Merges JSON body fields with query parameters into a single map.
 * Body fields take priority over query parameters.
 * Supports POST endpoints accepting either JSON body, query params, or both.
 */
suspend fun RoutingCall.receiveParams(): Map<String, String> {
    val params = mutableMapOf<String, String>()

    // Query parameters first (lower priority)
    request.queryParameters.names().forEach { name ->
        request.queryParameters[name]?.let { params[name] = it }
    }

    // JSON body overwrites (higher priority)
    try {
        val bodyText = receiveText()
        if (bodyText.isNotBlank()) {
            val json = Json.parseToJsonElement(bodyText).jsonObject
            json.forEach { (key, value) ->
                val str = when (value) {
                    is JsonPrimitive -> value.content
                    else -> value.toString()
                }
                params[key] = str
            }
        }
    } catch (_: Exception) {
        // No valid JSON body — that's fine, just use query params
    }

    return params
}

suspend fun <T> ApiFuture<T>.await(): T = suspendCancellableCoroutine { cont ->
    ApiFutures.addCallback(
        this,
        object : ApiFutureCallback<T> {
            override fun onSuccess(result: T) {
                cont.resume(result)
            }

            override fun onFailure(t: Throwable) {
                cont.resumeWithException(t)
            }
        },
        MoreExecutors.directExecutor()
    )
}