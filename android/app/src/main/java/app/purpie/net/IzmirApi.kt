package app.purpie.net

import app.purpie.crypto.CryptoException
import app.purpie.crypto.DeviceKeys
import app.purpie.crypto.IzmirCrypto
import app.purpie.crypto.Keyring
import app.purpie.crypto.PostQuantum
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.long
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/** Whether this app and an Izmir can talk, from its /v1/health. */
enum class Compat(val notice: String?) {
    OK(null), // fine
    DEPRECATED("This Izmir will stop supporting this app soon. Update Purpie."), // works for now
    APP_OUTDATED("This app is too old for this Izmir. Update Purpie."), // cannot talk
    SERVER_OUTDATED("This Izmir is too old for this app. Update Izmir on the Hermes machine: " +
        "hermes plugins update izmir, then hermes gateway restart."); // cannot talk

    /** True when the app and Izmir cannot talk at all. */
    val blocking: Boolean get() = this == APP_OUTDATED || this == SERVER_OUTDATED

    companion object {
        /** Compare this app's protocol with what an Izmir serves. */
        fun of(range: ProtocolRange, app: Int = IzmirApi.PROTOCOL): Compat = when {
            app > range.max -> SERVER_OUTDATED
            app < range.min -> APP_OUTDATED
            app in range.deprecated -> DEPRECATED
            else -> OK
        }
    }
}

/** Trusts only the certificate whose SHA-256 (of its DER bytes) is [pin]. */
class PinnedTrust(private val pin: ByteArray) : javax.net.ssl.X509TrustManager {
    /** Check the server's certificate against the pin. */
    override fun checkServerTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {
        val leaf = chain.firstOrNull() ?: throw java.security.cert.CertificateException("No certificate.")
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(leaf.encoded)
        if (!java.security.MessageDigest.isEqual(digest, pin)) {
            throw java.security.cert.CertificateException("This is not the Izmir you paired with (certificate differs).")
        }
    }

    /** Apps never present client certificates. */
    override fun checkClientTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) =
        throw java.security.cert.CertificateException("Not used.")

    /** No certificate authorities. */
    override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = emptyArray()
}

/** Non-2xx answer from an Izmir server; [message] is the server's explanation when it gave one. */
class ApiException(
    val code: Int, // HTTP status
    message: String,
    val error: String? = null, // Izmir's error code, e.g. "unauthorized", "replayed"
    val device: String? = null, // the device id a "revoked" refusal names
) : IOException(message)

/** Result of a health check. */
data class HealthResult(
    val ms: Long, // round trip in milliseconds
    val compat: Compat, // whether this app and that Izmir can talk
    val postQuantum: Boolean = false, // this Izmir pairs capable phones in post-quantum mode
)

/** Result of pairing: this phone's id and its keys. */
class PairResult(
    val deviceId: String, // this phone's id on the server
    val keyring: Keyring, // device keys, Izmir's key and the KEKs
)

/**
 * Client for one paired Hermes (all its profiles). Every call after pairing is signed with this phone's signing key
 * (in the Android Keystore), and every answer must carry Izmir's signature for that call, made with the pairing
 * key from the QR (otherwise it is treated as a network error).
 *
 * Encryption happens here: message bodies, titles and files leave sealed and arrive opened, so the rest of the
 * app sees plain [MessageOut.body] and [ConversationOut.title]. [onKeysChanged] runs after new KEKs arrived.
 */
class IzmirApi(
    private val baseUrl: String, // server base URL, no trailing slash
    private val keyring: Keyring? = null, // this phone's keys; null before pairing (calls are then unsigned)
    private val onKeysChanged: () -> Unit = {}, // persist the keyring after a rotation
    private val http: OkHttpClient = shared, // HTTP client (tests pass their own)
    private val tokenKey: ByteArray? = null, // before pairing, when Izmir has a passphrase: makes each call's token
) {
    @Volatile
    var notifications = false // this Hermes has notifications through ntfy on (from the last profile list)
        private set

    companion object {
        /** The Izmir protocol this app speaks (sent on every call as X-Izmir-Protocol). */
        const val PROTOCOL = 1

        /** This app's id in Izmir's fixed list of clients: it selects the ntfy notification's title, text and tap link. */
        const val CLIENT_ID = "purpie"

        /** Lenient JSON shared by the client and payload parsing. */
        val json = Json { ignoreUnknownKeys = true; explicitNulls = false; encodeDefaults = true }

        private val jsonType = "application/json".toMediaType() // request content type
        private val unsigned = setOf("/v1/pair") // the only call a paired app never signs (health is signed too)
        private val clockOffsets = ConcurrentHashMap<String, Long>() // base URL → Izmir's clock minus the phone's (s)

        /** Base client; read timeout above the 25 s long-poll. Servers get a copy made by [client]. */
        val shared: OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS).readTimeout(40, TimeUnit.SECONDS).build()

        /**
         * A client that trusts exactly one certificate: the one whose SHA-256 is [pin] (from the pairing QR).
         * Izmir's certificate is self-signed, so no certificate authority and no host name are checked.
         */
        fun pinned(pin: ByteArray, readTimeoutSeconds: Long = 40): OkHttpClient {
            val trust = PinnedTrust(pin)
            val context = javax.net.ssl.SSLContext.getInstance("TLS").apply { init(null, arrayOf(trust), null) }
            return shared.newBuilder().sslSocketFactory(context.socketFactory, trust)
                .readTimeout(readTimeoutSeconds, TimeUnit.SECONDS) // above the longest sync wait
                .hostnameVerifier { _, _ -> true } // the pinned certificate already proves the server
                .build()
        }

        /**
         * A client for a Hermes reached through an HTTPS proxy (e.g. Cloudflare Tunnel): the system's own check,
         * which is public certificate authorities and the host name. No pin: the phone sees the proxy's certificate,
         * not Izmir's. The proxy cannot read or forge anything, because content is sealed and every answer is signed.
         */
        fun publiclyTrusted(readTimeoutSeconds: Long = 40): OkHttpClient =
            shared.newBuilder().readTimeout(readTimeoutSeconds, TimeUnit.SECONDS).build()

        /** The client for one Hermes: [publiclyTrusted] when it was paired through a proxy, else [pinned] to [pin]. */
        fun client(pin: ByteArray, proxy: Boolean, readTimeoutSeconds: Long = 40): OkHttpClient =
            if (proxy) publiclyTrusted(readTimeoutSeconds) else pinned(pin, readTimeoutSeconds)

        /** Shown when Izmir is older than the request sent to it. */
        const val OLD_IZMIR = "This Izmir is older and cannot do this yet. On the Hermes machine: " +
            "hermes plugins update izmir, then hermes gateway restart."

        /** The [ApiException] for an error response: its sentence, Izmir's error code and the device it names. */
        internal fun failure(code: Int, text: String): ApiException {
            val detail = runCatching { json.decodeFromString<ErrorOut>(text).error }.getOrNull()
            return ApiException(code, errorText(code, text), detail?.code, detail?.device)
        }

        /** Body text of an error response as a readable sentence. */
        internal fun errorText(code: Int, text: String): String =
            runCatching { json.decodeFromString<ErrorOut>(text).error }.getOrNull()
                // A Hermes that accepts only phones with post-quantum cryptography: this app's own sentence.
                ?.let { if (it.code == "pq_required") app.purpie.data.PqNotice.REQUIRED else it.message }
                ?: when (code) {
                    401 -> "This device is not paired (or was revoked). Pair it again."
                    404 -> "Not found (wrong address, or that profile no longer runs Izmir)."
                    else -> "Server answered HTTP $code."
                }
    }

    /** Execute a request; returns the body text or throws [ApiException]. */
    private suspend fun call(method: String, path: String, body: RequestBody? = null): String =
        withContext(Dispatchers.IO) {
            val (code, bytes) = exchange(method, path, body)
            val text = String(bytes)
            if (code !in 200..299) throw failure(code, text)
            text
        }

    /**
     * Whether [e] says that Izmir revoked this phone: a signed 401 "unauthorized" that names this phone's device id.
     * Other refusals (a repeated request, a wrong clock, an Izmir that names no device) do not count: someone on
     * the network can cause those, and "revoked" deletes this Hermes's chats from the phone.
     */
    fun revoked(e: Throwable): Boolean = e is ApiException && e.code == 401 && e.error == "unauthorized" &&
        keyring != null && e.device == keyring.deviceId

    /**
     * Send one request, signed when paired, and return (HTTP status, body). Throws [IOException] when a signed
     * call's answer is not signed by this Izmir. A "bad_time" refusal (phone clock off by over 5 minutes) is
     * retried once with Izmir's clock.
     */
    private fun exchange(method: String, path: String, body: RequestBody?, retry: Boolean = true): Pair<Int, ByteArray> {
        val ring = keyring?.takeIf { path.substringBefore('?') !in unsigned }
        val bytes = body?.let { b -> okio.Buffer().also { b.writeTo(it) }.readByteArray() } ?: ByteArray(0)
        val url = (baseUrl + path).toHttpUrl()
        val builder = Request.Builder().url(url).method(method, body).header("X-Izmir-Protocol", PROTOCOL.toString())
        val nonce = IzmirCrypto.newNonce()
        val target = url.encodedPath + (url.encodedQuery?.let { "?$it" } ?: "") // as sent on the wire
        val time = (System.currentTimeMillis() / 1000 + (clockOffsets[baseUrl] ?: 0L)).toString()
        // Before pairing: a token that fits this request only, with the time and a nonce as a signed call has.
        if (ring == null && tokenKey != null) {
            builder.header("X-Izmir-Time", time).header("X-Izmir-Nonce", nonce)
                .header("X-Izmir-Token", IzmirCrypto.requestToken(tokenKey, method, target, time, nonce, bytes))
        }
        if (ring != null) {
            // A post-quantum pairing signs the izmir/v2 string with both keys; Izmir refuses one signature alone.
            val text = if (ring.pq) IzmirCrypto.pqRequestString(method, target, time, nonce, bytes)
                else IzmirCrypto.requestString(method, target, time, nonce, bytes)
            builder.header("X-Izmir-Device", ring.deviceId).header("X-Izmir-Time", time).header("X-Izmir-Nonce", nonce)
                .header("X-Izmir-Signature", IzmirCrypto.b64e(ring.device.sign(text.toByteArray())))
            if (ring.pq) builder.header("X-Izmir-Signature-PQ", IzmirCrypto.b64e(ring.device.signPq(text.toByteArray())))
        }
        http.newCall(builder.build()).execute().use { resp ->
            val out = resp.body.bytes()
            // Before pairing only a call with a token can be refused for its time. That answer is not signed: a
            // false time in it only gets the next call refused, with the right time.
            if (ring == null && tokenKey == null) return resp.code to out
            val signature = resp.header("X-Izmir-Signature") ?: ""
            val serverDsa = ring?.serverDsa
            if (ring == null) {
                // nothing to check: answers before pairing carry no signature
            } else if (serverDsa != null) {
                // Post-quantum pairing: the answer must carry both of Izmir's signatures over the izmir/v2 string.
                val answer = IzmirCrypto.pqResponseString(nonce, resp.code, out)
                val pqSignature = resp.header("X-Izmir-Signature-PQ") ?: ""
                if (!IzmirCrypto.ecdsaOk(ring.serverKey, answer, signature) || pqSignature.isEmpty() ||
                    !PostQuantum.dsaOk(serverDsa, answer.toByteArray(), IzmirCrypto.b64d(pqSignature))) {
                    throw IOException("The answer did not carry both signatures of your Izmir (HTTP ${resp.code}). " +
                        "Check the address.")
                }
            } else {
                if (!IzmirCrypto.ecdsaOk(ring.serverKey, IzmirCrypto.responseString(nonce, resp.code, out), signature)) {
                    throw IOException("The answer was not signed by your Izmir (HTTP ${resp.code}). Check the address.")
                }
            }
            if (resp.code == 401 && retry) {
                val serverTime = runCatching {
                    json.parseToJsonElement(String(out)).jsonObject["server_time"]?.jsonPrimitive?.long
                }.getOrNull()
                if (serverTime != null) {
                    clockOffsets[baseUrl] = serverTime - System.currentTimeMillis() / 1000
                    return exchange(method, path, body, retry = false)
                }
            }
            return resp.code to out
        }
    }

    /** JSON request body. */
    private inline fun <reified T> body(value: T) = json.encodeToString(value).toRequestBody(jsonType)

    /**
     * Health check; returns (round trip in ms, compatibility). Throws when the address is not an Izmir server
     * or when this app and that Izmir cannot talk (the message says which one to update).
     */
    suspend fun health(): Pair<Long, Compat> = healthInfo().let { it.ms to it.compat }

    /** [health], with whether this Izmir pairs capable phones in post-quantum mode. */
    suspend fun healthInfo(): HealthResult {
        val start = System.nanoTime()
        val h = runCatching { json.decodeFromString<Health>(call("GET", "/v1/health")) }
            .getOrElse { e ->
                if (e is ApiException) throw e
                throw IOException("Can't reach $baseUrl. Is Hermes running, and is the address right? " +
                    "(${e.message ?: e.javaClass.simpleName})", e)
            }
        if (h.server != "izmir") throw IOException("Not an Izmir server at this address.")
        val compat = Compat.of(h.protocol)
        if (compat.blocking) throw IOException(compat.notice)
        return HealthResult((System.nanoTime() - start) / 1_000_000, compat, h.postQuantum)
    }

    /**
     * Pairing handshake with the code and server key from a pairing QR and this phone's new [device] keys; [psk]: the
     * passphrase key when the QR asks for a passphrase. [caps]: what this phone supports ([IzmirCrypto.capabilities]),
     * listed inside the sealed request.
     *
     * Post-quantum when the QR carries a key fingerprint and [device] has post-quantum keys (Android 17 or newer):
     * Izmir's two post-quantum keys are downloaded and must hash to that fingerprint; if not, pairing stops here and
     * no pairing request is sent.
     */
    suspend fun pair(pairing: IzmirCrypto.PairingText, deviceName: String, device: DeviceKeys,
                     psk: ByteArray = ByteArray(0), caps: List<String> = emptyList()): PairResult {
        val fingerprint = pairing.pqFingerprint?.takeIf { device.pq }
        val pq = fingerprint?.let {
            val keys = json.parseToJsonElement(call("GET", "/v1/pq-keys")).jsonObject
            try {
                IzmirCrypto.checkedPqKeys(keys, it)
            } catch (e: CryptoException) {
                throw IOException(e.message)
            }
        }
        val hs = IzmirCrypto.Handshake(pairing, psk = psk, pq = pq)
        val req = hs.request(deviceName, device, caps = caps).toString().toRequestBody(jsonType)
        val answer = json.parseToJsonElement(call("POST", "/v1/pair", req)).jsonObject
        val ring = try {
            Keyring.fromPairing(hs.finish(answer), device, pairing.serverKey, pq?.dsa)
        } catch (e: CryptoException) {
            throw java.io.IOException("This server's answer could not be verified. Is the address right?")
        }
        return PairResult(ring.deviceId, ring)
    }

    /** Fetch the KEKs again (after a rotation, or for a message with an unknown key id). */
    suspend fun refreshKeys() {
        val ring = keys()
        ring.take(json.parseToJsonElement(call("GET", "/v1/keys")).jsonObject)
        onKeysChanged()
    }

    /** The keyring, or an error when this client is not paired. */
    private fun keys(): Keyring = keyring ?: throw IllegalStateException("Not paired.")

    /** A wire message (body sealed in "enc") as one with a plain "body"; unreadable ones say so. */
    internal fun openMessage(m: JsonObject): JsonObject {
        val conv = m["conversation_id"]!!.jsonPrimitive.content
        val id = m["id"]!!.jsonPrimitive.content
        val sender = m["sender"]!!.jsonPrimitive.content
        val type = m["type"]!!.jsonPrimitive.content
        return try {
            val plain = IzmirCrypto.openEnvelope(m["enc"] as? JsonObject, keys()::kek) {
                IzmirCrypto.msgAad(conv, id, sender, type, it)
            }
            JsonObject(m + ("body" to json.parseToJsonElement(String(plain))))
        } catch (e: CryptoException) {
            JsonObject(m + ("type" to JsonPrimitive("text")) +
                ("body" to buildJsonObject { put("text", "🔒 This message could not be decrypted.") }))
        }
    }

    /** A wire conversation (title sealed) as one with a plain title. */
    internal fun openConversation(c: JsonObject): JsonObject {
        val id = c["id"]!!.jsonPrimitive.content
        val title = try {
            String(IzmirCrypto.openEnvelope(c["title"] as? JsonObject, keys()::kek) { IzmirCrypto.titleAad(id, it) })
        } catch (e: CryptoException) {
            "🔒 Chat"
        }
        return JsonObject(c + ("title" to JsonPrimitive(title)))
    }

    /** Open every message and conversation event of a sync answer. */
    private fun openEvents(answer: JsonObject): JsonObject {
        val events = answer["events"]!!.jsonArray.map { e ->
            val o = e.jsonObject
            val data = o["data"]!!.jsonObject
            val opened: JsonElement = when (o["kind"]?.jsonPrimitive?.content) {
                "message" -> openMessage(data)
                "conversation" -> openConversation(data)
                else -> data
            }
            JsonObject(o + ("data" to opened))
        }
        return JsonObject(answer + ("events" to JsonArray(events)))
    }

    /** Whether a sync answer or message names a KEK this phone does not have. */
    private fun unknownKey(element: JsonElement): Boolean = when (element) {
        is JsonObject -> element["kek"]?.let { k -> k is JsonPrimitive && keys().kek(k.content) == null } == true ||
            element.values.any { unknownKey(it) }
        is JsonArray -> element.any { unknownKey(it) }
        else -> false
    }

    /** Fetch keys first if [element] uses one this phone lacks (after a rotation on the server). */
    private suspend fun ensureKeys(element: JsonElement) {
        if (unknownKey(element)) runCatching { refreshKeys() }
    }

    /** Profiles this Hermes serves right now. */
    suspend fun profiles(): List<ProfileOut> {
        val out = json.decodeFromString<ProfilesOut>(call("GET", "/v1/profiles"))
        notifications = out.notifications
        return out.profiles
    }

    /**
     * Turn this phone's ntfy notifications on at this Hermes: what the ntfy app subscribes to (this phone's own
     * topic), or null when the Hermes has them off. Asking again gives the same topic.
     */
    suspend fun notificationsOn(): NtfyOut? {
        val body = buildJsonObject { put("client", CLIENT_ID); put("platform", "android") }.toString()
        return try {
            json.decodeFromString<NotificationsOut>(call("PUT", "/v1/notifications", body.toRequestBody(jsonType))).ntfy
        } catch (e: ApiException) {
            if (e.code == 409) null else throw e
        }
    }

    /** Revoke this phone's own entry at Izmir (after pairing again, so the old entry does not stay usable). */
    suspend fun revokeSelf() {
        call("DELETE", "/v1/device")
    }

    /** Turn this phone's ntfy notifications off at this Hermes: Izmir forgets its topic and posts nothing to it. */
    suspend fun notificationsOff() {
        call("DELETE", "/v1/notifications")
    }

    /** Ask Izmir to post the normal notification to this phone's topic now (at most one per minute). */
    suspend fun notificationsTest(): NotificationsTestOut =
        json.decodeFromString(call("POST", "/v1/notifications/test", "{}".toRequestBody(jsonType)))

    /** Path prefix of one profile. */
    private fun p(profile: String) = "/v1/p/$profile"

    /** Run a profile change; an Izmir from before these requests answers without an error text: say what to do. */
    private suspend fun profileChange(method: String, profile: String, body: RequestBody? = null): String =
        try {
            call(method, p(profile), body)
        } catch (e: ApiException) {
            if (e.code in listOf(404, 405) && e.message == errorText(e.code, "")) throw ApiException(e.code, OLD_IZMIR)
            throw e
        }

    /** Rename a profile on the Hermes machine: every paired device shows the new name. */
    suspend fun renameProfile(profile: String, name: String): ProfileOut =
        json.decodeFromString<ProfileRenamed>(profileChange("PATCH", profile,
            buildJsonObject { put("name", name.trim()) }.toString().toRequestBody(jsonType))).profile

    /** Stop serving a profile to every paired device (its chats stay on the Hermes machine). */
    suspend fun removeProfile(profile: String) {
        profileChange("DELETE", profile)
    }

    /** Encrypt and upload a file into a conversation; returns (file id, file key) for the following [sendFile]. */
    suspend fun upload(profile: String, conversationId: String, bytes: ByteArray): Pair<String, ByteArray> {
        val fileId = java.util.UUID.randomUUID().toString().replace("-", "")
        val key = IzmirCrypto.newKey()
        val sealed = withContext(Dispatchers.Default) { IzmirCrypto.sealFile(key, fileId, bytes) }
        call("POST", "${p(profile)}/files?conversation_id=$conversationId&id=$fileId",
            sealed.toRequestBody("application/octet-stream".toMediaType()))
        return fileId to key
    }

    /** Download a file as Izmir stores it (still encrypted), to keep on the phone. */
    suspend fun downloadSealed(profile: String, fileId: String): ByteArray = withContext(Dispatchers.IO) {
        val (code, blob) = exchange("GET", "${p(profile)}/files/$fileId", null)
        if (code !in 200..299) throw failure(code, String(blob))
        blob
    }

    /** Download and decrypt a file with the key from its message. */
    suspend fun download(profile: String, fileId: String, key: ByteArray): ByteArray = withContext(Dispatchers.IO) {
        val (code, blob) = exchange("GET", "${p(profile)}/files/$fileId", null)
        if (code !in 200..299) throw failure(code, String(blob))
        IzmirCrypto.unsealFile(key, fileId, blob)
    }

    /** The profile's slash commands. */
    suspend fun commands(profile: String): List<Command> =
        json.decodeFromString<CommandsOut>(call("GET", "${p(profile)}/commands")).commands

    /**
     * Run [attempt], which seals with the current KEK and sends. Izmir refuses a KEK that is not its current one
     * with "old_key" (it rotated since this phone fetched the keys): fetch them and run [attempt] once more.
     */
    private suspend fun <T> withCurrentKey(attempt: suspend () -> T): T = try {
        attempt()
    } catch (e: ApiException) {
        if (e.error != "old_key") throw e
        refreshKeys()
        attempt()
    }

    /** Send one message, body sealed (safe to repeat with the same id); returns the stored message, opened. */
    private suspend fun sendSealed(profile: String, id: String, conversationId: String, type: String,
                                   plain: JsonObject): SendOut {
        val ring = keys()
        val answer = withCurrentKey {
            val env = IzmirCrypto.sealEnvelope(ring.current, ring.currentKek(), plain.toString().toByteArray()) {
                IzmirCrypto.msgAad(conversationId, id, "user", type, it)
            }
            val req = buildJsonObject {
                put("id", id); put("conversation_id", conversationId); put("type", type); put("enc", env)
            }
            json.parseToJsonElement(call("POST", "${p(profile)}/messages", req.toString().toRequestBody(jsonType))).jsonObject
        }
        ensureKeys(answer)
        val opened = JsonObject(answer + ("message" to openMessage(answer["message"]!!.jsonObject)))
        return json.decodeFromJsonElement(SendOut.serializer(), opened)
    }

    /** Send a text message (or /command). */
    suspend fun sendText(profile: String, id: String, conversationId: String, text: String): SendOut =
        sendSealed(profile, id, conversationId, "text", buildJsonObject { put("text", text) })

    /** Send a message carrying an uploaded file (its key travels inside the sealed body). */
    suspend fun sendFile(profile: String, id: String, conversationId: String, fileId: String, key: ByteArray,
                         name: String, mime: String, size: Long, caption: String, voice: Boolean = false): SendOut =
        sendSealed(profile, id, conversationId, "file", buildJsonObject {
            put("file_id", fileId); put("key", IzmirCrypto.b64e(key)); put("name", name); put("mime", mime)
            put("size", size); put("caption", caption); put("voice", voice)
        })

    /** Answer a card with one of its option values (or "other"); returns the updated card. */
    suspend fun answerCard(profile: String, messageId: String, value: String): MessageOut {
        val answer = json.parseToJsonElement(call("POST", "${p(profile)}/cards/$messageId/answer",
            body(CardAnswerIn(value)))).jsonObject
        ensureKeys(answer)
        return json.decodeFromJsonElement(MessageOut.serializer(), openMessage(answer["message"]!!.jsonObject))
    }

    /** Rename a conversation of one profile (the title is sealed). */
    suspend fun renameConversation(profile: String, conversationId: String, title: String) {
        val ring = keys()
        withCurrentKey {
            val env = IzmirCrypto.sealEnvelope(ring.current, ring.currentKek(), title.trim().toByteArray()) {
                IzmirCrypto.titleAad(conversationId, it)
            }
            call("PATCH", "${p(profile)}/conversations/$conversationId",
                buildJsonObject { put("title", env) }.toString().toRequestBody(jsonType))
        }
    }

    /** Delete a conversation of one profile (messages and files on the Hermes machine too). */
    suspend fun deleteConversation(profile: String, conversationId: String) {
        call("DELETE", "${p(profile)}/conversations/$conversationId")
    }

    /** Events of one profile after [cursor], opened; waits up to [wait] seconds for new ones. */
    suspend fun sync(profile: String, cursor: Long, wait: Int): SyncOut = openSync(syncRaw(profile, cursor, wait))

    /** A sync answer as Izmir sent it (bodies and titles still encrypted), for the local cache. */
    suspend fun syncRaw(profile: String, cursor: Long, wait: Int): JsonObject =
        json.parseToJsonElement(call("GET", "${p(profile)}/sync?cursor=$cursor&wait=$wait")).jsonObject

    /** Open a raw sync answer (fetching new keys first if it names one this phone lacks). */
    suspend fun openSync(answer: JsonObject): SyncOut {
        ensureKeys(answer)
        return json.decodeFromJsonElement(SyncOut.serializer(), openEvents(answer))
    }

    /** One page of conversations, newest activity first, as Izmir sent it: {conversations, more}. */
    suspend fun conversationsPage(profile: String, before: String = "", limit: Int = 50): JsonObject =
        json.parseToJsonElement(call("GET", "${p(profile)}/conversations?limit=$limit" +
            (if (before.isNotEmpty()) "&before=$before" else ""))).jsonObject

    /** One page of a conversation's messages, newest first, as Izmir sent it: {messages, more}. */
    suspend fun messagesPage(profile: String, conversationId: String, before: String = "", limit: Int = 50): JsonObject =
        json.parseToJsonElement(call("GET", "${p(profile)}/conversations/$conversationId/messages?limit=$limit" +
            (if (before.isNotEmpty()) "&before=$before" else ""))).jsonObject

    /** Wire conversations and messages (e.g. from the cache or a page) as sync events, opened for display. */
    suspend fun openStored(conversations: List<JsonObject>, messages: List<JsonObject>): List<Event> {
        val events = buildJsonArray {
            conversations.forEach { add(buildJsonObject { put("seq", 0); put("kind", "conversation"); put("data", it) }) }
            messages.forEach { add(buildJsonObject { put("seq", 0); put("kind", "message"); put("data", it) }) }
        }
        return openSync(buildJsonObject { put("events", events); put("cursor", 0) }).events
    }
}
