/*
 * Linchange Android Client
 *
 * SPDX-License-Identifier: GPL-2.0-only AND (AGPL-3.0-or-later OR GPL-2.0-only)
 */
package com.owncloud.android.authentication

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.CancellationException

/**
 * The browser approval a Linchange account goes through to obtain an application
 * password, mirroring the desktop and MailCraft flows. The account password and
 * second factor are typed into Linchange's own page in the browser, never here:
 * the client asks for a short approval, hands the person the page to open, and
 * polls with its device code until it is allowed. The answer is an application
 * password named for this device.
 *
 * [start] and [poll] block, so callers run them on a background dispatcher.
 */
class LinchangeAppTokenAuth(private val server: String, private val description: String) {

    data class Grant(
        val deviceCode: String,
        val userCode: String,
        val verificationUrl: String,
        val expiresSeconds: Long,
        val intervalSeconds: Long,
    )

    /** Begins an approval and returns the codes the caller shows / opens. */
    @Throws(Exception::class)
    fun start(): Grant {
        val connection = post("/api/v1/auth/app-token", JSONObject().put("description", description))
        if (connection.responseCode !in 200..299) {
            throw IllegalStateException("the server would not start an application-password approval")
        }
        val json = JSONObject(read(connection))
        val grant = Grant(
            deviceCode = json.optString("device_code"),
            userCode = json.optString("user_code"),
            verificationUrl = json.optString("verification_url"),
            expiresSeconds = json.optLong("expires_in", 600),
            intervalSeconds = json.optLong("interval", 5),
        )
        if (grant.deviceCode.isEmpty() || grant.userCode.isEmpty() || grant.verificationUrl.isEmpty()) {
            throw IllegalStateException("the server's approval answer is incomplete")
        }
        return grant
    }

    /**
     * Waits for the person to allow the approval and returns the application
     * password and the account it names. [cancelled] is checked between polls so
     * a caller can stop waiting.
     */
    @Throws(Exception::class)
    fun poll(grant: Grant, cancelled: () -> Boolean): Pair<String, String> {
        val ttl = minOf(grant.expiresSeconds, 1800).coerceAtLeast(1) * 1000
        val interval = grant.intervalSeconds.coerceIn(1, 15) * 1000
        val deadline = System.currentTimeMillis() + ttl
        while (System.currentTimeMillis() < deadline) {
            if (cancelled()) throw CancellationException("the approval was cancelled")
            val connection = post("/api/v1/auth/app-token/token", JSONObject().put("device_code", grant.deviceCode))
            val status = connection.responseCode
            val body = read(connection)
            if (status in 200..299) {
                val json = JSONObject(body)
                val token = json.optString("token")
                if (token.isEmpty()) throw IllegalStateException("the server's answer has no application password")
                return token to json.optString("username")
            }
            if (status == 400) {
                when (JSONObject(body).optString("error")) {
                    "authorization_pending" -> {} // keep waiting
                    "access_denied" -> throw IllegalStateException("the request was denied in the browser")
                    "expired_token" -> throw IllegalStateException("the approval expired; start it again")
                    else -> throw IllegalStateException("the server would not complete the approval")
                }
            } else {
                throw IllegalStateException("the server answered $status to the approval")
            }
            // Sleep in short slices so cancellation is noticed promptly.
            val until = System.currentTimeMillis() + interval
            while (System.currentTimeMillis() < until) {
                if (cancelled()) throw CancellationException("the approval was cancelled")
                Thread.sleep(100)
            }
        }
        throw IllegalStateException("the approval timed out; start it again")
    }

    private fun post(path: String, body: JSONObject): HttpURLConnection {
        val connection = URL(origin() + path).openConnection() as HttpURLConnection
        connection.requestMethod = "POST"
        connection.doOutput = true
        connection.connectTimeout = 20_000
        connection.readTimeout = 20_000
        connection.setRequestProperty("Content-Type", "application/json")
        connection.setRequestProperty("Accept", "application/json")
        connection.outputStream.use { it.write(body.toString().toByteArray()) }
        return connection
    }

    private fun read(connection: HttpURLConnection): String {
        val stream = if (connection.responseCode in 200..299) connection.inputStream else connection.errorStream
        return stream?.bufferedReader()?.use { it.readText() } ?: ""
    }

    /** The origin of [server], without a trailing slash; a path is kept. */
    private fun origin(): String {
        val url = URL(server)
        var path = url.path
        while (path.endsWith("/")) path = path.dropLast(1)
        val host = if (url.host.contains(":")) "[${url.host}]" else url.host
        val port = if (url.port == -1 || url.port == url.defaultPort) "" else ":${url.port}"
        return "${url.protocol}://$host$port$path"
    }
}
