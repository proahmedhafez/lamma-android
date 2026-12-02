/*
 * Copyright 2026 Ahmed Abdelhafez
 * SPDX-License-Identifier: AGPL-3.0-only
 */

package im.molly.app

import android.content.Context
import org.signal.core.util.logging.Log
import org.thoughtcrime.securesms.recipients.Recipient
import java.security.MessageDigest

/**
 * Lamma: client-side verified list.
 *
 * assets/lamma_verified.txt holds one entry per line:
 *   display name:sha256(E.164 phone number)
 * Only hashes are stored; plain numbers never ship in the app.
 */
object VerifiedUsers {

  private const val TAG = "VerifiedUsers"
  private const val FILE = "lamma_verified.txt"

  @Volatile
  private var hashes: Set<String>? = null

  @JvmStatic
  fun isVerified(context: Context, recipient: Recipient): Boolean {
    val e164 = recipient.e164.orElse(null) ?: return false
    val digest = MessageDigest.getInstance("SHA-256").digest(e164.toByteArray(Charsets.UTF_8))
    val hex = digest.joinToString("") { "%02x".format(it) }
    return loadHashes(context).contains(hex)
  }

  private fun loadHashes(context: Context): Set<String> {
    hashes?.let { return it }
    return try {
      val loaded = context.applicationContext.assets.open(FILE).bufferedReader().useLines { lines ->
        lines.map { it.substringAfterLast(':', "").trim().lowercase() }
          .filter { it.length == 64 }
          .toSet()
      }
      hashes = loaded
      loaded
    } catch (e: Exception) {
      Log.w(TAG, "Failed to load verified list", e)
      emptySet()
    }
  }
}
