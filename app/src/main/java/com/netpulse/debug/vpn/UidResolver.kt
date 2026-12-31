package com.netpulse.debug.vpn

import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import com.netpulse.debug.packet.TransportProtocol
import java.net.InetSocketAddress
import java.util.Collections

data class AppIdentity(
    val uid: Int,
    val appName: String,
    val packageName: String?
)

class UidResolver(context: Context) {

    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
    private val packageManager: PackageManager = context.packageManager

    private val uidCache = Collections.synchronizedMap(
        object : LinkedHashMap<Int, AppIdentity>(128, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Int, AppIdentity>?): Boolean {
                return size > 256
            }
        }
    )

    fun resolve(
        protocol: TransportProtocol,
        localIp: String,
        localPort: Int,
        remoteIp: String,
        remotePort: Int
    ): AppIdentity {
        val cm = connectivityManager
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q || cm == null) {
            return UNKNOWN
        }
        val uid = runCatching {
            cm.getConnectionOwnerUid(
                protocol.ipNumber,
                InetSocketAddress(localIp, localPort),
                InetSocketAddress(remoteIp, remotePort)
            )
        }.getOrDefault(Process.INVALID_UID)

        if (uid <= 0 || uid == Process.INVALID_UID) {
            return UNKNOWN
        }

        uidCache[uid]?.let { return it }

        val identity = resolveUidName(uid)
        uidCache[uid] = identity
        return identity
    }

    private fun resolveUidName(uid: Int): AppIdentity {
        if (uid == 0) return AppIdentity(0, "Root / Kernel", null)
        if (uid == 1000) return AppIdentity(1000, "Android System", "android")

        val packages = runCatching { packageManager.getPackagesForUid(uid) }.getOrNull()
        val pkg = packages?.firstOrNull()
        if (pkg != null) {
            val label = runCatching {
                val appInfo = packageManager.getApplicationInfo(pkg, 0)
                packageManager.getApplicationLabel(appInfo).toString()
            }.getOrNull() ?: pkg
            return AppIdentity(uid = uid, appName = label, packageName = pkg)
        }
        val nameForUid = runCatching { packageManager.getNameForUid(uid) }.getOrNull()
        return AppIdentity(uid = uid, appName = nameForUid ?: "UID $uid", packageName = nameForUid)
    }

    companion object {
        val UNKNOWN = AppIdentity(uid = -1, appName = "System / Unknown", packageName = null)
    }
}
