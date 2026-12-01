we'repackage com.example.appinspector

import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.*
import java.util.zip.ZipFile

object Analyzer {
    // Chữ ký package trong dex -> tên SDK
    private val sdks = mapOf(
        "com/google/firebase/analytics" to "Firebase Analytics",
        "com/google/firebase/crashlytics" to "Firebase Crashlytics",
        "com/google/android/gms/ads" to "Google AdMob",
        "com/facebook/ads" to "Facebook Audience Network",
        "com/facebook/appevents" to "Facebook SDK (events)",
        "com/appsflyer" to "AppsFlyer",
        "com/adjust/sdk" to "Adjust",
        "io/branch" to "Branch",
        "com/mixpanel" to "Mixpanel",
        "com/amplitude" to "Amplitude",
        "com/unity3d/ads" to "Unity Ads",
        "com/applovin" to "AppLovin",
        "com/ironsource" to "ironSource",
        "com/vungle" to "Vungle",
        "com/bytedance/sdk" to "Pangle (TikTok Ads)",
        "com/tencent/mm/opensdk" to "WeChat SDK",
        "com/sentry" to "Sentry",
        "okhttp3/CertificatePinner" to "Certificate pinning (OkHttp)",
        "com/scottyab/rootbeer" to "Root detection (RootBeer)",
        "com/google/android/play/core/integrity" to "Play Integrity",
        "dalvik/system/DexClassLoader" to "Nạp code động (DexClassLoader)",
        "java/lang/reflect/Method" to "Reflection",
    )
    private val dangerous = setOf(
        "CAMERA", "RECORD_AUDIO", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
        "ACCESS_BACKGROUND_LOCATION", "READ_CONTACTS", "WRITE_CONTACTS", "READ_SMS", "SEND_SMS",
        "RECEIVE_SMS", "READ_CALL_LOG", "READ_PHONE_STATE", "READ_EXTERNAL_STORAGE",
        "WRITE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO",
        "BODY_SENSORS", "ACTIVITY_RECOGNITION", "SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE",
        "REQUEST_INSTALL_PACKAGES", "QUERY_ALL_PACKAGES", "READ_CALENDAR", "BLUETOOTH_CONNECT",
    )
    private val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault())

    @Suppress("DEPRECATION")
    fun report(ctx: Context, pkg: String): String {
        val pm = ctx.packageManager
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_ACTIVITIES or
            PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS or
            PackageManager.GET_SIGNING_CERTIFICATES or PackageManager.GET_META_DATA
        val info = pm.getPackageInfo(pkg, flags)
        val ai = info.applicationInfo
        val sb = StringBuilder()
        fun h(t: String) = sb.append("\n══ $t ══\n")

        h("1. THÔNG TIN CHUNG")
        sb.append("Tên: ${pm.getApplicationLabel(ai)}\nPackage: $pkg\n")
        sb.append("Version: ${info.versionName} (${info.longVersionCode})\n")
        sb.append("minSdk: ${ai.minSdkVersion} | targetSdk: ${ai.targetSdkVersion}\n")
        sb.append("Cài lần đầu: ${fmt.format(Date(info.firstInstallTime))}\n")
        sb.append("Cập nhật: ${fmt.format(Date(info.lastUpdateTime))}\n")
        sb.append("Nguồn cài: ${try { pm.getInstallSourceInfo(pkg).installingPackageName } catch (e: Exception) { "?" }}\n")
        sb.append("App hệ thống: ${ai.flags and ApplicationInfo.FLAG_SYSTEM != 0}\n")
        sb.append("Debuggable: ${ai.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0}\n")
        sb.append("Cho phép backup: ${ai.flags and ApplicationInfo.FLAG_ALLOW_BACKUP != 0}\n")
        sb.append("Cleartext HTTP: ${ai.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC != 0}\n")
        sb.append("UID: ${ai.uid}\nThư mục dữ liệu: ${ai.dataDir}\nAPK: ${ai.sourceDir}\n")
        sb.append("Kích thước APK: ${java.io.File(ai.sourceDir).length() / 1024} KB\n")
        sb.append("ABI native: ${ai.nativeLibraryDir}\n")
        info.signingInfo?.apkContentsSigners?.forEach {
            val d = MessageDigest.getInstance("SHA-256").digest(it.toByteArray())
            sb.append("Chữ ký SHA-256: ${d.joinToString("") { b -> "%02x".format(b) }}\n")
        }

        h("2. QUYỀN (✔ = đã cấp, ✖ = chưa, ⚠ = nhạy cảm)")
        val perms = info.requestedPermissions ?: emptyArray()
        perms.forEachIndexed { i, p ->
            val granted = (info.requestedPermissionsFlags?.get(i) ?: 0) and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0
            val short = p.substringAfterLast('.')
            sb.append("${if (granted) "✔" else "✖"} ${if (short in dangerous) "⚠" else " "} $p\n")
        }
        if (perms.isEmpty()) sb.append("(không yêu cầu quyền nào)\n")

        h("3. THÀNH PHẦN (exported = app khác gọi được)")
        fun comp(name: String, arr: Array<out android.content.pm.ComponentInfo>?) {
            sb.append("$name: ${arr?.size ?: 0}\n")
            arr?.forEach { sb.append("  ${if (it.exported) "[EXPORTED]" else "[private ]"} ${it.name}\n") }
        }
        comp("Activities", info.activities); comp("Services", info.services)
        comp("Receivers", info.receivers); comp("Providers", info.providers)

        h("4. HOẠT ĐỘNG THỰC TẾ (7 ngày, cần Usage Access)")
        val now = System.currentTimeMillis(); val from = now - 7L * 86400000
        val usm = ctx.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
        val st = usm.queryUsageStats(UsageStatsManager.INTERVAL_DAILY, from, now).filter { it.packageName == pkg }
        if (st.isEmpty()) sb.append("Chưa có dữ liệu (chưa cấp Usage Access hoặc app không được dùng).\n") else {
            sb.append("Thời gian foreground: ${st.sumOf { it.totalTimeInForeground } / 60000} phút\n")
            sb.append("Lần dùng gần nhất: ${fmt.format(Date(st.maxOf { it.lastTimeUsed }))}\n")
            sb.append("Lần chạy nền gần nhất (foreground service): ${fmt.format(Date(st.maxOf { it.lastTimeForegroundServiceUsed }))}\n")
        }
        val nsm = ctx.getSystemService(Context.NETWORK_STATS_SERVICE) as NetworkStatsManager
        fun net(type: Int): Pair<Long, Long> {
            var rx = 0L; var tx = 0L
            try {
                val s = nsm.queryDetailsForUid(type, null, from, now, ai.uid)
                val bk = NetworkStats.Bucket()
                while (s.hasNextBucket()) { s.getNextBucket(bk); rx += bk.rxBytes; tx += bk.txBytes }
                s.close()
            } catch (e: Exception) { }
            return rx to tx
        }
        val w = net(ConnectivityManager.TYPE_WIFI); val m = net(ConnectivityManager.TYPE_MOBILE)
        sb.append("WiFi:   ↓ ${w.first / 1024} KB  ↑ ${w.second / 1024} KB\n")
        sb.append("Di động: ↓ ${m.first / 1024} KB  ↑ ${m.second / 1024} KB\n")

        h("5. PHÂN TÍCH BÊN TRONG APK")
        val found = sortedSetOf<String>(); val urls = sortedSetOf<String>()
        val urlRe = Regex("https?://[A-Za-z0-9._~:/?#@!\$&=+%-]{6,100}")
        try {
            ZipFile(ai.sourceDir).use { z ->
                val names = z.entries().toList().map { it.name }
                sb.append("Số file trong APK: ${names.size}\n")
                sb.append("DEX: ${names.count { Regex("classes\\d*\\.dex").matches(it) }} file\n")
                val libs = names.filter { it.startsWith("lib/") && it.endsWith(".so") }
                sb.append("Native libs (${libs.size}):\n"); libs.take(40).forEach { sb.append("  $it\n") }
                sb.append("Network security config: ${names.any { it.contains("network_security_config") || it.startsWith("res/xml") }}\n")
                sb.append("Flutter: ${names.any { it.contains("libflutter") }} | React Native: ${names.any { it.contains("libreactnative") || it.contains("index.android.bundle") }} | Unity: ${names.any { it.contains("libunity") }}\n")
                for (e in z.entries()) if (Regex("classes\\d*\\.dex").matches(e.name)) {
                    z.getInputStream(e).use { ins ->
                        val buf = ByteArray(1 shl 20); var carry = ""
                        while (true) {
                            val n = ins.read(buf); if (n < 0) break
                            val s = carry + String(buf, 0, n, Charsets.ISO_8859_1)
                            for ((k, v) in sdks) if (s.contains(k)) found.add(v)
                            if (urls.size < 80) urlRe.findAll(s).forEach { urls.add(it.value) }
                            carry = s.takeLast(200)
                        }
                    }
                }
            }
        } catch (e: Exception) { sb.append("Không đọc được APK: $e\n") }

        h("6. SDK / KỸ THUẬT PHÁT HIỆN ĐƯỢC TRONG CODE")
        if (found.isEmpty()) sb.append("(không khớp mẫu nào)\n") else found.forEach { sb.append("• $it\n") }

        h("7. URL NHÚNG TRONG CODE (tối đa 80)")
        if (urls.isEmpty()) sb.append("(không có)\n") else urls.forEach { sb.append("$it\n") }

        sb.append("\nLưu ý: chỉ là phân tích tĩnh + số liệu hệ thống cho phép. Không thấy được dữ liệu riêng của app khác nếu không root.")
        return sb.toString()
    }
}
