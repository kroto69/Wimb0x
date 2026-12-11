import tik.foundation.winbox.*

// Verifikasi v6 lanjutan (anti-pager):
//  1. Profil zz-ol via terminal dengan loop kirim-ulang sampai terbaca native.
//  2. Profil zz-ol2 via NATIVE addHsUserProfile(onLogin=...) → baca balik 0x11/0x12.
fun main(args: Array<String>) {
    val (host, port) = args[0].split(":").let { it[0] to it[1].toInt() }
    val sess = WinboxSession(host, port, connectTimeoutMs = 8000)
    sess.connect()
    sess.login(args[1], args[2])
    var pass = 0; var total = 0
    fun check(label: String, ok: Boolean, detail: String = "") {
        total++; if (ok) pass++
        println((if (ok) "PASS " else "FAIL ") + label + if (detail.isNotEmpty()) " — $detail" else "")
    }
    fun profile(nm: String): M2Message? =
        sess.getAllRows(listOf(63, 3), withStats = true).firstOrNull { it.str(0x1) == nm }
    fun removeProfile(nm: String) {
        profile(nm)?.let { r ->
            r.fields.firstOrNull { it.key == 0xFE0001 }?.let { sess.removeHsUserProfile(it) }
        }
    }
    try {
        removeProfile("zz-ol"); removeProfile("zz-ol2")
        val sid = sess.openTerminal()
        check("terminal login v6", sess.terminalLogin(sid, args[1], args[2]))
        fun execRaw(cmd: String): String =
            sess.cleanTerminalOutput(sess.terminalExec(sid, cmd, 30000), cmd).trim()
        // drain pager/banner
        var ready = ""
        repeat(4) { if (!ready.contains("ZZREADY")) { ready = execRaw(":put \"ZZREADY\""); Thread.sleep(700) } }
        check("terminal v6 siap (banner/pager lewat)", ready.contains("ZZREADY"))

        // 1) add via terminal, loop sampai terbaca
        var zol: M2Message? = null
        repeat(5) {
            if (zol == null) {
                execRaw("/ip hotspot user profile add name=zz-ol on-login=\":global zzol 1\" on-logout=\":global zzolo 2\"")
                Thread.sleep(800)
                zol = profile("zz-ol")
            }
        }
        check("profil zz-ol (terminal) terbaca", zol != null)
        if (zol != null) {
            val li = zol!!.fields.firstOrNull { (it.value as? M2Value.Str)?.s?.contains("zzol 1") == true }
            val lo = zol!!.fields.firstOrNull { (it.value as? M2Value.Str)?.s?.contains("zzolo 2") == true }
            check("ON-LOGIN v6 = 0x11", li?.key == 0x11, li?.let { "0x${it.key.toString(16).uppercase()}" } ?: "tidak ada")
            check("ON-LOGOUT v6 = 0x12", lo?.key == 0x12, lo?.let { "0x${it.key.toString(16).uppercase()}" } ?: "tidak ada")
        }

        // 2) tulis NATIVE on-login di v6
        val okAdd = sess.addHsUserProfile(
            HsUserProfileInput(name = "zz-ol2", onLogin = ":global zznat 1", onLogout = ":global zznat 2")
        )
        Thread.sleep(800)
        val zn = profile("zz-ol2")
        check("native add profil zz-ol2", okAdd && zn != null)
        if (zn != null) {
            check("native ON-LOGIN tersimpan di 0x11", zn!!.str(0x11) == ":global zznat 1", "0x11='${zn!!.str(0x11)}'")
            check("native ON-LOGOUT tersimpan di 0x12", zn!!.str(0x12) == ":global zznat 2", "0x12='${zn!!.str(0x12)}'")
        }
        sess.closeTerminal(sid)
        removeProfile("zz-ol"); removeProfile("zz-ol2")
        check("cleanup profil tuntas", profile("zz-ol") == null && profile("zz-ol2") == null)
    } finally {
        sess.close()
    }
    println("\n== HASIL v6-fix: $pass/$total PASS ==")
}
