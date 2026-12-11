import tik.foundation.winbox.*

// Riset script auto-remove, bagian 1:
//  A. Rumus tanggal RouterOS -> julian day (target 2026-10-20 = 2461334)
//  B. Key on-login/on-logout di [63,3] (trik :global tanpa quote bersarang)
//  C. Probe typeof limit-uptime/limit-bytes saat KOSONG (anti hapus massal)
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
    try {
        val sid = sess.openTerminal()
        check("terminal login", sess.terminalLogin(sid, args[1], args[2]))
        fun exec(cmd: String): String =
            sess.cleanTerminalOutput(sess.terminalExec(sid, cmd, 15000), cmd).trim()

        // ---------- A. julian ----------
        val julianCmd = ":local d [/system clock get date]; " +
            ":local y 0; :local mo 0; :local dd 0; " +
            ":if ([:pick \$d 4] = \"-\") do={:set y [:tonum [:pick \$d 0 4]]; :set mo [:tonum [:pick \$d 5 7]]; :set dd [:tonum [:pick \$d 8 10]]} " +
            "else={:local mn [:pick \$d 0 3]; :set mo (([:find \"janfebmaraprmayjunjulaugsepoctnovdec\" \$mn] / 3) + 1); :set dd [:tonum [:pick \$d 4 6]]; :set y [:tonum [:pick \$d 7 11]]}; " +
            ":local a ((14 - \$mo) / 12); :local yy (\$y + 4800 - \$a); :local mm (\$mo + 12 * \$a - 3); " +
            ":put (\$dd + ((153 * \$mm + 2) / 5) + 365 * \$yy + (\$yy / 4) - (\$yy / 100) + (\$yy / 400) - 32045)"
        val j = exec(julianCmd)
        check("julian hari ini = 2461334", j == "2461334", "dapat: '$j'")

        // ---------- B. on-login / on-logout key ----------
        exec("/ip hotspot user profile add name=zz-ol on-login=\":global zzol 1\" on-logout=\":global zzolo 2\"")
        Thread.sleep(600)
        val rows = sess.getAllRows(listOf(63, 3), withStats = true)
        val zol = rows.firstOrNull { it.str(0x1) == "zz-ol" }
        check("profil zz-ol terbaca", zol != null)
        if (zol != null) {
            val loginField = zol.fields.firstOrNull { (it.value as? M2Value.Str)?.s?.contains("zzol 1") == true }
            val logoutField = zol.fields.firstOrNull { (it.value as? M2Value.Str)?.s?.contains("zzolo 2") == true }
            check("key ON-LOGIN ketemu", loginField != null,
                loginField?.let { "0x${it.key.toString(16).uppercase()}" } ?: "tidak ada")
            check("key ON-LOGOUT ketemu", logoutField != null,
                logoutField?.let { "0x${it.key.toString(16).uppercase()}" } ?: "tidak ada")
        }
        exec("/ip hotspot user profile remove [find name=zz-ol]")

        // ---------- C. probe limit kosong ----------
        sess.addHsUser(HsUserInput(name = "zz-plain", password = "zz", comment = ""))
        sess.addHsUser(HsUserInput(name = "zz-lim0", password = "zz", limitUptimeSec = 0, limitBytesTotal = 0))
        Thread.sleep(600)
        for (u in listOf("zz-plain", "zz-lim0")) {
            val lu = exec(":put [:typeof [/ip hotspot user get [find name=$u] limit-uptime]]")
            val luv = exec(":put [/ip hotspot user get [find name=$u] limit-uptime]")
            val lb = exec(":put [:typeof [/ip hotspot user get [find name=$u] limit-bytes-total]]")
            val lbv = exec(":put [/ip hotspot user get [find name=$u] limit-bytes-total]")
            val up = exec(":put [:typeof [/ip hotspot user get [find name=$u] uptime]]")
            println("PROBE $u: limit-uptime typeof=$lu value='$luv' | limit-bytes-total typeof=$lb value='$lbv' | uptime typeof=$up")
        }
        // parsing exp dari comment
        val pi = exec(":put [:tonum [:pick \"exp:2461333;\" 4 11]]")
        check("parse exp:2461333 -> 2461333", pi == "2461333", "dapat: '$pi'")
        val pf = exec(":put [:typeof [:find \"tanpa marker\" \"exp:\"]]")
        println("PROBE find-tanpa-marker typeof=$pf")
        // cleanup probe users
        val users = sess.getAllRows(listOf(63, 1))
        for (u in users) {
            val nm = u.str(0x1)
            if (nm == "zz-plain" || nm == "zz-lim0") {
                val fid = u.fields.firstOrNull { it.key == 0xFE0001 }
                if (fid != null) sess.removeHsUser(fid)
            }
        }
        sess.closeTerminal(sid)
    } finally {
        sess.close()
    }
    println("\n== HASIL: $pass/$total PASS ==")
}
