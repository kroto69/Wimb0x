import tik.foundation.winbox.*

// Diagnosa v6: transport terminal vs semantik :pick.
// Retry helper: exec sampai output mengandung kata kunci (maks 3x).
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
        check("terminal login v6", sess.terminalLogin(sid, args[1], args[2]))
        fun execRaw(cmd: String): String =
            sess.cleanTerminalOutput(sess.terminalExec(sid, cmd, 30000), cmd).trim()
        fun execRetry(cmd: String, expect: String, tries: Int = 3): String {
            var out = ""
            repeat(tries) {
                out = execRaw(cmd)
                if (out.contains(expect)) return out
                Thread.sleep(1000)
            }
            return out
        }
        // warmup + transport
        val hello = execRetry(":put \"ZZHELLO\"", "ZZHELLO")
        check("transport: :put ZZHELLO", hello.contains("ZZHELLO"), "out='${hello.take(60)}'")
        val date = execRetry(":put [/system clock get date]", "2026")
        check("transport: tanggal terbaca", date.contains("2026"), "out='${date.take(60)}'")
        // semantik pick
        val p1 = execRaw(":put [:pick \"oct/20/2026\" 4]")
        println("pick 1-arg [4] => '${p1.take(40)}'")
        val p2 = execRaw(":put [:pick \"oct/20/2026\" 4 5]")
        println("pick 2-arg [4 5] => '${p2.take(40)}'")
        check("pick 2-arg = '/'", p2 == "/")
        // julian dengan pick 2-arg eksplisit utk cabang ISO juga
        val julianCmd = ":local d [/system clock get date]; " +
            ":local y 0; :local mo 0; :local dd 0; " +
            ":if ([:pick \$d 4 5] = \"-\") do={:set y [:tonum [:pick \$d 0 4]]; :set mo [:tonum [:pick \$d 5 7]]; :set dd [:tonum [:pick \$d 8 10]]} " +
            "else={:local mn [:pick \$d 0 3]; :set mo (([:find \"janfebmaraprmayjunjulaugsepoctnovdec\" \$mn] / 3) + 1); :set dd [:tonum [:pick \$d 4 6]]; :set y [:tonum [:pick \$d 7 11]]}; " +
            ":local a ((14 - \$mo) / 12); :local yy (\$y + 4800 - \$a); :local mm (\$mo + 12 * \$a - 3); " +
            ":put (\$dd + ((153 * \$mm + 2) / 5) + 365 * \$yy + (\$yy / 4) - (\$yy / 100) + (\$yy / 400) - 32045)"
        val j = execRetry(julianCmd, "2461334")
        check("julian v6 (pick 2-arg) = 2461334", j.contains("2461334"), "out='${j.take(60)}'")
        // profil on-login
        execRetry("/ip hotspot user profile add name=zz-ol on-login=\":global zzol 1\" on-logout=\":global zzolo 2\"", "")
        var zol: M2Message? = null
        repeat(4) {
            if (zol == null) {
                zol = sess.getAllRows(listOf(63, 3), withStats = true).firstOrNull { it.str(0x1) == "zz-ol" }
                if (zol == null) Thread.sleep(1000)
            }
        }
        check("profil zz-ol v6 terbaca", zol != null)
        if (zol != null) {
            val li = zol!!.fields.firstOrNull { (it.value as? M2Value.Str)?.s?.contains("zzol 1") == true }
            val lo = zol!!.fields.firstOrNull { (it.value as? M2Value.Str)?.s?.contains("zzolo 2") == true }
            check("ON-LOGIN v6 = 0x11", li?.key == 0x11, li?.let { "0x${it.key.toString(16).uppercase()}" } ?: "tidak ada")
            check("ON-LOGOUT v6 = 0x12", lo?.key == 0x12, lo?.let { "0x${it.key.toString(16).uppercase()}" } ?: "tidak ada")
        }
        execRaw("/ip hotspot user profile remove [find name=zz-ol]")
        sess.closeTerminal(sid)
    } finally {
        sess.close()
    }
    println("\n== HASIL diag v6: $pass/$total PASS ==")
}
