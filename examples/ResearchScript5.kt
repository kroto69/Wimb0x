import tik.foundation.winbox.*

// Tes terakhir riset: SCHEDULER mengeksekusi remover beneran (v7).
// Pasang script zz-rm2 + scheduler 30 dtk → user exp kemarin harus hilang sendiri.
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
    fun user(nm: String): M2Message? =
        sess.getAllRows(listOf(63, 1)).firstOrNull { it.str(0x1) == nm }
    try {
        val sid = sess.openTerminal()
        check("terminal login", sess.terminalLogin(sid, args[1], args[2]))
        fun exec(cmd: String): String =
            sess.cleanTerminalOutput(sess.terminalExec(sid, cmd, 20000), cmd).trim()
        // bersihkan sisa & pasang script + scheduler tes
        exec("/system scheduler remove [find name=zz-sch2]")
        exec("/system script remove [find name=zz-rm2]")
        val src = HotspotExpiry.escapeForQuotedString(HotspotExpiry.removerScript())
        exec("/system script add name=zz-rm2 source=\"$src\"")
        exec("/system scheduler add name=zz-sch2 interval=30s on-event=zz-rm2")
        val srcBack = exec(":put [/system script get zz-rm2 source]")
        check("script remover terpasang utuh", srcBack.contains("WIMB0X-AUTOREMOVE") && srcBack.length > 400,
            "len=${srcBack.length}")
        // user korban + user aman
        sess.addHsUser(HsUserInput(name = "zz-schexp", password = "zz", comment = "exp:2461333;"))
        sess.addHsUser(HsUserInput(name = "zz-schaman", password = "zz", comment = "exp:2461335;"))
        Thread.sleep(500)
        check("user tes dibuat", user("zz-schexp") != null && user("zz-schaman") != null)
        // tunggu scheduler bekerja (interval 30 dtk, beri 100 dtk)
        var gone = false
        repeat(10) {
            if (!gone) {
                Thread.sleep(10000)
                gone = user("zz-schexp") == null
                println("  ...cek ${it + 1}: zz-schexp ${if (gone) "HILANG" else "masih ada"}")
            }
        }
        check("scheduler menghapus user exp lewat", gone)
        check("user exp besok TIDAK ikut terhapus", user("zz-schaman") != null)
        val rc = exec(":put [/system scheduler get zz-sch2 run-count]")
        check("run-count scheduler >= 1", (rc.toIntOrNull() ?: 0) >= 1, "run-count=$rc")
        // cleanup
        exec("/system scheduler remove [find name=zz-sch2]")
        exec("/system script remove [find name=zz-rm2]")
        user("zz-schaman")?.let { r ->
            r.fields.firstOrNull { it.key == 0xFE0001 }?.let { sess.removeHsUser(it) }
        }
        sess.closeTerminal(sid)
    } finally {
        sess.close()
    }
    println("\n== HASIL scheduler: $pass/$total PASS ==")
}
