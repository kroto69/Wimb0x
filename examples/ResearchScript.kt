import tik.foundation.winbox.*

// Riset script auto-remove:
// 1. Set on-login di profil default via terminal → dump [63,3] cari key-nya.
// 2. Tes fungsi tanggal RouterOS di terminal.
fun main(args: Array<String>) {
    val (host, port) = args[0].split(":").let { it[0] to it[1].toInt() }
    val sess = WinboxSession(host, port, connectTimeoutMs = 8000)
    sess.connect()
    sess.login(args[1], args[2])
    try {
        val sid = sess.openTerminal()
        check(sess.terminalLogin(sid, args[1], args[2])) { "gagal login terminal" }
        fun exec(cmd: String): String {
            val out = sess.cleanTerminalOutput(sess.terminalExec(sid, cmd, 12000), cmd)
            println("> $cmd\n  => ${out.ifBlank { "(kosong)" }}")
            return out
        }
        // --- Tes tanggal ---
        exec(":put [/system clock get date]")
        exec(":put [/system clock get time]")
        exec(":put ([/system clock get date] + 3d)")
        // --- on-login: buat profil tes dengan on-login unik ---
        exec("""/ip hotspot user profile add name=zz-ol on-login=":log info \"ZZOL-MARKER\"""""")
        Thread.sleep(800)
        sess.closeTerminal(sid)
        // Dump [63,3], cari ZZOL-MARKER
        val rows = sess.getAllRows(listOf(63, 3), withStats = true)
        for (r in rows) {
            if (r.str(0x1) != "zz-ol") continue
            println("\n-- zz-ol fields --")
            for (f in r.fields.sortedBy { it.key }) {
                val v = when (val x = f.value) {
                    is M2Value.Str -> "Str(\"${x.s.take(50)}\")"
                    is M2Value.U8 -> "U8(${x.v})"
                    is M2Value.U32 -> "U32(${x.v})"
                    is M2Value.Bool -> "Bool(${x.v})"
                    else -> "..."
                }
                println("  0x${f.key.toString(16).uppercase().padStart(5,'0')} = $v")
            }
        }
        // cleanup
        val sid2 = sess.openTerminal()
        check(sess.terminalLogin(sid2, args[1], args[2])) { "gagal login 2" }
        sess.cleanTerminalOutput(sess.terminalExec(sid2, "/ip hotspot user profile remove [find name=zz-ol]", 10000), "rm")
        sess.closeTerminal(sid2)
        println("cleanup ok")
    } finally {
        sess.close()
    }
}
