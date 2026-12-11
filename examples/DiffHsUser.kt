import tik.foundation.winbox.*

// DiffDump HS User [63,1]: buat user zz-u1 dengan limit → dump → hapus.
fun main(args: Array<String>) {
    val (host, port) = args[0].split(":").let { it[0] to it[1].toInt() }
    val sess = WinboxSession(host, port, connectTimeoutMs = 8000)
    sess.connect()
    sess.login(args[1], args[2])
    try {
        val sid = sess.openTerminal()
        check(sess.terminalLogin(sid, args[1], args[2])) { "gagal" }
        fun exec(cmd: String) = sess.cleanTerminalOutput(sess.terminalExec(sid, cmd, 12000), cmd)
        exec("/ip hotspot user add name=zz-u1 password=zzpass profile=default limit-uptime=5h limit-bytes-in=1000000 limit-bytes-out=2000000 limit-bytes-total=3000000")
        Thread.sleep(1000)
        val rows = sess.getAllRows(listOf(63, 1), withStats = true)
        for ((i, r) in rows.withIndex()) {
            val nm = r.str(0x1) ?: "?"
            println("\n-- $nm (row $i) --")
            for (f in r.fields.sortedBy { it.key }) {
                val v = when (val x = f.value) {
                    is M2Value.Str -> "Str(\"${x.s.take(50)}\")"
                    is M2Value.U8 -> "U8(${x.v})"
                    is M2Value.U32 -> "U32(${x.v})"
                    is M2Value.Bool -> "Bool(${x.v})"
                    is M2Value.Raw -> "Raw(${x.b.size}B: ${x.b.take(6).joinToString("") { "%02X".format(it) }})"
                    is M2Value.U64 -> "U64(${x.v})"
                    else -> x.toString().take(50)
                }
                println("  0x${f.key.toString(16).uppercase().padStart(5,'0')} = $v")
            }
        }
        exec("/ip hotspot user remove [find name=zz-u1]")
        sess.closeTerminal(sid)
    } finally {
        sess.close()
    }
}
