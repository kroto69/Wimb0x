import tik.foundation.winbox.*
import java.io.File

// DiffDump HS User Profile [63,3]: buat zz-test → dump → hapus.
fun main(args: Array<String>) {
    val (host, port) = args[0].split(":").let { it[0] to it[1].toInt() }
    val sess = WinboxSession(host, port, connectTimeoutMs = 8000)
    sess.connect()
    sess.login(args[1], args[2])
    val sb = StringBuilder()
    try {
        val sid = sess.openTerminal()
        check(sess.terminalLogin(sid, args[1], args[2])) { "gagal" }
        fun exec(cmd: String) = sess.cleanTerminalOutput(sess.terminalExec(sid, cmd, 12000), cmd)
        exec("/ip hotspot user profile add name=zz-test rate-limit=3M/7M session-timeout=2h idle-timeout=17m keepalive-timeout=4m shared-users=9")
        Thread.sleep(1000)
        val rows = sess.getAllRows(listOf(63, 3), withStats = true)
        for ((i, r) in rows.withIndex()) {
            val nm = r.str(0x1) ?: continue
            sb.appendLine("\n-- $nm (row $i) --")
            for (f in r.fields.sortedBy { it.key }) {
                val v = when (val x = f.value) {
                    is M2Value.Str -> "Str(\"${x.s.take(60)}\")"
                    is M2Value.U8 -> "U8(${x.v})"
                    is M2Value.U32 -> "U32(${x.v})"
                    is M2Value.Bool -> "Bool(${x.v})"
                    is M2Value.Raw -> "Raw(${x.b.size}B)"
                    is M2Value.U32Array -> "U32Array(${x.vs})"
                    else -> x.toString().take(60)
                }
                sb.appendLine("  0x${f.key.toString(16).uppercase().padStart(5,'0')} = $v")
            }
        }
        exec("/ip hotspot user profile remove [find name=zz-test]")
        sess.closeTerminal(sid)
    } finally {
        sess.close()
    }
    File(args[3]).writeText(sb.toString())
    println(sb.toString())
}
