import tik.foundation.winbox.*

// Isolasi FAIL install-script: add vs get-by-name vs get-by-find vs escaping quote.
fun main(args: Array<String>) {
    val (host, port) = args[0].split(":").let { it[0] to it[1].toInt() }
    val sess = WinboxSession(host, port, connectTimeoutMs = 8000)
    sess.connect()
    sess.login(args[1], args[2])
    try {
        val sid = sess.openTerminal()
        check(sess.terminalLogin(sid, args[1], args[2])) { "login terminal gagal" }
        fun exec(cmd: String): String {
            val out = sess.cleanTerminalOutput(sess.terminalExec(sid, cmd, 20000), cmd).trim()
            println("> $cmd\n  => ${out.ifBlank { "(kosong)" }}")
            return out
        }
        exec("/system script remove [find name=zz-esc]")
        exec("/system script remove [find name=zz-esc2]")
        // 1) source TANPA quote di dalam
        exec("/system script add name=zz-esc source=\":global zzescrun 1\"")
        exec(":put [/system script get [find name=zz-esc] source]")
        exec(":put [/system script get zz-esc source]")
        // 2) source DENGAN quote ter-escape
        exec("/system script add name=zz-esc2 source=\":global zzq; :set zzq \\\"ZZESC-OK\\\"\"")
        exec(":put [/system script get [find name=zz-esc2] source]")
        exec("/system script run zz-esc2")
        exec(":put \$zzq")
        exec("/system script remove [find name=zz-esc]")
        exec("/system script remove [find name=zz-esc2]")
        sess.closeTerminal(sid)
    } finally {
        sess.close()
    }
}
