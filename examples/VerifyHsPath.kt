import tik.foundation.winbox.*

// Verifikasi path user profile: add via terminal → cek [63,1], [63,3], [63,14].
fun main(args: Array<String>) {
    val (host, port) = args[0].split(":").let { it[0] to it[1].toInt() }
    val sess = WinboxSession(host, port, connectTimeoutMs = 8000)
    sess.connect()
    sess.login(args[1], args[2])
    try {
        val sid = sess.openTerminal()
        check(sess.terminalLogin(sid, args[1], args[2])) { "gagal" }
        fun exec(cmd: String) = sess.cleanTerminalOutput(sess.terminalExec(sid, cmd, 12000), cmd)
        fun names(path: List<Int>) = sess.getAllRows(path).map { it.str(0xFE0010) ?: it.str(0x1) }
        println("SEBELUM: [63,1]=${names(listOf(63,1))} [63,3]=${names(listOf(63,3))} [63,14]=${names(listOf(63,14))}")
        exec("/ip hotspot user profile add name=zz-verify rate-limit=3M/7M session-timeout=2h idle-timeout=17m keepalive-timeout=4m shared-users=9")
        Thread.sleep(1000)
        println("SESUDAH: [63,1]=${names(listOf(63,1))} [63,3]=${names(listOf(63,3))} [63,14]=${names(listOf(63,14))}")
        exec("/ip hotspot user profile remove [find name=zz-verify]")
        sess.closeTerminal(sid)
    } finally {
        sess.close()
    }
}
