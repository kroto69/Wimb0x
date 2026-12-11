import tik.foundation.winbox.*

// Cek profil zz-test masih ada? Print semua nama profil HS.
fun main(args: Array<String>) {
    val (host, port) = args[0].split(":").let { it[0] to it[1].toInt() }
    val sess = WinboxSession(host, port, connectTimeoutMs = 8000)
    sess.connect()
    sess.login(args[1], args[2])
    try {
        val rows = sess.getAllRows(listOf(63, 14))
        println("Profiles: ${rows.map { it.str(0xFE0010) }}")
        val sid = sess.openTerminal()
        check(sess.terminalLogin(sid, args[1], args[2])) { "gagal" }
        val cmd = "/ip hotspot user profile print count-only"
        println("count-only: ${sess.cleanTerminalOutput(sess.terminalExec(sid, cmd, 10000), cmd)}")
        sess.closeTerminal(sid)
    } finally {
        sess.close()
    }
}
