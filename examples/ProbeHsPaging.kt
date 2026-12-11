import tik.foundation.winbox.*

// Investigasi: kenapa getAllRows [63,14] cuma dapat 1 baris padahal ada 2?
fun main(args: Array<String>) {
    val (host, port) = args[0].split(":").let { it[0] to it[1].toInt() }
    val sess = WinboxSession(host, port, connectTimeoutMs = 8000)
    sess.connect()
    sess.login(args[1], args[2])
    try {
        val sid = sess.openTerminal()
        check(sess.terminalLogin(sid, args[1], args[2])) { "gagal" }
        fun exec(cmd: String) = sess.cleanTerminalOutput(sess.terminalExec(sid, cmd, 12000), cmd)
        exec("/ip hotspot user profile add name=zz-test2 rate-limit=3M/7M")
        Thread.sleep(1000)

        for (attempt in 1..3) {
            val rows = sess.getAllRows(listOf(63, 14))
            println("getAllRows attempt $attempt: ${rows.map { it.str(0xFE0010) }}")
            Thread.sleep(1000)
        }
        // Coba legacy
        try {
            val legacy = sess.getAllLegacy(listOf(63, 14))
            println("getAllLegacy: ${legacy != null}")
        } catch (e: Exception) {
            println("getAllLegacy: ${e.message?.take(50)}")
        }
        exec("/ip hotspot user profile remove [find name=zz-test2]")
        exec("/ip hotspot user profile remove [find name=zz-test]")
        sess.closeTerminal(sid)
    } finally {
        sess.close()
    }
}
