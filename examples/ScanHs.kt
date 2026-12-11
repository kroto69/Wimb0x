import tik.foundation.winbox.*

// Scan [63,0..20] — petakan semua tabel hotspot.
fun main(args: Array<String>) {
    val (host, port) = args[0].split(":").let { it[0] to it[1].toInt() }
    val sess = WinboxSession(host, port, connectTimeoutMs = 8000)
    sess.connect()
    sess.login(args[1], args[2])
    try {
        for (p in 0..20) {
            val path = listOf(63, p)
            try {
                val rows = sess.getAllRows(path)
                val names = rows.mapNotNull { it.str(0xFE0010) ?: it.str(0x1) }.take(3)
                println("[$path]: ${rows.size} rows | names=$names")
            } catch (e: Exception) {
                println("[$path]: ERR ${e.message?.take(40)}")
            }
        }
    } finally {
        sess.close()
    }
}
