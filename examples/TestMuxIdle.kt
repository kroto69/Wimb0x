import tik.foundation.winbox.*

// Regresi: reader mux MATI setelah 15 dtk idle (SocketTimeoutException
// dianggap socket rusak). Tes: baca → idle 18 dtk → baca lagi harus OK.
// Usage: TestMuxIdleKt <host:port> <user> <pass>
fun main(args: Array<String>) {
    val (host, port) = args[0].split(":").let { it[0] to it[1].toInt() }
    var failures = 0
    fun check(name: String, cond: Boolean) {
        println("${if (cond) "PASS" else "FAIL"}: $name")
        if (!cond) failures++
    }

    val s = WinboxSession(host, port, connectTimeoutMs = 8000)
    s.connect(); s.login(args[1], args[2]); s.enableMux()
    try {
        val n1 = s.getAllRows(listOf(20, 1)).size
        check("baca awal ok ($n1 baris)", n1 > 0)
        println("idle 18 detik (melewati soTimeout 15 dtk)...")
        Thread.sleep(18_000)
        check("reader masih hidup setelah idle", s.isMuxEnabled)
        val t = System.currentTimeMillis()
        val n2 = s.getAllRows(listOf(20, 1)).size
        val ms = System.currentTimeMillis() - t
        check("baca setelah idle ok ($n2 baris, ${ms}ms)", n2 == n1 && ms < 10_000)
    } catch (t: Throwable) {
        failures++
        println("FAIL: exception ${t.javaClass.simpleName}: ${t.message}")
    } finally {
        s.close()
    }
    println(if (failures == 0) "SEMUA LOLOS" else "$failures GAGAL")
    if (failures > 0) kotlin.system.exitProcess(1)
}
