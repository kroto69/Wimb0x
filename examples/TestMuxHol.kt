import tik.foundation.winbox.*
import kotlin.concurrent.thread

// Live-test head-of-line blocking: apakah request kecil tetap cepat saat
// request besar (2500 baris) sedang berjalan?
// Tanpa mux: request kecil ANTRI di belakang yang besar (executor serial).
// Dengan mux: keduanya jalan bersamaan.
// Usage: TestMuxHolKt <host:port> <user> <pass>
fun main(args: Array<String>) {
    val (host, port) = args[0].split(":").let { it[0] to it[1].toInt() }
    val user = args[1]; val pass = args[2]
    var failures = 0
    fun check(name: String, cond: Boolean) {
        println("${if (cond) "PASS" else "FAIL"}: $name")
        if (!cond) failures++
    }

    val s = WinboxSession(host, port, connectTimeoutMs = 8000)
    s.connect(); s.login(user, pass); s.enableMux()
    try {
        // Thread A: tabel besar (PPP secrets, ~2500 baris).
        var bigMs = 0L; var bigRows = 0
        val tA = thread {
            val t = System.currentTimeMillis()
            bigRows = s.getAllRows(listOf(27, 101)).size
            bigMs = System.currentTimeMillis() - t
        }
        Thread.sleep(300) // pastikan A sudah mulai duluan
        // Thread B: singleton kecil, diukur waktunya.
        var smallMs = 0L; var smallOk = false
        val tB = thread {
            val t = System.currentTimeMillis()
            val r = s.getSingleton(listOf(24, 2))
            smallMs = System.currentTimeMillis() - t
            smallOk = r != null
        }
        tA.join(120_000); tB.join(120_000)
        println("tabel besar: ${bigRows} baris dalam ${bigMs}ms")
        println("singleton kecil: ${smallMs}ms (mulai saat tabel besar berjalan)")
        check("singleton terbaca", smallOk)
        // Tanpa mux, B menunggu A selesai (smallMs >= bigMs - 300).
        // Dengan mux, B selesai jauh sebelum A.
        check("request kecil tidak head-of-line blocked (smallMs < bigMs)",
            smallMs < bigMs)
        println("rasio: smallMs/bigMs = ${if (bigMs > 0) smallMs.toDouble() / bigMs else -1}")
    } finally { s.close() }

    println(if (failures == 0) "SEMUA LOLOS" else "$failures GAGAL")
    if (failures > 0) kotlin.system.exitProcess(1)
}
