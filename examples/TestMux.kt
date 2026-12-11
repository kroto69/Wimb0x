import tik.foundation.winbox.*
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

// Live-test demultiplexer request paralel (WinboxSession.enableMux).
// Usage: TestMuxKt <host:port> <user> <pass>
// 1. Sekuensial: 6 getAllRows berurutan (tanpa mux) → catat waktu.
// 2. Paralel: enableMux, 6 thread bersamaan → catat waktu + verifikasi
//    jumlah baris sama dengan sekuensial (korelasi REQID benar).
// 3. Terminal dengan mux aktif (openTerminal + exec).
fun main(args: Array<String>) {
    val (host, port) = args[0].split(":").let { it[0] to it[1].toInt() }
    val user = args[1]; val pass = args[2]

    val tables = listOf(
        "identity" to listOf(24, 1),
        "resource" to listOf(24, 2),
        "iface" to listOf(20, 0),
        "hs-user" to listOf(63, 1),
        "queue" to listOf(20, 9),
        "ip-addr" to listOf(20, 1),
    )

    var failures = 0
    fun check(name: String, cond: Boolean) {
        println("${if (cond) "PASS" else "FAIL"}: $name")
        if (!cond) failures++
    }

    // ---------- 1. sekuensial tanpa mux ----------
    val seqCounts = mutableMapOf<String, Int>()
    val seqMs = kotlin.system.measureTimeMillis {
        val s = WinboxSession(host, port, connectTimeoutMs = 8000)
        s.connect(); s.login(user, pass)
        check("mux mati default", !s.isMuxEnabled)
        try {
            for ((name, path) in tables) {
                seqCounts[name] = s.getAllRows(path).size
            }
        } finally { s.close() }
    }
    println("sekuensial: ${seqMs}ms counts=$seqCounts")

    // ---------- 2. paralel dengan mux ----------
    val parCounts = mutableMapOf<String, Int>()
    val errors = AtomicInteger(0)
    val parMs = kotlin.system.measureTimeMillis {
        val s = WinboxSession(host, port, connectTimeoutMs = 8000)
        s.connect(); s.login(user, pass)
        s.enableMux()
        check("mux aktif setelah enableMux", s.isMuxEnabled)
        try {
            val latch = CountDownLatch(1)
            val threads = tables.map { (name, path) ->
                thread {
                    latch.await()
                    try {
                        val n = s.getAllRows(path).size
                        synchronized(parCounts) { parCounts[name] = n }
                    } catch (t: Throwable) {
                        errors.incrementAndGet()
                        println("  thread $name error: ${t.message}")
                    }
                }
            }
            latch.countDown() // start bersamaan
            threads.forEach { it.join(60_000) }
        } finally { s.close() }
    }
    println("paralel: ${parMs}ms counts=$parCounts errors=${errors.get()}")
    check("tidak ada error thread", errors.get() == 0)
    check("jumlah baris identik sekuensial vs paralel",
        tables.all { (name, _) -> seqCounts[name] == parCounts[name] })

    // ---------- 3. terminal dengan mux aktif ----------
    val s3 = WinboxSession(host, port, connectTimeoutMs = 8000)
    s3.connect(); s3.login(user, pass); s3.enableMux()
    try {
        val sid = s3.openTerminal()
        check("openTerminal ok (sid=$sid)", sid >= 0)
        // terminalLogin butuh password asli — hanya bila kredensial valid.
        val ok = s3.terminalLogin(sid, user, pass)
        check("terminalLogin ok", ok)
        if (ok) {
            val out = s3.terminalExec(sid, ":put \"MUXTEST\"")
            check("terminalExec berisi MUXTEST", out.contains("MUXTEST"))
        }
        s3.closeTerminal(sid)
    } finally { s3.close() }

    // ---------- 4. sesi tanpa mux tetap jalan (jalur subscriber) ----------
    val s4 = WinboxSession(host, port, connectTimeoutMs = 8000)
    s4.connect(); s4.login(user, pass)
    try {
        val n = s4.getAllRows(listOf(24, 1)).size
        check("tanpa mux tetap bisa baca (identity=$n)", n >= 0)
    } finally { s4.close() }

    println(if (failures == 0) "SEMUA LOLOS" else "$failures GAGAL")
    if (failures > 0) kotlin.system.exitProcess(1)
}
