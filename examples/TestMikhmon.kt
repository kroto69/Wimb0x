import tik.foundation.winbox.*

// Live test CRUD HS User Profile [63,3] + User limit [63,1] (Mikhmon foundation).
fun main(args: Array<String>) {
    val (host, port) = args[0].split(":").let { it[0] to it[1].toInt() }
    val sess = WinboxSession(host, port, connectTimeoutMs = 8000)
    sess.connect()
    sess.login(args[1], args[2])
    var pass = 0; var fail = 0
    fun check(name: String, cond: Boolean) {
        if (cond) { pass++; println("PASS: $name") } else { fail++; println("FAIL: $name") }
    }
    try {
        // 1. ADD profile
        val addRes = sess.addHsUserProfileResult(HsUserProfileInput(
            name = "zz-mikh", rateLimit = "2M/5M",
            sessionTimeoutSec = 3600, idleTimeoutSec = 900,
            keepaliveTimeoutSec = 180, sharedUsers = 3,
        ))
        check("add profile: $addRes", addRes is WriteResult.Ok)
        Thread.sleep(500)

        // 2. READ back
        val rows = sess.getAllRows(listOf(63, 3))
        val prof = rows.firstOrNull { it.str(0x1) == "zz-mikh" }
        check("profile terbaca", prof != null)
        if (prof != null) {
            check("rate-limit 2M/5M", prof.str(0x10) == "2M/5M")
            check("session-timeout 3600", prof.uint(0x2) == 3600L)
            check("idle-timeout 900", prof.uint(0x3) == 900L)
            check("keepalive 180", prof.uint(0xE) == 180L)
            check("shared-users 3", prof.uint(0xF) == 3L)
            val profId = prof.fields.first { it.key == 0xFE0001 }
            val profIdVal = prof.uint(0xFE0001)

            // 3. SET rate-limit
            val setRes = sess.setHsUserProfileResult(profId, HsUserProfileInput(rateLimit = "4M/8M"))
            check("set profile: $setRes", setRes is WriteResult.Ok)
            Thread.sleep(500)
            val after = sess.getAllRows(listOf(63, 3)).firstOrNull { it.str(0x1) == "zz-mikh" }
            check("rate-limit berubah 4M/8M", after?.str(0x10) == "4M/8M")

            // 4. ADD user dengan profile + limit
            val uRes = sess.addHsUserResult(HsUserInput(
                name = "zz-voucher1", password = "abc123",
                profileId = profIdVal,
                limitUptimeSec = 7200, limitBytesTotal = 500_000_000,
            ))
            check("add user: $uRes", uRes is WriteResult.Ok)
            Thread.sleep(500)
            val u = sess.getAllRows(listOf(63, 1)).firstOrNull { it.str(0x1) == "zz-voucher1" }
            check("user terbaca", u != null)
            if (u != null) {
                check("password terbaca", u.str(0x2) == "abc123")
                check("limit-uptime 7200", u.uint(0x1E) == 7200L)
                check("limit-bytes-total", u.u64(0x21)?.toLong() == 500_000_000L)
                // 5. REMOVE user
                val uId = u.fields.first { it.key == 0xFE0001 }
                check("remove user", sess.removeHsUserResult(uId) is WriteResult.Ok)
            }
            // 6. REMOVE profile
            Thread.sleep(300)
            check("remove profile", sess.removeHsUserProfileResult(profId) is WriteResult.Ok)
        }
        Thread.sleep(500)
        val gone = sess.getAllRows(listOf(63, 3)).none { it.str(0x1) == "zz-mikh" }
        check("profile bersih setelah remove", gone)
    } finally {
        sess.close()
    }
    println("\n=== $pass PASS, $fail FAIL ===")
    if (fail > 0) kotlin.system.exitProcess(1)
}
