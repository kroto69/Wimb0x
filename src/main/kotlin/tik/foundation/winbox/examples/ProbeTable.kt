package tik.foundation.winbox.examples

import tik.foundation.winbox.ProbeField
import tik.foundation.winbox.ProbeReport
import tik.foundation.winbox.WinboxSession

/**
 * Alat diagnosa paging tabel besar — dijalankan dari laptop/PC, BUKAN dari app.
 *
 * Usage:
 *   java -cp <classpath> tik.foundation.winbox.examples.ProbeTableKt \
 *     <host> <user> <pass> <path> [port]
 *
 * Contoh:
 *   ... 192.168.88.1 admin secret 27,101
 *   ... 192.168.88.1 admin secret 27,101 8291
 *
 * Path 27,101 = PPP secret. Output disensor: password (key 0x2) dan field
 * bernama password tidak ditampilkan nilainya.
 *
 * JANGAN commit output yang berisi password ke repo publik.
 */

/** Key yang disensor nilainya (password PPP secret [27,101] = 0x2). */
private val REDACTED_KEYS = setOf(0x2)

/** Nama field yang disensor (case-insensitive, cocok substring). */
private val REDACTED_NAME_HINTS = listOf("password", "passwd", "secret")

private fun redact(f: ProbeField, path: List<Int>): ProbeField {
    val keyInt = f.keyHex.removePrefix("0x").toIntOrNull(16)
    // [27,101] key 0x2 = password — selalu sensor.
    if (path == listOf(27, 101) && keyInt != null && keyInt in REDACTED_KEYS) {
        return f.copy(value = "<redacted>")
    }
    return f
}

private fun printReport(r: ProbeReport, path: List<Int>) {
    println("=== ProbeTable ===")
    println("path : ${path.joinToString(",")}   mode: ${r.mode}")
    println("halaman: ${r.pages.size}   total baris: ${r.totalRows}")
    println()
    for (p in r.pages) {
        println("--- halaman ${p.index} ---")
        println("baris         : ${p.rowCount}")
        println("payload       : ${p.payloadBytes} byte (M2 ter-encode)")
        if (p.metaFields.isEmpty()) {
            println("meta          : (tidak ada field selain 0xFE0002)")
        } else {
            println("meta (selain 0xFE0002):")
            for (f in p.metaFields) {
                val rf = redact(f, path)
                println("  ${rf.keyHex.padEnd(10)} ${rf.type.padEnd(8)} ${rf.value}")
            }
        }
        println()
    }
    if (r.followUps.isEmpty()) {
        println("pesan susulan : (tidak ada dalam 600ms setelah respons cocok)")
    } else {
        println("pesan susulan (${r.followUps.size}):")
        for ((i, fu) in r.followUps.withIndex()) {
            println("  [$i] reqId=${fu.reqId} baris=${fu.rowCount} payload=${fu.payloadBytes}b")
        }
    }
    println()
    println("total baris akhir: ${r.totalRows}")
}

fun main(args: Array<String>) {
    if (args.size < 4) {
        System.err.println("Usage: ProbeTableKt <host> <user> <pass> <path> [port]")
        System.err.println("  path contoh: 27,101  (PPP secret)")
        return
    }
    val host = args[0]
    val user = args[1]
    val pass = args[2]
    val path = args[3].split(",").map { it.trim().toInt() }
    val port = args.getOrNull(4)?.toInt() ?: 8291

    val s = WinboxSession(host, port)
    try {
        s.connect()
        s.login(user, pass)
        println("login OK — mode: ${s.sessionMode}")
        println()
        val report = s.probeGetAll(path)
        printReport(report, path)
    } finally {
        s.close()
    }
}
