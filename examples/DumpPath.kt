import tik.foundation.winbox.*
import java.io.File

// Dump generik: semua field dari path yang diberikan.
fun main(args: Array<String>) {
    val (host, port) = args[0].split(":").let { it[0] to it[1].toInt() }
    val path = args[3].split(",").map { it.trim().toInt() }
    val outFile = args[4]
    val sess = WinboxSession(host, port, connectTimeoutMs = 8000)
    sess.connect()
    sess.login(args[1], args[2])
    val sb = StringBuilder()
    try {
        val rows = sess.getAllRows(path, withStats = true)
        sb.appendLine("Path $path: ${rows.size} rows (withStats=true)")
        for ((i, r) in rows.withIndex()) {
            sb.appendLine("\n-- row $i --")
            for (f in r.fields.sortedBy { it.key }) {
                val v = when (val x = f.value) {
                    is M2Value.Str -> "Str(\"${x.s.take(60)}\")"
                    is M2Value.U8 -> "U8(${x.v})"
                    is M2Value.U32 -> "U32(${x.v})"
                    is M2Value.Bool -> "Bool(${x.v})"
                    is M2Value.Raw -> "Raw(${x.b.size}B: ${x.b.take(6).joinToString("") { "%02X".format(it) }}...)"
                    is M2Value.U32Array -> "U32Array(${x.vs})"
                    is M2Value.StrArray -> "StrArray(${x.vs})"
                    is M2Value.MsgArray -> "MsgArray(${x.vs.size} items)"
                    else -> x.toString().take(60)
                }
                sb.appendLine("  0x${f.key.toString(16).uppercase().padStart(5,'0')} = $v")
            }
        }
    } finally {
        sess.close()
    }
    File(outFile).writeText(sb.toString())
    println("Wrote $outFile (${sb.length} chars)")
}
