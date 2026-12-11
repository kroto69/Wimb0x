package tik.foundation.winbox

/**
 * Alat diagnosa paging tabel besar (tugas 2026-10-22).
 *
 * [WinboxSession.probeGetAll] mengirim GET_ALL persis seperti [getAllRows],
 * tetapi mencatat detail tiap halaman + pesan susulan — TANPA mengubah
 * perilaku produksi getAllRows/requestRaw.
 *
 * JANGAN pakai untuk perbaikan bug; hanya untuk mengumpulkan fakta dari
 * router nyata (kasus: PPP secret [27,101] berhenti di 86 baris di R2/R3).
 */

/** Satu field meta top-level (selain 0xFE0002) untuk laporan probe. */
data class ProbeField(
    /** Key dalam hex, mis. "0xFE0003". */
    val keyHex: String,
    /** Tipe nilai: "U8", "U32", "Str", "Raw", "MsgArray", dll. */
    val type: String,
    /** Nilai; Raw ditampilkan sebagai hex ringkas (maks 32 byte). */
    val value: String,
)

/** Satu halaman respons GET_ALL. */
data class ProbePage(
    val index: Int,
    val rowCount: Int,
    /** Ukuran pesan M2 ter-encode (byte). */
    val payloadBytes: Int,
    /** Semua field top-level selain 0xFE0002 (data baris). */
    val metaFields: List<ProbeField>,
)

/**
 * Pesan susulan yang tiba dalam jendela follow-up setelah respons yang
 * cocok reqId-nya — dikumpulkan, TIDAK dibuang diam-diam (hipotesis 2).
 */
data class ProbeFollowUp(
    val reqId: Int?,
    val rowCount: Int,
    val payloadBytes: Int,
)

/** Hasil [WinboxSession.probeGetAll]. */
data class ProbeReport(
    val path: List<Int>,
    /** "EC-SRP5/AES" atau "legacy/MD5". */
    val mode: String,
    val pages: List<ProbePage>,
    val followUps: List<ProbeFollowUp>,
    val totalRows: Int,
)

/**
 * Format satu [M2Field] untuk laporan probe — murni, bisa dites offline.
 *
 * Aturan sensor password DITERAPKAN oleh pemanggil (ProbeTable), bukan di
 * sini — fungsi ini menampilkan apa adanya agar fakta tidak hilang.
 */
fun formatProbeField(f: M2Field): ProbeField {
    val keyHex = "0x" + f.key.toString(16).uppercase()
    return when (val v = f.value) {
        is M2Value.U8 -> ProbeField(keyHex, "U8", v.v.toString())
        is M2Value.U32 -> ProbeField(keyHex, "U32", v.v.toString())
        is M2Value.U64 -> ProbeField(keyHex, "U64", v.v.toString())
        is M2Value.Bool -> ProbeField(keyHex, "Bool", v.v.toString())
        is M2Value.Str -> ProbeField(keyHex, "Str", "\"${v.s}\"")
        is M2Value.Raw -> {
            val hex = v.b.take(32).joinToString("") { "%02x".format(it) }
            val suffix = if (v.b.size > 32) "…(${v.b.size}b)" else ""
            ProbeField(keyHex, "Raw", hex + suffix)
        }
        is M2Value.Addr6 -> {
            val hex = v.b.joinToString("") { "%02x".format(it) }
            ProbeField(keyHex, "Addr6", hex)
        }
        is M2Value.Embedded -> ProbeField(keyHex, "Embedded", "${v.msg.fields.size} fields")
        is M2Value.MsgArray -> ProbeField(keyHex, "MsgArray", "${v.vs.size} msgs")
        is M2Value.U32Array -> ProbeField(keyHex, "U32Array", v.vs.joinToString(","))
        is M2Value.StrArray -> ProbeField(keyHex, "StrArray", v.vs.joinToString(",") { "\"$it\"" })
        else -> ProbeField(keyHex, v::class.simpleName ?: "?", v.toString().take(64))
    }
}

/**
 * Jumlahkan baris dari halaman-halaman probe — murni, bisa dites offline.
 */
fun mergeProbePages(pages: List<ProbePage>): Int = pages.sumOf { it.rowCount }

/**
 * Ekstrak field meta top-level dari respons (semua selain 0xFE0002) —
 * murni, bisa dites offline.
 */
fun extractProbeMeta(resp: M2Message): List<ProbeField> =
    resp.fields
        .filter { it.key != 0xFE0002 }
        .map(::formatProbeField)
