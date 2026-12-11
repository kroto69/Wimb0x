package tik.foundation.winbox

/**
 * Wrapper fitur tingkat tinggi di atas [WinboxSession]: Hotspot Active [63,13]
 * dan Logs [3,4]. Keduanya terverifikasi LIVE 2026-10-15 ke RB750Gr3
 * (definisi dari `roteros.jg`/`hotspot.jg`; lihat WINBOX-PROTOCOL.md §7).
 *
 * CATATAN desain:
 * - `getAllRows()` sadar-mode: jalur EC-SRP5 pakai [crud], jalur legacy
 *   pakai [WinboxSession.getAllLegacy]. Ini hanya untuk baca (GET_ALL);
 *   add/set/remove yang sadar-mode masih pekerjaan terpisah.
 * - IPv4 disimpan router sebagai u32 **octet-LSB** (oktet pertama = byte
 *   paling rendah; sesuai encoder webfig master.js) — mis. 192.168.88.1 =
 *   0x0158A8C0. Lihat [formatIpv4U32].
 */

/** Satu baris /ip hotspot active — read-only. */
data class HotspotActiveUser(
    /** nama login (field 0x1) */
    val user: String,
    /** IP client, dotted-quad (field 0x2, u32 octet-LSB) */
    val address: String,
    /** durasi sesi dalam detik (field 0x3) */
    val uptimeSec: Long,
    /** MAC client (field 0xb, raw 6 byte) */
    val mac: String,
    /** server hotspot (field 0x12, u8) — bisa null */
    val server: Int?,
    /** cara login, mis. "http-chap"/"mac" (field 0x13) — bisa null */
    val loginBy: String?,
)

/** Satu baris /log — read-only. */
data class LogEntry(
    /** waktu unix (field 0x1) */
    val timeUnix: Long,
    /** nama buffer, mis. "memory" (field 0x2) — bisa null */
    val buffer: String?,
    /** topik (field 0x4, u32[]) */
    val topics: List<Long>,
    /** isi pesan (field 0x3) */
    val message: String,
    /** info akun (field 0x5, v7 baris account) — live 2026-10-17 */
    val accountInfo: String? = null,
)

/** Ambil integer tak peduli lebar wire-nya (u8 vs u32 — bit 0 tipe M2). Public sejak 2026-10-16. */
fun M2Message.uint(key: Int): Long? = u32(key) ?: u8(key)?.toLong()

/** u32 octet-LSB → "a.b.c.d". */
fun formatIpv4U32(v: Long): String =
    listOf(v, v shr 8, v shr 16, v shr 24)
        .joinToString(".") { (it and 0xFF).toString() }

/** 6 byte → "DC:2C:6E:66:44:61" (uppercase ala WinBox). */
fun formatMac(b: ByteArray): String =
    if (b.size == 6) b.joinToString(":") { "%02X".format(it) }
    else b.joinToString("") { "%02x".format(it) }

/** Alias — 🟡. */
fun macToString(b: ByteArray): String = formatMac(b)

/** Alias — 🟡 (u32 octet-LSB → "a.b.c.d"). */
fun ipU32ToString(v: Long): String = formatIpv4U32(v)

/**
 * Netmask u32 → prefix length — 🟡 belum live-test.
 * Kebalikan [prefixToNetmaskU32].
 *
 * Terima dua format (karena sumber data bisa beda):
 * - octet-LSB (dari [prefixToNetmaskU32]): mis. 16777215 (0xFFFFFF) → 24
 * - network byte order: mis. 0xFFFFFF00 → 24, 0xFFFF0000 → 16
 *
 * Validasi kontigu: nilai aneh seperti 0xFF00FF00 → null (bukan /16 diam-diam).
 * Return null bila tidak kontigu di kedua format.
 */
fun netmaskU32ToPrefix(mask: Long): Int? {
    val m = mask and 0xFFFFFFFFL
    // Coba format octet-LSB dulu (bit-1 di posisi rendah berurutan)
    var count = 0
    var tmp = m
    while (tmp != 0L) {
        count += (tmp and 1L).toInt()
        tmp = tmp ushr 1
    }
    val expectedLsb = if (count == 32) 0xFFFFFFFFL else (1L shl count) - 1
    if (m == expectedLsb) return count

    // Coba format network order (bit-1 di posisi tinggi berurutan)
    var prefix = 0
    var bit = 0x80000000L
    while (bit != 0L && (m and bit) != 0L) {
        prefix++
        bit = bit ushr 1
    }
    // Sisa bit harus nol semua (kontigu)
    val remaining = m and ((1L shl (32 - prefix)) - 1)
    if (remaining == 0L) return prefix

    return null
}

/**
 * Ekstrak baris dari response GET_ALL — pure, bisa dites offline.
 * Baris ada di MsgArray key 0xFE0002.
 */
fun extractRows(resp: M2Message): List<M2Message> =
    (resp.fields.firstOrNull { it.key == 0xFE0002 }?.value as? M2Value.MsgArray)?.vs
        ?: emptyList()

/**
 * Ekstrak continuation token dari response — pure, bisa dites offline.
 * Return Pair(contU32, contRaw), null bila tidak ada (halaman terakhir).
 */
fun extractContinuation(resp: M2Message): Pair<M2Field?, M2Field?> {
    val contU32 = resp.fields.firstOrNull { it.key == 0xFE0003 && it.value is M2Value.U32 }
    val contRaw = resp.fields.firstOrNull { it.key == 0xFE0015 && it.value is M2Value.Raw }
    return contU32 to contRaw
}

/**
 * Baca semua baris (GET_ALL) dari handler path, sadar-mode sesi — 🟡 paging belum live-test.
 *
 * Menangani paging: bila response mengandung continuation key 0xFE0003 (u32)
 * atau 0xFE0015 (raw), kirim request baru dengan key tersebut (PROTOCOL.md §6).
 */
fun WinboxSession.getAllRows(handlerPath: List<Int>, withStats: Boolean = false): List<M2Message> {
    val allRows = mutableListOf<M2Message>()
    var contU32: M2Field? = null
    var contRaw: M2Field? = null

    do {
        val extra = listOfNotNull(contU32, contRaw)
        val resp = if (sessionMode.startsWith("EC-SRP5")) {
            crud(handlerPath, CMD_GET_ALL.toLong(), extra, withStats = withStats)
        } else {
            getAllLegacy(handlerPath, withStats = withStats, extra = extra)
                ?: throw WinboxException("legacy getall timeout: $handlerPath")
        }
        allRows += extractRows(resp)

        // Cek continuation keys untuk paging
        val (u32, raw) = extractContinuation(resp)
        contU32 = u32
        contRaw = raw
        // Jangan loop forever — batasi 100 halaman
        if (allRows.size > 100 * 255) break
    } while (contU32 != null || contRaw != null)

    return allRows
}

/**
 * Baca singleton (GET_SINGLETON 0xFE000D) — untuk objek tunggal seperti
 * /system identity, /system resource. Return null kalau tidak ada.
 */
fun WinboxSession.getSingleton(handlerPath: List<Int>): M2Message? {
    return try {
        val resp = if (sessionMode.startsWith("EC-SRP5")) {
            crud(handlerPath, CMD_GET_SINGLETON.toLong())
        } else {
            // legacy: coba getAll, ambil baris pertama
            getAllLegacy(handlerPath)?.let { legacyResp ->
                val rows = (legacyResp.fields.firstOrNull { it.key == 0xFE0002 }?.value as? M2Value.MsgArray)?.vs
                return rows?.firstOrNull()
            }
            return null
        }
        // response singleton: fields langsung di root, atau dalam MsgArray 1 elemen
        val asArray = (resp.fields.firstOrNull { it.key == 0xFE0002 }?.value as? M2Value.MsgArray)?.vs?.firstOrNull()
        asArray ?: resp
    } catch (_: Exception) {
        null
    }
}

/** Parse satu baris mentah → [HotspotActiveUser]. Pure, bisa dites offline. */
fun parseHotspotRow(row: M2Message): HotspotActiveUser = HotspotActiveUser(
    user = row.str(m2Key(1, M2Ns.USER)) ?: "?",
    address = row.uint(m2Key(2, M2Ns.USER))?.let { formatIpv4U32(it) } ?: "?",
    uptimeSec = row.uint(m2Key(3, M2Ns.USER)) ?: 0L,
    mac = row.raw(m2Key(0x0B, M2Ns.USER))?.let { formatMac(it) } ?: "?",
    server = row.u8(m2Key(0x12, M2Ns.USER)),
    loginBy = row.str(m2Key(0x13, M2Ns.USER)),
)

/** Parse satu baris mentah → [LogEntry]. Pure, bisa dites offline. */
fun parseLogRow(row: M2Message): LogEntry = LogEntry(
    timeUnix = row.uint(m2Key(1, M2Ns.USER)) ?: 0L,
    buffer = row.str(m2Key(2, M2Ns.USER)),
    topics = row.u32Array(m2Key(4, M2Ns.USER)) ?: emptyList(),
    message = row.str(m2Key(3, M2Ns.USER)) ?: "",
    accountInfo = row.str(m2Key(5, M2Ns.USER)),
)

/**
 * Daftar user hotspot yang sedang aktif ([63,13]).
 * Live 2026-10-15: 6 user kebaca (field 0x1=user, 0x2=IP, 0x3=uptime,
 * 0xb=MAC, 0x12=server, 0x13=login-by).
 */
fun WinboxSession.getHotspotActive(): List<HotspotActiveUser> =
    getAllRows(listOf(63, 13)).map { parseHotspotRow(it) }

/**
 * Seluruh log router ([3,4]), sudah terurut dari router.
 * Live 2026-10-15: 316 baris (field 0x1=time u32, 0x2=buffer, 0x3=message,
 * 0x4=topics u32[]).
 */
fun WinboxSession.getLogs(): List<LogEntry> =
    getAllRows(listOf(3, 4)).map { parseLogRow(it) }

/**
 * Info SFP DDM native via [20,0] dengan withStats=true.
 * Live-verified 2026-10-20 (v7 RB4011, sfp-sfpplus1): field 0x459-0x463, 0x455, 0x40D.
 * Tanpa terminal — full native WinBox.
 */
fun WinboxSession.getSfpInfo(interfaceName: String): SfpInfo? {
    val row = getAllRows(listOf(20, 0), withStats = true)
        .firstOrNull { it.str(InterfaceFields.NAME) == interfaceName }
        ?: return null
    return parseSfpRow(interfaceName, row)
}

/** Parse satu baris [20,0] (withStats) menjadi SfpInfo — pure. */
fun parseSfpRow(iface: String, r: M2Message): SfpInfo? {
    val vendor = r.str(InterfaceFields.SFP_VENDOR_NAME) ?: return null
    // Daya optik (RX & TX) adalah u32 SIGNED dalam satuan 0.001 dBm:
    // 0xFFFFDDF2 = -8714 → -8.714 dBm. TX sempat dibaca unsigned mentah
    // (bug laporan juragan 2026-10-20: tampil 4294961.34 dBm, seharusnya
    // -5.96 dBm untuk raw 4294961336).
    fun signedDbm(raw: Long?): Double? = raw?.let {
        if (it > 0x7FFFFFFFL) (it - 0x100000000L) / 1000.0 else it / 1000.0
    }
    return SfpInfo(
        interfaceName = iface,
        type = null, // tidak di tabel; dari terminal bila perlu
        connectorType = null,
        vendorName = vendor,
        vendorPartNumber = r.str(InterfaceFields.SFP_VENDOR_PN),
        vendorSerial = r.str(InterfaceFields.SFP_VENDOR_SERIAL),
        wavelength = r.uint(InterfaceFields.SFP_WAVELENGTH)?.let { "${it / 100.0}nm" },
        linkLengthSm = r.uint(InterfaceFields.SFP_LINK_LEN_M)?.let { "${it / 1000.0}km" },
        temperatureC = r.uint(InterfaceFields.SFP_TEMPERATURE)?.toDouble(),
        supplyVoltageV = r.uint(InterfaceFields.SFP_VOLTAGE)?.let { it / 1000.0 },
        txBiasCurrentMa = r.uint(InterfaceFields.SFP_TX_BIAS)?.toDouble(),
        txPowerDbm = signedDbm(r.uint(InterfaceFields.SFP_TX_POWER)),
        rxPowerDbm = signedDbm(r.uint(InterfaceFields.SFP_RX_POWER)),
        rxLoss = r.bool(InterfaceFields.SFP_RX_LOSS),
        txFault = r.bool(InterfaceFields.SFP_TX_FAULT),
        modulePresent = true, // ada vendor = modul kepasang
    )
}
