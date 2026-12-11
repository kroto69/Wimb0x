package tik.foundation.winbox

import java.time.LocalDate

/**
 * Auto-expire voucher hotspot ala Mikhmon — riset live 2026-10-20 (ROS v6.49.19 + v7.24.4).
 *
 * Mekanisme (2 script RouterOS, dipasang app via terminal):
 *  1. **On-login** di profile voucher ([HsUserProfileFields.ON_LOGIN]): saat user login
 *     PERTAMA kali, tanggal kadaluarsa ditulis ke comment user sebagai penanda
 *     `exp:<julian>;` (julian = nomor hari, bebas format tanggal v6/v7).
 *     Login berikutnya tidak menimpa (idempoten — terbukti live).
 *  2. **Remover** di /system script + scheduler: hapus user bila penanda exp sudah
 *     lewat, ATAU counter uptime ≥ limit-uptime, ATAU bytes ≥ limit-bytes-total.
 *     User tanpa penanda & tanpa limit TIDAK disentuh: limit kosong di RouterOS
 *     bertipe `nil` (terbukti live), jadi guard `typeof` + `> 0` aman dari hapus massal.
 *
 * Masa aktif dihitung sejak login pertama (bukan sejak voucher dicetak) — sama seperti
 * Mikhmon, supaya voucher stok tidak hangus di laci.
 *
 * Status bukti: rumus julian akurat v6+v7 (2026-10-20 → 2461334), logika remover 4/4
 * skenario live lulus, logika on-login lulus via simulasi variabel $user, mekanisme
 * install script via terminal (add/escaping/run/remove) lulus, dan scheduler terbukti
 * mengeksekusi remover sendiri (user exp lewat hilang, user aman utuh). Satu-satunya
 * yang belum teruji: pemicu on-login oleh login hotspot beneran (butuh klien fisik).
 */
object HotspotExpiry {

    /** Awalan penanda kadaluarsa di comment user hotspot. */
    const val MARKER_PREFIX = "exp:"

    /** Penanda lengkap: `exp:<julian>;`. */
    fun marker(julianDay: Int): String = "$MARKER_PREFIX$julianDay;"

    /** Julian day number dari tanggal (JDN 2026-10-20 = 2461334). */
    fun julianOf(date: LocalDate): Int = (date.toEpochDay() + 2440588L).toInt()

    /** Kebalikan [julianOf] — untuk menampilkan tanggal exp di app. */
    fun dateOfJulian(julianDay: Int): LocalDate = LocalDate.ofEpochDay(julianDay - 2440588L)

    /** Ambil julian kadaluarsa dari comment user; null bila tidak ada/rusak. */
    fun parseExpiryJulian(comment: String?): Int? {
        if (comment == null) return null
        val start = comment.indexOf(MARKER_PREFIX)
        if (start < 0) return null
        val from = start + MARKER_PREFIX.length
        val end = comment.indexOf(';', from)
        if (end < 0) return null
        return comment.substring(from, end).toIntOrNull()
    }

    /** Tanggal kadaluarsa dari comment user; null bila user tidak punya penanda. */
    fun parseExpiryDate(comment: String?): LocalDate? =
        parseExpiryJulian(comment)?.let { dateOfJulian(it) }

    /**
     * Snippet RouterOS: hitung `:local today` (julian) dari jam router.
     * Menangani format tanggal v7 (ISO `2026-10-20`) dan v6 (`oct/20/2026`).
     * `date + Nd` di RouterOS menghasilkan interval, BUKAN tanggal — karena itu
     * konversi julian ini wajib.
     */
    const val JULIAN_SNIPPET: String =
        ":local d [/system clock get date]; :local y 0; :local mo 0; :local dd 0; " +
        ":if ([:pick \$d 4 5] = \"-\") do={:set y [:tonum [:pick \$d 0 4]]; :set mo [:tonum [:pick \$d 5 7]]; :set dd [:tonum [:pick \$d 8 10]]} " +
        "else={:local mn [:pick \$d 0 3]; :set mo (([:find \"janfebmaraprmayjunjulaugsepoctnovdec\" \$mn] / 3) + 1); :set dd [:tonum [:pick \$d 4 6]]; :set y [:tonum [:pick \$d 7 11]]}; " +
        ":local a ((14 - \$mo) / 12); :local yy (\$y + 4800 - \$a); :local mm (\$mo + 12 * \$a - 3); " +
        ":local today (\$dd + ((153 * \$mm + 2) / 5) + 365 * \$yy + (\$yy / 4) - (\$yy / 100) + (\$yy / 400) - 32045); "

    /**
     * Script on-login untuk profile voucher dengan masa aktif [validityDays] hari
     * sejak login pertama. Variabel `$user` disediakan RouterOS di konteks on-login.
     * Idempoten: tidak menimpa penanda yang sudah ada.
     */
    fun onLoginScript(validityDays: Int): String {
        require(validityDays > 0) { "validityDays harus > 0" }
        return ":local c [/ip hotspot user get [find name=\$user] comment]; " +
            ":if ([:typeof [:find \$c \"exp:\"]] = \"nil\") do={" + JULIAN_SNIPPET +
            "/ip hotspot user set [find name=\$user] comment=(\$c . \"exp:\" . (\$today + $validityDays) . \";\")}"
    }

    /**
     * Script remover (dipasang di /system script, dijalankan scheduler berkala).
     * Menghapus user hotspot yang: penanda exp lewat, limit-uptime tercapai,
     * atau limit-bytes-total tercapai. Sesi aktif user tersebut diputus dulu.
     */
    fun removerScript(): String =
        JULIAN_SNIPPET +
        ":foreach i in=[/ip hotspot user find] do={" +
        ":local nm [/ip hotspot user get \$i name]; :local c [/ip hotspot user get \$i comment]; :local rm false; " +
        ":local p [:find \$c \"exp:\"]; " +
        ":if ([:typeof \$p] != \"nil\") do={:local e [:find \$c \";\"]; " +
        ":if ([:typeof \$e] != \"nil\") do={:local ej [:tonum [:pick \$c (\$p + 4) \$e]]; " +
        ":if ([:typeof \$ej] = \"num\" and \$today > \$ej) do={:set rm true}}}; " +
        ":local lim [/ip hotspot user get \$i limit-uptime]; " +
        ":if ([:typeof \$lim] = \"time\" and \$lim > 0s) do={:if ([/ip hotspot user get \$i uptime] >= \$lim) do={:set rm true}}; " +
        ":local lb [/ip hotspot user get \$i limit-bytes-total]; " +
        ":if ([:typeof \$lb] = \"num\" and \$lb > 0) do={:if (([/ip hotspot user get \$i bytes-in] + [/ip hotspot user get \$i bytes-out]) >= \$lb) do={:set rm true}}; " +
        ":if (\$rm) do={/ip hotspot active remove [find user=\$nm]; /ip hotspot user remove \$i; :log warning (\"WIMB0X-AUTOREMOVE \" . \$nm)}}"

    /** Nama script remover di router. */
    const val REMOVER_SCRIPT_NAME = "wimb0x-autoremove"

    /** Nama scheduler remover di router. */
    const val REMOVER_SCHEDULER_NAME = "wimb0x-autoremove"

    /**
     * Escape script agar aman dibungkus string `"..."` pada perintah terminal,
     * mis. `/system script add ... source="..."`. Terbukti live 2026-10-20:
     * source tersimpan persis & bisa di-run.
     */
    fun escapeForQuotedString(script: String): String = buildString(script.length + 16) {
        for (ch in script) {
            when (ch) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                '$' -> append("\\\$")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> append(ch)
            }
        }
    }

    /** Perintah terminal: pasang/ganti script remover di /system script. */
    fun installRemoverCommand(): String =
        "/system script add name=$REMOVER_SCRIPT_NAME source=\"${escapeForQuotedString(removerScript())}\""

    /** Perintah terminal: pasang scheduler remover (interval mis. `1h`). */
    fun installSchedulerCommand(interval: String = "1h"): String =
        "/system scheduler add name=$REMOVER_SCHEDULER_NAME interval=$interval on-event=$REMOVER_SCRIPT_NAME"
}
