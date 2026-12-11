package tik.foundation.winbox

import tik.foundation.winbox.WinboxCrypto.decryptFrame
import tik.foundation.winbox.WinboxCrypto.deriveKeys
import tik.foundation.winbox.WinboxCrypto.encryptFrame
import tik.foundation.winbox.WinboxCrypto.md5
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * Sesi WinBox native (M2) di atas TCP 8291.
 *
 * - Login: EC-SRP5 (RouterOS ≥ 6.43); bila router diam ≥ 3 dtk → reconnect +
 *   fallback ke MD5 challenge-response (plaintext, sesuai referensi publik).
 * - Setelah login, semua frame terenkripsi AES-128-CBC (jalur baru).
 * - Korelasi request/response via SYS_REQID (1..255, wrap; 0 dicadangkan).
 *
 * CATATAN: handshake & kripto terverifikasi melawan implementasi referensi
 * (vektor tetap di SmokeTest), tetapi interop penuh BELUM diuji ke router fisik.
 */
class WinboxSession(
    private val host: String,
    private val port: Int = 8291,
    private val connectTimeoutMs: Int = 5000,
    private val readTimeoutMs: Int = 15000,
) : Closeable {

    companion object {
        /**
         * Batas antrean frame unsolicited (output terminal / push router).
         * Analog batas 32 pesan pending di TikApp 1.7.2 ("pending queue full,
         * dropping oldest"), tapi kebijakan buang di sini BERBEDA dan sengaja:
         * antrean ini menampung output terminal berurutan — yang dibuang
         * adalah frame TERBARU bila penuh, supaya awalan yang sudah diterima
         * tetap utuh dan berurutan untuk terminalExec. 1024 frame longgar
         * untuk pemakaian normal (konsumen menguras tiap 500 ms); batas ini
         * hanya menggigit bila konsumen berhenti membaca, supaya memori tak
         * tumbuh tanpa batas. offer() pada antrean berbatas tak pernah
         * memblokir, jadi reader thread tak bisa macet di sini.
         */
        const val UNSOLICITED_MAX = 1024

        /**
         * Batas per antrean respons: satu request hanya menunggu SATU respons;
         * apa pun di luar itu adalah duplikat/stale dari router dan dibuang.
         */
        const val PENDING_MAX = 8
    }

    private var socket: Socket? = null
    private var input: DataInputStream? = null
    private var output: DataOutputStream? = null
    private var keys: WinboxCrypto.StreamKeys? = null
    private var legacyMode = false
    private var legacySid: Long = -1
    private var reqId = 0
    private val srcId = 1

    // ---------- multiplexing request paralel ----------
    //
    // Pola sama seperti WinboxSubscriber: satu reader thread mendispatch tiap
    // frame masuk ke antrean per-SYS_REQID. Memungkinkan N request berjalan
    // bersamaan di satu socket (seperti client resmi).
    //
    // Diaktifkan eksplisit via enableMux() SETELAH login() — handshake memakai
    // baca langsung. Tanpa mux, perilaku lama (blocking per request)
    // dipertahankan; sesi milik WinboxSubscriber TIDAK mengaktifkannya
    // (ia punya reader sendiri).
    private val pendingMux = ConcurrentHashMap<Int, LinkedBlockingQueue<Result<M2Message>>>()
    // Berbatas (UNSOLICITED_MAX): dulu LinkedBlockingQueue() tanpa batas —
    // reader terus offer sementara tak ada yang membaca (mis. mux aktif tapi
    // app hanya requestRaw) → tumbuh tanpa batas. Lihat dispatchMuxMessage.
    private val unsolicitedMux = LinkedBlockingQueue<M2Message>(UNSOLICITED_MAX)
    @Volatile private var muxRunning = false
    private var muxReader: Thread? = null
    private val sendLock = Any()

    fun connect() {
        closeQuietly()
        val s = Socket()
        s.tcpNoDelay = true
        s.connect(InetSocketAddress(host, port), connectTimeoutMs)
        s.soTimeout = readTimeoutMs
        socket = s
        input = DataInputStream(s.getInputStream())
        output = DataOutputStream(s.getOutputStream())
    }

    val isConnected: Boolean get() = socket?.isConnected == true

    // ---------- handshake (tidak di-chunk) ----------

    private fun sendHandshake(payload: ByteArray) {
        requireNotNull(output) { "belum connect()" }
            .write(WinboxFrame.encodeHandshake(payload, WinboxFrame.TAG_ENCRYPTED))
    }

    /** Baca satu frame handshake → payload, atau null bila timeout. */
    private fun recvHandshake(timeoutMs: Int): ByteArray? {
        val s = requireNotNull(socket) { "belum connect()" }
        val inp = requireNotNull(input) { "belum connect()" }
        val old = s.soTimeout
        s.soTimeout = timeoutMs
        try {
            val len = inp.read()
            if (len < 0) return null
            val tag = inp.read()
            if (tag != WinboxFrame.TAG_ENCRYPTED) {
                throw WinboxException("tag handshake tak terduga: 0x${tag.toString(16)}")
            }
            val buf = ByteArray(len)
            readFully(inp, buf)
            return buf
        } catch (_: SocketTimeoutException) {
            return null
        } catch (_: EOFException) {
            return null
        } finally {
            s.soTimeout = old
        }
    }

    // ---------- login ----------

    /**
     * Login penuh. Melempar [WinboxException] bila kredensial salah / protokol gagal.
     */
    fun login(username: String, password: String) {
        try {
            loginEcSrp5(username, password)
        } catch (e: WinboxUnsupportedException) {
            // Router tua: sambung ulang dari nol, jalur legacy
            connect()
            loginLegacy(username, password)
            legacyMode = true
        }
    }

    private fun loginEcSrp5(username: String, password: String) {
        val init = EcSrp5.init()
        sendHandshake(EcSrp5.handshakePayload(username, init))
        val resp = recvHandshake(3000)
            ?: throw WinboxUnsupportedException("router diam — EC-SRP5 tak didukung?")
        if (resp.size != 49) {
            val txt = resp.toString(Charsets.UTF_8)
            throw WinboxException("login ditolak server: $txt")
        }
        val xWB = resp.copyOfRange(0, 32)
        val parityB = resp[32].toInt() and 0xFF
        val salt = resp.copyOfRange(33, 49)
        val sec = EcSrp5.processChallenge(init, xWB, parityB, salt, username, password)
        sendHandshake(sec.clientCc) // [32][0x06] + 32B
        val conf = recvHandshake(readTimeoutMs)
            ?: throw WinboxException("tak ada konfirmasi dari server")
        if (conf.size < 32 || !EcSrp5.verifyServer(conf.copyOf(32), sec)) {
            val txt = conf.toString(Charsets.UTF_8)
            throw WinboxException("username atau password salah ($txt)")
        }
        keys = deriveKeys(sec.secret)
        // CATATAN: Dulu ada request [13,4] "capabilities" di sini meniru client asli,
        // tapi hasilnya dibuang dan di sebagian router responsnya memakai frame tag
        // tak terduga (0/240/241) yang merusak posisi stream — login gagal.
        // Dihapus 2026-10-18: kunci sesi sudah valid dari handshake, [13,4] tidak esensial.
    }

    /**
     * Login legacy MD5 (RouterOS < 6.43) — M2 plaintext, sesuai referensi publik.
     * Best-effort: belum terverifikasi ke router fisik.
     */
    private fun loginLegacy(username: String, password: String) {
        val out = requireNotNull(output) { "belum connect()" }
        val inp = requireNotNull(input) { "belum connect()" }

        fun raw(req: M2Message): M2Message {
            val id = nextReqId()
            val withId = req.withField(sysReqId(id))
            val payload = byteArrayOf(
                ((withId.encode().size shr 8) and 0xFF).toByte(),
                (withId.encode().size and 0xFF).toByte(),
            ) + withId.encode()
            out.write(WinboxFrame.encodeData(payload, WinboxFrame.TAG_RAW))
            while (true) {
                val (tag, assembled) = WinboxFrame.decodeFrame(inp)
                if (tag != WinboxFrame.TAG_RAW) continue
                val resp = M2Message.decode(WinboxFrame.decodeRawBody(assembled))
                if (resp.u8(K_SYS_REQID) == id) return resp
            }
        }

        // 1. Minta session id
        val r1 = raw(
            M2Message(
                listOf(
                    sysTo(2, 2), sysFrom(0, srcId), sysCmd32(CMD_GET.toLong()),
                    sysRequest(true), userStr(1, "list"),
                ),
            ),
        )
        val sid = r1.u8(K_SESSION_ID)?.toLong()
            ?: r1.u32(K_SESSION_ID)
            ?: throw WinboxException("legacy: tak dapat session id")
        legacySid = sid
        val sidField = sessionIdField(sid)

        // 2. Challenge setup (respons boleh tak datang — drain singkat)
        try {
            val id = nextReqId()
            val m = M2Message(listOf(sysTo(2, 2), sysCmd32(CMD_OPEN.toLong()), sidField, sysReqId(id)))
            val payload = byteArrayOf(((m.encode().size shr 8) and 0xFF).toByte(), (m.encode().size and 0xFF).toByte()) + m.encode()
            out.write(WinboxFrame.encodeData(payload, WinboxFrame.TAG_RAW))
            socket?.soTimeout = 300
            try {
                WinboxFrame.decodeFrame(inp)
            } catch (_: Exception) {
            } finally {
                socket?.soTimeout = readTimeoutMs
            }
        } catch (_: Exception) {
        }

        // 3. Minta salt
        val r3 = raw(
            M2Message(
                listOf(
                    sysTo(13, 4), sysCmd32(CMD_GET.toLong()),
                    sysRequest(true), sidField,
                ),
            ),
        )
        val salt = r3.raw(m2Key(9, M2Ns.USER))
            ?: throw WinboxException("legacy: tak dapat salt")

        // 4. Login: 0x00 ‖ MD5(0x00 ‖ password ‖ salt)
        val hash = byteArrayOf(0) + md5(byteArrayOf(0) + password.toByteArray(Charsets.UTF_8) + salt)
        val r4 = raw(
            M2Message(
                listOf(
                    sysTo(13, 4), sysCmd32(1), sidField,
                    userStr(1, username), userRaw(9, salt), userRaw(10, hash),
                ),
            ),
        )
        val status = r4.u8(K_SYS_STATUS) ?: r4.u32(K_SYS_STATUS)?.toInt() ?: -1
        if (status != 0) {
            throw WinboxException("legacy login gagal (status=$status)")
        }
    }

    // ---------- request/response ----------

    /**
     * Alokasi SYS_REQID berikutnya (1..255, wrap), MELEWATI id yang masih
     * in-flight di [pendingMux]. Sinkron — dipanggil dari banyak thread
     * saat mux aktif.
     */
    @Synchronized
    private fun nextReqId(): Int {
        var guard = 0
        do {
            reqId = if (reqId >= 255) 1 else reqId + 1
            if (++guard > 255) throw WinboxException("REQID habis: 255 request in-flight")
        } while (pendingMux.containsKey(reqId))
        return reqId
    }

    /**
     * Cadangkan REQID + daftarkan antrean respons secara atomik (di dalam
     * satu blok sinkron) agar dua thread tak mendapat id yang sama.
     */
    @Synchronized
    internal fun reserveMuxSlot(): Pair<Int, LinkedBlockingQueue<Result<M2Message>>> {
        val id = nextReqId()
        val q = LinkedBlockingQueue<Result<M2Message>>(PENDING_MAX)
        pendingMux[id] = q
        return id to q
    }

    /** Guard bersama: jalur yang butuh sesi login (terenkripsi atau legacy). */
    private fun requireLoggedIn() {
        if (keys == null && !legacyMode) throw WinboxException("belum login")
    }

    private fun sendEncrypted(m2: ByteArray) {
        val k = requireNotNull(keys) { "belum login (jalur baru)" }
        val payload = encryptFrame(m2, k.sendAes, k.sendHmac)
        // DataOutputStream tidak thread-safe: frame dari dua thread bisa
        // interleave tanpa lock ini.
        synchronized(sendLock) {
            requireNotNull(output) { "belum connect()" }
                .write(WinboxFrame.encodeData(payload, WinboxFrame.TAG_ENCRYPTED))
        }
    }

    /**
     * Cadangkan satu SYS_REQID tanpa mengirim apa pun.
     *
     * Pola dua-tahap anti-race (LIB-02): panggil ini dulu, pasang tracker
     * `pending` untuk id yang dikembalikan, baru kirim via [sendWithId].
     * Tanpa pola ini, ACK yang tiba di antara pengiriman byte dan pemasangan
     * tracker tidak punya antrean tujuan dan hilang (timeout semu).
     */
    internal fun reserveReqId(): Int {
        if (legacyMode) throw WinboxException("reserveReqId hanya untuk jalur terenkripsi")
        return nextReqId()
    }

    /**
     * Kirim satu pesan M2 memakai SYS_REQID yang sudah dicadangkan via
     * [reserveReqId]. Hanya jalur terenkripsi.
     */
    internal fun sendWithId(msg: M2Message, id: Int) {
        if (legacyMode) throw WinboxException("sendWithId hanya untuk jalur terenkripsi")
        sendEncrypted(msg.withField(sysReqId(id)).encode())
    }

    /**
     * Kirim satu pesan M2 tanpa menunggu respons. Mengembalikan SYS_REQID
     * yang dipakai. Untuk dispatcher/subscribe — hanya jalur terenkripsi.
     *
     * CATATAN race (LIB-02): id dicadangkan lalu byte langsung dikirim.
     * Pemanggil yang butuh korelasi respons (mis. WinboxSubscriber) WAJIB
     * memakai pola [reserveReqId] + pasang tracker + [sendWithId] agar
     * tracker `pending` terpasang SEBELUM byte dikirim ke socket.
     */
    internal fun sendOneWay(msg: M2Message): Int {
        if (legacyMode) throw WinboxException("sendOneWay hanya untuk jalur terenkripsi")
        val id = reserveReqId()
        sendWithId(msg, id)
        return id
    }

    private fun recvEncryptedM2(): M2Message {
        val inp = requireNotNull(input) { "belum connect()" }
        val k = requireNotNull(keys) { "belum login (jalur baru)" }
        val (tag, payload) = WinboxFrame.decodeFrame(inp)
        if (tag != WinboxFrame.TAG_ENCRYPTED) {
            val hex = payload.take(16).joinToString(" ") { "%02X".format(it) }
            throw WinboxException("tag frame tak terduga: $tag (payload[0..16]=$hex)")
        }
        return M2Message.decode(decryptFrame(payload, k.recvAes))
    }

    /**
     * Aktifkan reader multiplexing — panggil SETELAH [login] sukses pada sesi
     * utama. Setelah ini, [requestRaw]/[requestLegacy] boleh dipanggil dari
     * banyak thread bersamaan; [readMessage] membaca dari antrean unsolicited.
     *
     * Sesi milik [WinboxSubscriber] TIDAK boleh memanggil ini (ia punya
     * reader sendiri yang memakai [readMessage] versi direct).
     */
    fun enableMux() {
        if (muxRunning) return
        muxRunning = true
        muxReader = thread(isDaemon = true, name = "winbox-mux-reader") {
            while (muxRunning) {
                val s = socket
                if (s == null || s.isClosed) break
                val m = try {
                    readNextMux()
                } catch (_: SocketTimeoutException) {
                    continue // idle: tak ada frame dalam soTimeout → tetap tunggu
                } catch (_: Exception) {
                    break // socket ditutup / rusak → keluar
                } ?: continue
                dispatchMuxMessage(m)
            }
        }
    }

    /**
     * Dispatch satu frame masuk ke antrean yang tepat. Dipakai reader mux;
     * internal agar bisa dites offline tanpa socket.
     *
     * - Respons ber-SYS_REQID → antrean per-request (berbatas PENDING_MAX;
     *   duplikat di luar itu dibuang — satu request hanya menunggu satu respons).
     * - Sisanya → antrean unsolicited (berbatas UNSOLICITED_MAX; frame terbaru
     *   dibuang bila penuh, supaya urutan terminal yang sudah diterima utuh).
     * offer() pada antrean berbatas mengembalikan false bila penuh dan TIDAK
     * memblokir — reader tak pernah macet karena antrean penuh.
     */
    internal fun dispatchMuxMessage(m: M2Message) {
        val rid = m.u8(K_SYS_REQID)
        val q = if (rid != null) pendingMux[rid] else null
        if (q != null) q.offer(Result.success(m))
        else unsolicitedMux.offer(m)
    }

    /** Diagnostik/test: jumlah frame unsolicited yang masih antre. */
    internal val unsolicitedDepth: Int get() = unsolicitedMux.size

    /** Diagnostik/test: jumlah respons yang antre untuk satu SYS_REQID. */
    internal fun pendingDepth(reqId: Int): Int = pendingMux[reqId]?.size ?: 0

    /** Test: ambil satu frame unsolicited tanpa menunggu (null bila kosong). */
    internal fun pollUnsolicitedNow(): M2Message? = unsolicitedMux.poll()

    /** Baca satu frame (sadar mode: terenkripsi vs legacy). Null bila tak dikenal. */
    private fun readNextMux(): M2Message? {
        val inp = input ?: return null
        val (tag, payload) = WinboxFrame.decodeFrame(inp)
        val k = keys
        return when {
            k != null -> {
                if (tag != WinboxFrame.TAG_ENCRYPTED) return null
                M2Message.decode(decryptFrame(payload, k.recvAes))
            }
            legacyMode -> {
                if (tag != WinboxFrame.TAG_RAW) return null
                M2Message.decode(WinboxFrame.decodeRawBody(payload))
            }
            else -> null
        }
    }

    private fun disableMux() {
        muxRunning = false
        muxReader?.interrupt()
        muxReader = null
        // Bangunkan penunggu dengan error, jangan gantung sampai timeout.
        val err = Result.failure<M2Message>(WinboxException("sesi ditutup"))
        pendingMux.values.forEach { it.offer(err) }
        pendingMux.clear()
        unsolicitedMux.clear()
    }

    /** Mux aktif? Untuk diagnostik/test. */
    val isMuxEnabled: Boolean get() = muxRunning

    /**
     * Kirim satu request M2, tunggu respons dengan SYS_REQID yang cocok.
     *
     * Bila mux aktif: request berjalan lewat dispatcher reader sehingga boleh
     * dipanggil dari banyak thread bersamaan. Tanpa mux: loop blocking lama
     * (satu request dalam satu waktu).
     */
    fun requestRaw(msg: M2Message): M2Message {
        if (legacyMode) throw WinboxException("requestRaw hanya untuk jalur terenkripsi")
        if (!muxRunning) return requestRawBlocking(msg)
        val (id, q) = reserveMuxSlot()
        try {
            sendEncrypted(msg.withField(sysReqId(id)).encode())
            val r = q.poll(readTimeoutMs.toLong(), TimeUnit.MILLISECONDS)
                ?: throw WinboxException("timeout requestRaw (reqId=$id)")
            return r.getOrThrow()
        } finally {
            pendingMux.remove(id)
        }
    }

    /** Jalur lama: satu request dalam satu waktu, tanpa reader. */
    private fun requestRawBlocking(msg: M2Message): M2Message {
        val id = nextReqId()
        sendEncrypted(msg.withField(sysReqId(id)).encode())
        while (true) {
            val resp = recvEncryptedM2()
            if (resp.u8(K_SYS_REQID) == id) return resp
        }
    }

    /** Mode sesi: "EC-SRP5/AES", "legacy/MD5", atau "none". */
    val sessionMode: String
        get() = if (keys != null) "EC-SRP5/AES" else if (legacyMode) "legacy/MD5" else "none"

    /**
     * CRUD generik ke handler path (mis. [24,2] system resource).
     * Path handler per fitur perlu verifikasi ke router fisik.
     */
    fun crud(handlerPath: List<Int>, cmd: Long, extra: List<M2Field> = emptyList(), withStats: Boolean = false): M2Message {
        val fields = mutableListOf(
            sysTo(*handlerPath.toIntArray()),
            sysFrom(0, srcId),
            sysRequest(true),
            sysCmd(cmd),
        )
        if (cmd == CMD_GET_ALL.toLong()) {
            // flag wajib — tanpa ini handler tak mengembalikan baris;
            // withStats menyertakan counter runtime (window autorefresh)
            val flags = if (withStats) GETALL_FLAGS or GETALL_STATS_BIT else GETALL_FLAGS
            fields += M2Field(0xFE000C, M2Value.U32(flags))
        }
        fields += extra
        return requestRaw(M2Message(fields))
    }

    /**
     * Kirim satu request M2 mentah (mode legacy), tunggu respons dengan
     * SYS_REQID yang cocok. Null bila timeout.
     */
    fun requestLegacy(msg: M2Message, timeoutMs: Int = 5000): M2Message? {
        if (!muxRunning) return requestLegacyBlocking(msg, timeoutMs)
        val (id, q) = reserveMuxSlot()
        try {
            val full = msg.withField(sysReqId(id)).withField(sessionIdField(legacySid))
            val m2 = full.encode()
            val payload = byteArrayOf(((m2.size shr 8) and 0xFF).toByte(), (m2.size and 0xFF).toByte()) + m2
            synchronized(sendLock) {
                requireNotNull(output) { "belum connect()" }
                    .write(WinboxFrame.encodeData(payload, WinboxFrame.TAG_RAW))
            }
            val r = q.poll(timeoutMs.toLong(), TimeUnit.MILLISECONDS) ?: return null
            return r.getOrThrow()
        } finally {
            pendingMux.remove(id)
        }
    }

    /** Jalur lama: satu request dalam satu waktu, tanpa reader. */
    private fun requestLegacyBlocking(msg: M2Message, timeoutMs: Int = 5000): M2Message? {
        val out = requireNotNull(output) { "belum connect()" }
        val inp = requireNotNull(input) { "belum connect()" }
        val s = requireNotNull(socket) { "belum connect()" }
        val id = nextReqId()
        val full = msg.withField(sysReqId(id)).withField(sessionIdField(legacySid))
        val m2 = full.encode()
        val payload = byteArrayOf(((m2.size shr 8) and 0xFF).toByte(), (m2.size and 0xFF).toByte()) + m2
        out.write(WinboxFrame.encodeData(payload, WinboxFrame.TAG_RAW))
        out.flush()
        val old = s.soTimeout
        s.soTimeout = timeoutMs
        try {
            while (true) {
                val (tag, assembled) = WinboxFrame.decodeFrame(inp)
                if (tag != WinboxFrame.TAG_RAW) continue
                val resp = M2Message.decode(WinboxFrame.decodeRawBody(assembled))
                if (resp.u8(K_SYS_REQID) == id) return resp
            }
        } catch (_: SocketTimeoutException) {
            return null
        } finally {
            s.soTimeout = old
        }
    }

    /**
     * Getall legacy ke handler path (mis. [20,0]). Null bila timeout.
     * Flag ufe000c wajib — tanpa itu handler tak mengembalikan baris.
     */
    fun getAllLegacy(
        handlerPath: List<Int>,
        timeoutMs: Int = 5000,
        withStats: Boolean = false,
        extra: List<M2Field> = emptyList(),
    ): M2Message? {
        if (!legacyMode) throw WinboxException("getAllLegacy hanya untuk mode legacy")
        val flags = if (withStats) GETALL_FLAGS or GETALL_STATS_BIT else GETALL_FLAGS
        return requestLegacy(
            M2Message(
                listOf(
                    sysTo(*handlerPath.toIntArray()),
                    sysFrom(0, srcId),
                    sysRequest(true),
                    sysCmd(CMD_GET_ALL.toLong()),
                    M2Field(0xFE000C, M2Value.U32(flags)),
                ) + extra,
            ),
            timeoutMs,
        )
    }

    /**
     * Buka file via mproxy [2,2] (cmd=7 OpenStatic) → handle, atau null.
     * Berfungsi di mode terenkripsi maupun legacy.
     */
    fun mproxyOpen(filename: String): Int? {
        // Dulu: tanpa guard login — di sesi connect tapi belum login, jalur
        // jatuh ke requestLegacy dengan legacySid=-1 dan mengirim request
        // mentah (analog "cannot send: no cipher" di 1.7.2, tapi di sini
        // dicegah sebelum kirim, bukan di-drop diam-diam).
        requireLoggedIn()
        val req = M2Message(
            listOf(
                sysTo(2, 2), sysFrom(0, srcId), sysRequest(true),
                sysCmd(7), userStr(1, filename),
            ),
        )
        val resp = if (keys != null) requestRaw(req) else requestLegacy(req) ?: return null
        return resp.u8(K_SESSION_ID) ?: resp.u32(K_SESSION_ID)?.toInt()
    }

    /**
     * Baca satu chunk file via mproxy [2,2] (cmd=4). Mengembalikan respons mentah
     * agar pemanggil bisa inspeksi field chunk-nya.
     */
    fun mproxyReadRaw(handle: Int, maxChunk: Int = 32768): M2Message? {
        requireLoggedIn() // alasan sama seperti mproxyOpen di atas
        val req = M2Message(
            listOf(
                sysTo(2, 2), sysFrom(0, srcId), sysRequest(true),
                sysCmd(4), sessionIdField(handle.toLong()),
                M2Field(m2Key(2, M2Ns.USER), M2Value.U32(maxChunk.toLong())),
            ),
        )
        return if (keys != null) requestRaw(req) else requestLegacy(req)
    }

    /**
     * Baca satu pesan M2 terenkripsi tanpa filter reqID (untuk pesan
     * unsolicited seperti output terminal). Null bila timeout.
     */
    fun readMessage(timeoutMs: Int = 3000): M2Message? {
        if (muxRunning) {
            // Frame unsolicited (output terminal, push) dikumpulkan reader
            // ke antrean ini — perilaku setara baca langsung untuk pemanggil
            // seperti terminalExec.
            return unsolicitedMux.poll(timeoutMs.toLong(), TimeUnit.MILLISECONDS)
        }
        val inp = requireNotNull(input) { "belum connect()" }
        val s = requireNotNull(socket) { "belum connect()" }
        val k = requireNotNull(keys) { "butuh mode terenkripsi" }
        val old = s.soTimeout
        s.soTimeout = timeoutMs
        try {
            val (tag, assembled) = WinboxFrame.decodeFrame(inp)
            if (tag != WinboxFrame.TAG_ENCRYPTED) return null
            return M2Message.decode(decryptFrame(assembled, k.recvAes))
        } catch (_: SocketTimeoutException) {
            return null
        } catch (_: EOFException) {
            return null
        } finally {
            s.soTimeout = old
        }
    }

    /**
     * Buka sesi terminal baru via handler [76] (mepty).
     * Mengirim CMD_MEPTY_LOGIN (0x0A0065); router mengembalikan session ID di 0xFE0001.
     * @return session ID untuk dipakai di [terminalSend]/[terminalExec]/[closeTerminal].
     */
    fun openTerminal(): Long {
        val resp = requestRaw(
            M2Message(
                listOf(
                    sysTo(76),
                    sysFrom(0, srcId),
                    sysRequest(true),
                    sysCmd(CMD_MEPTY_LOGIN.toLong()),
                )
            )
        )
        return resp.u8(K_SESSION_ID)?.toLong()
            ?: resp.u32(K_SESSION_ID)
            ?: throw WinboxException("openTerminal: respons tidak mengandung session ID (0xFE0001)")
    }

    /**
     * Login interaktif di sesi terminal. Router mengirim prompt "Login:" lalu
     * "Password:"; kita balas dengan kredensial. Harus dipanggil setelah
     * [openTerminal] sebelum [terminalExec].
     * @return true bila mendapat prompt shell ("] >").
     */
    fun terminalLogin(sid: Long, user: String, pass: String, timeoutMs: Int = 20000): Boolean {
        var stage = 0 // 0=tunggu Login:, 1=tunggu Password:, 2=tunggu prompt
        val deadline = System.currentTimeMillis() + timeoutMs

        // Kirim sinyal ready dulu untuk memicu pesan awal
        try { terminalSend(sid, 0, null) } catch (_: Exception) {}

        while (System.currentTimeMillis() < deadline) {
            val msg = try { readMessage(500) } catch (_: Exception) { null } ?: continue
            val raw = msg.fields.firstOrNull { it.key == 0x2 }?.value as? M2Value.Raw
                ?: continue
            val text = raw.b.toString(Charsets.UTF_8)

            when (stage) {
                0 -> if (text.contains("Login:")) {
                    termSendData(sid, "$user\n".toByteArray())
                    stage = 1
                }
                1 -> if (text.contains("Password:")) {
                    termSendData(sid, "$pass\n".toByteArray())
                    stage = 2
                }
                2 -> {
                    // Sukses bila banner RouterOS muncul atau prompt langsung.
                    // "Login failed" di awal adalah noise dari percobaan kosong pertama.
                    if (text.contains("MikroTik") || text.contains("RouterOS") || text.contains("] >")) return true
                }
            }
        }
        return false
    }

    /** Kirim data terminal. key3=0 (router tidak strict soal counter untuk sesi login). */
    private fun termSendData(sid: Long, data: ByteArray) {
        terminalSend(sid, 0, data)
    }

    /**
     * Tutup sesi terminal. Mengirim CMD_MEPTY_DATA dengan data kosong
     * sebagai sinyal tutup (best-effort; router juga timeout otomatis).
     */
    fun closeTerminal(sid: Long) {
        try {
            // Kirim EOF (Ctrl+D, 0x04)
            termSendData(sid, byteArrayOf(0x04))
        } catch (_: Exception) {
        }
    }

    /**
     * Kirim data terminal (meptyData). Mengembalikan pesan mentah bila perlu.
     * key_2 = input (atau null untuk sinyal ready/ACK), key_3 = counter.
     */
    fun terminalSend(sid: Long, key3: Long, data: ByteArray? = null): M2Message {
        val fields = mutableListOf(
            sysTo(76),
            sysFrom(0, srcId),
            sysRequest(true),
            M2Field(m2Key(3, M2Ns.USER), M2Value.U32(key3)),
            sessionIdField(sid),
            sysCmd(CMD_MEPTY_DATA.toLong()),
        )
        if (data != null) fields += userRaw(2, data)
        return requestRaw(M2Message(fields))
    }

    /**
     * Eksekusi perintah terminal sederhana: kirim input, kumpulkan output
     * selama [timeoutMs], kirim ACK flow-control. Mengembalikan teks output.
     */
    /**
     * Eksekusi perintah terminal. Kirim perintah, kumpulkan output sampai
     * prompt kembali. Membersihkan echo & ANSI escape.
     * @return output bersih perintah (tanpa echo/prompt).
     */
    fun terminalExec(sid: Long, command: String, timeoutMs: Int = 20000): String {
        val cmd = command.trimEnd()

        // 1. Tunggu prompt shell (tanda terminal siap terima perintah)
        val promptDeadline = System.currentTimeMillis() + 10000
        var promptSeen = false
        while (System.currentTimeMillis() < promptDeadline && !promptSeen) {
            val msg = try { readMessage(500) } catch (_: Exception) { null } ?: continue
            val msgSid = msg.u8(K_SESSION_ID)?.toLong() ?: msg.u32(K_SESSION_ID)
            if (msgSid != null && msgSid != sid) continue
            val raw = msg.fields.firstOrNull { it.key == 0x2 }?.value as? M2Value.Raw ?: continue
            if (raw.b.toString(Charsets.UTF_8).contains("] >")) promptSeen = true
        }

        // 2. Kirim perintah
        termSendData(sid, (cmd + "\r\n").toByteArray(Charsets.UTF_8))

        // 3. Kumpulkan output sampai prompt kembali
        val sb = StringBuilder()
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val msg = try { readMessage(500) } catch (_: Exception) { null } ?: continue
            val msgSid = msg.u8(K_SESSION_ID)?.toLong() ?: msg.u32(K_SESSION_ID)
            if (msgSid != null && msgSid != sid) continue
            val data = msg.fields.firstOrNull { it.key == 0x2 }?.value as? M2Value.Raw
                ?: continue
            if (data.b.isEmpty()) continue
            sb.append(data.b.toString(Charsets.UTF_8))
            val cleaned = cleanTerminalOutput(sb.toString(), cmd)
            if (cleaned.isNotEmpty() && sb.toString().trimEnd().endsWith("] >")) break
        }

        return cleanTerminalOutput(sb.toString(), cmd)
    }

    /**
     * Bersihkan output terminal: buang ANSI escape, echo perintah, dan prompt.
     * Handle v7 yang kirim output per karakter (satu karakter per baris).
     * Pure function — bisa dites offline.
     */
    fun cleanTerminalOutput(raw: String, command: String): String {
        val t = raw
            .replace(Regex("\u001b\\[[0-9;?]*[A-Za-z]"), "") // ANSI CSI
            .replace(Regex("\u001b\\([AB0]"), "") // ANSI charset
            .replace("\r", "")
        val lines = t.lines().map { it.trim() }.filter { it.isNotEmpty() }

        // Gabungkan baris satu-karakter (v7 per-char output) ke baris sebelumnya
        val merged = mutableListOf<String>()
        for (line in lines) {
            if (line.length == 1 && merged.isNotEmpty() && !merged.last().contains("] >")) {
                // Karakter lanjutan dari baris sebelumnya (mis. "R" + "." + "W" -> "R.W")
                merged[merged.size - 1] = merged.last() + line
            } else {
                merged.add(line)
            }
        }

        val cmdWords = command.trim().split(" ").filter { it.isNotEmpty() }
        val out = merged.filterNot { line ->
            // Prompt murni atau baris echo
            line.contains("] >")
        }
        return out.joinToString("\n").trim()
    }

    private fun closeQuietly() {
        try {
            disableMux()
        } catch (_: Exception) {
        }
        try {
            socket?.close()
        } catch (_: Exception) {
        }
        socket = null
        keys = null
        legacyMode = false
    }

    // ================= PROBE DIAGNOSTIK (2026-10-22) =================
    // Alat diagnosa paging tabel besar — TIDAK mengubah perilaku produksi
    // getAllRows/requestRaw. Hanya untuk mengumpulkan fakta dari router nyata
    // (kasus: PPP secret [27,101] berhenti di 86 baris di R2/R3).

    /**
     * Kirim GET_ALL persis seperti [getAllRows], tetapi catat detail tiap
     * halaman + pesan susulan. Kembalikan [ProbeReport].
     *
     * @param followUpMs jendela baca pesan susulan setelah respons cocok
     *   (default 600ms) — pesan yang tiba TIDAK dibuang diam-diam.
     */
    fun probeGetAll(
        handlerPath: List<Int>,
        withStats: Boolean = false,
        followUpMs: Long = 600,
    ): ProbeReport =
        if (!legacyMode) probeGetAllEncrypted(handlerPath, withStats, followUpMs)
        else probeGetAllLegacy(handlerPath, withStats, followUpMs)

    private fun probeGetAllEncrypted(
        handlerPath: List<Int>,
        withStats: Boolean,
        followUpMs: Long,
    ): ProbeReport {
        val pages = mutableListOf<ProbePage>()
        val followUps = mutableListOf<ProbeFollowUp>()
        var contU32: M2Field? = null
        var contRaw: M2Field? = null
        var pageIdx = 0

        do {
            val extra = listOfNotNull(contU32, contRaw)
            // Request PERSIS seperti crud() untuk CMD_GET_ALL.
            val fields = mutableListOf(
                sysTo(*handlerPath.toIntArray()),
                sysFrom(0, srcId),
                sysRequest(true),
                sysCmd(CMD_GET_ALL.toLong()),
            )
            val flags = if (withStats) GETALL_FLAGS or GETALL_STATS_BIT else GETALL_FLAGS
            fields += M2Field(0xFE000C, M2Value.U32(flags))
            fields += extra

            val id = nextReqId()
            sendEncrypted(M2Message(fields).withField(sysReqId(id)).encode())

            val (match, others) = probeRecvEncrypted(id, followUpMs)
            val rows = extractRows(match)
            pages += ProbePage(
                index = pageIdx++,
                rowCount = rows.size,
                payloadBytes = match.encode().size,
                metaFields = extractProbeMeta(match),
            )
            for (o in others) {
                followUps += ProbeFollowUp(
                    reqId = o.u8(K_SYS_REQID),
                    rowCount = extractRows(o).size,
                    payloadBytes = o.encode().size,
                )
            }

            val (u32, raw) = extractContinuation(match)
            contU32 = u32
            contRaw = raw
            if (pages.sumOf { it.rowCount } > 100 * 255) break
        } while (contU32 != null || contRaw != null)

        return ProbeReport(
            path = handlerPath,
            mode = sessionMode,
            pages = pages,
            followUps = followUps,
            totalRows = mergeProbePages(pages),
        )
    }

    /**
     * Terima pesan terenkripsi: cocokkan reqId, catat SEMUA yang tiba.
     * Fase 1 tunggu yang cocok (timeout normal); fase 2 catat susulan
     * selama [followUpMs] tanpa membuang.
     */
    private fun probeRecvEncrypted(reqId: Int, followUpMs: Long): Pair<M2Message, List<M2Message>> {
        val others = mutableListOf<M2Message>()
        var match: M2Message? = null
        while (match == null) {
            val resp = recvEncryptedM2()
            if (resp.u8(K_SYS_REQID) == reqId) match = resp
            else others.add(resp)
        }
        val s = requireNotNull(socket) { "belum connect()" }
        val old = s.soTimeout
        s.soTimeout = followUpMs.coerceIn(1, 5000).toInt()
        try {
            while (true) {
                try {
                    others.add(recvEncryptedM2())
                } catch (_: java.net.SocketTimeoutException) {
                    break
                }
            }
        } finally {
            s.soTimeout = old
        }
        return match to others
    }

    private fun probeGetAllLegacy(
        handlerPath: List<Int>,
        withStats: Boolean,
        followUpMs: Long,
    ): ProbeReport {
        val pages = mutableListOf<ProbePage>()
        val followUps = mutableListOf<ProbeFollowUp>()
        var contU32: M2Field? = null
        var contRaw: M2Field? = null
        var pageIdx = 0
        val out = requireNotNull(output) { "belum connect()" }
        val inp = requireNotNull(input) { "belum connect()" }

        do {
            val extra = listOfNotNull(contU32, contRaw)
            // Request PERSIS seperti getAllLegacy().
            val flags = if (withStats) GETALL_FLAGS or GETALL_STATS_BIT else GETALL_FLAGS
            val msg = M2Message(
                listOf(
                    sysTo(*handlerPath.toIntArray()),
                    sysFrom(0, srcId),
                    sysRequest(true),
                    sysCmd(CMD_GET_ALL.toLong()),
                    M2Field(0xFE000C, M2Value.U32(flags)),
                ) + extra,
            )
            val id = nextReqId()
            val full = msg.withField(sysReqId(id)).withField(sessionIdField(legacySid))
            val m2 = full.encode()
            val payload = byteArrayOf(((m2.size shr 8) and 0xFF).toByte(), (m2.size and 0xFF).toByte()) + m2
            out.write(WinboxFrame.encodeData(payload, WinboxFrame.TAG_RAW))
            out.flush()

            val (match, others) = probeRecvLegacy(inp, id, followUpMs)
            val rows = extractRows(match)
            pages += ProbePage(
                index = pageIdx++,
                rowCount = rows.size,
                payloadBytes = match.encode().size,
                metaFields = extractProbeMeta(match),
            )
            for (o in others) {
                followUps += ProbeFollowUp(
                    reqId = o.u8(K_SYS_REQID),
                    rowCount = extractRows(o).size,
                    payloadBytes = o.encode().size,
                )
            }

            val (u32, raw) = extractContinuation(match)
            contU32 = u32
            contRaw = raw
            if (pages.sumOf { it.rowCount } > 100 * 255) break
        } while (contU32 != null || contRaw != null)

        return ProbeReport(
            path = handlerPath,
            mode = sessionMode,
            pages = pages,
            followUps = followUps,
            totalRows = mergeProbePages(pages),
        )
    }

    private fun probeRecvLegacy(
        inp: java.io.InputStream,
        reqId: Int,
        followUpMs: Long,
    ): Pair<M2Message, List<M2Message>> {
        val others = mutableListOf<M2Message>()
        var match: M2Message? = null
        while (match == null) {
            val (tag, assembled) = WinboxFrame.decodeFrame(inp)
            if (tag != WinboxFrame.TAG_RAW) continue
            val resp = M2Message.decode(WinboxFrame.decodeRawBody(assembled))
            if (resp.u8(K_SYS_REQID) == reqId) match = resp
            else others.add(resp)
        }
        val s = requireNotNull(socket) { "belum connect()" }
        val old = s.soTimeout
        s.soTimeout = followUpMs.coerceIn(1, 5000).toInt()
        try {
            while (true) {
                try {
                    val (tag, assembled) = WinboxFrame.decodeFrame(inp)
                    if (tag != WinboxFrame.TAG_RAW) continue
                    others.add(M2Message.decode(WinboxFrame.decodeRawBody(assembled)))
                } catch (_: java.net.SocketTimeoutException) {
                    break
                }
            }
        } finally {
            s.soTimeout = old
        }
        return match to others
    }

    override fun close() = closeQuietly()
}

class WinboxUnsupportedException(msg: String) : Exception(msg)
