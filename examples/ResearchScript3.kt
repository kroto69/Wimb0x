import tik.foundation.winbox.*

// Riset script auto-remove, bagian 2 (v7):
//  - Tes logika REMOVER langsung via terminal (body script, 1 exec)
//  - Tes mekanisme install script (escaping source) utk Fase app
//  - Tes logika ON-LOGIN via simulasi $user (idempoten)
private const val JULIAN =
    ":local d [/system clock get date]; :local y 0; :local mo 0; :local dd 0; " +
    ":if ([:pick \$d 4] = \"-\") do={:set y [:tonum [:pick \$d 0 4]]; :set mo [:tonum [:pick \$d 5 7]]; :set dd [:tonum [:pick \$d 8 10]]} " +
    "else={:local mn [:pick \$d 0 3]; :set mo (([:find \"janfebmaraprmayjunjulaugsepoctnovdec\" \$mn] / 3) + 1); :set dd [:tonum [:pick \$d 4 6]]; :set y [:tonum [:pick \$d 7 11]]}; " +
    ":local a ((14 - \$mo) / 12); :local yy (\$y + 4800 - \$a); :local mm (\$mo + 12 * \$a - 3); " +
    ":local today (\$dd + ((153 * \$mm + 2) / 5) + 365 * \$yy + (\$yy / 4) - (\$yy / 100) + (\$yy / 400) - 32045); "

fun main(args: Array<String>) {
    val (host, port) = args[0].split(":").let { it[0] to it[1].toInt() }
    val sess = WinboxSession(host, port, connectTimeoutMs = 8000)
    sess.connect()
    sess.login(args[1], args[2])
    var pass = 0; var total = 0
    fun check(label: String, ok: Boolean, detail: String = "") {
        total++; if (ok) pass++
        println((if (ok) "PASS " else "FAIL ") + label + if (detail.isNotEmpty()) " — $detail" else "")
    }
    fun usersByName(): Map<String, M2Message> =
        sess.getAllRows(listOf(63, 1)).mapNotNull { r -> r.str(0x1)?.let { it to r } }.toMap()
    fun removeUser(nm: String) {
        usersByName()[nm]?.let { r ->
            r.fields.firstOrNull { it.key == 0xFE0001 }?.let { sess.removeHsUser(it) }
        }
    }
    try {
        // cleanup sisa riset sebelumnya + user tes lama
        listOf("zz-plain", "zz-lim0", "zz-exp-old", "zz-exp-new", "zz-lim", "zz-sim")
            .forEach { removeUser(it) }

        val sid = sess.openTerminal()
        check("terminal login", sess.terminalLogin(sid, args[1], args[2]))
        fun exec(cmd: String): String =
            sess.cleanTerminalOutput(sess.terminalExec(sid, cmd, 20000), cmd).trim()

        // probe kecil: parsing exp + typeof find
        val probe = exec(":put [:tonum [:pick \"exp:2461333;\" 4 11]]; :put [:typeof [:find \"abc\" \"exp:\"]]; :put [:typeof [:find \"exp:1;\" \"exp:\"]]")
        check("probe parse/find", probe.contains("2461333") && probe.contains("nil") && probe.contains("num"),
            probe.replace("\n", " | "))

        // ---------- REMOVER ----------
        sess.addHsUser(HsUserInput(name = "zz-exp-old", password = "zz", comment = "exp:2461333;")) // kemarin
        sess.addHsUser(HsUserInput(name = "zz-exp-new", password = "zz", comment = "exp:2461335;")) // besok
        sess.addHsUser(HsUserInput(name = "zz-lim", password = "zz", limitUptimeSec = 3600))        // limit belum tercapai
        sess.addHsUser(HsUserInput(name = "zz-plain", password = "zz"))                              // polos
        Thread.sleep(500)

        val remover = JULIAN +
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
        val rout = exec(remover)
        check("remover jalan tanpa error", !rout.contains("syntax error") && !rout.contains("bad parameter"),
            rout.take(120))
        Thread.sleep(500)
        val after = usersByName()
        check("zz-exp-old TERHAPUS (exp kemarin)", !after.containsKey("zz-exp-old"))
        check("zz-exp-new aman (exp besok)", after.containsKey("zz-exp-new"))
        check("zz-lim aman (limit belum tercapai)", after.containsKey("zz-lim"))
        check("zz-plain aman (tanpa marker/limit)", after.containsKey("zz-plain"))

        // ---------- INSTALL SCRIPT (escaping) ----------
        val addOut = exec("/system script add name=zz-esc source=\":log warning \\\"ZZESC-OK\\\"\"")
        val srcBack = exec(":put [/system script get zz-esc source]")
        check("install script: source tersimpan benar", srcBack.contains("ZZESC-OK"), "src='$srcBack'")
        exec("/system script run zz-esc")
        exec("/system script remove zz-esc")

        // ---------- ON-LOGIN simulasi ----------
        sess.addHsUser(HsUserInput(name = "zz-sim", password = "zz"))
        Thread.sleep(500)
        val onLogin = ":local user \"zz-sim\"; :local validity 3; " +
            ":local c [/ip hotspot user get [find name=\$user] comment]; " +
            ":if ([:typeof [:find \$c \"exp:\"]] = \"nil\") do={" + JULIAN +
            "/ip hotspot user set [find name=\$user] comment=(\$c . \"exp:\" . (\$today + \$validity) . \";\")}"
        exec(onLogin)
        Thread.sleep(500)
        val c1 = usersByName()["zz-sim"]?.str(0xFE0009)
        check("on-login: comment terisi exp:2461337;", c1?.contains("exp:2461337;") == true, "comment='$c1'")
        exec(onLogin) // jalan kedua: tidak boleh berubah
        Thread.sleep(500)
        val c2 = usersByName()["zz-sim"]?.str(0xFE0009)
        check("on-login idempoten (login ke-2 tidak menimpa)", c2 == c1, "comment2='$c2'")

        sess.closeTerminal(sid)
        // cleanup semua user tes
        listOf("zz-exp-new", "zz-lim", "zz-plain", "zz-sim").forEach { removeUser(it) }
        val left = usersByName().keys.filter { it.startsWith("zz-") }
        check("cleanup tuntas (0 user zz- tersisa)", left.isEmpty(), "sisa: $left")
    } finally {
        sess.close()
    }
    println("\n== HASIL: $pass/$total PASS ==")
}
