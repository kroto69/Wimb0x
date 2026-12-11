package tik.foundation.winbox

import java.time.LocalDate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Tes HotspotExpiry — mesin auto-expire voucher ala Mikhmon. */
class HotspotExpiryTest {

    @Test
    fun julianRoundtrip() {
        // Terbukti live (KDoc lib): 2026-10-20 → julian 2461334.
        val d = LocalDate.of(2026, 10, 20)
        assertEquals(2461334, HotspotExpiry.julianOf(d))
        assertEquals(d, HotspotExpiry.dateOfJulian(2461334))
    }

    @Test
    fun markerAndParse() {
        assertEquals("exp:2461334;", HotspotExpiry.marker(2461334))
        assertEquals(
            LocalDate.of(2026, 10, 20),
            HotspotExpiry.parseExpiryDate("exp:2461334;"),
        )
        // Penanda di tengah comment bebas tetap terbaca.
        assertEquals(
            LocalDate.of(2026, 10, 20),
            HotspotExpiry.parseExpiryDate("voucher konter exp:2461334; lunas"),
        )
        assertNull(HotspotExpiry.parseExpiryDate("comment biasa"))
        assertNull(HotspotExpiry.parseExpiryDate(null))
        assertNull(HotspotExpiry.parseExpiryDate(""))
    }

    @Test
    fun onLoginScriptEmbedsValidity() {
        val s = HotspotExpiry.onLoginScript(30)
        assertTrue(s.isNotBlank())
        // Skrip memuat perhitungan julian + penanda exp.
        assertTrue(s.contains(HotspotExpiry.MARKER_PREFIX))
    }

    @Test
    fun installCommandsWellFormed() {
        assertTrue(
            HotspotExpiry.installRemoverCommand()
                .contains(HotspotExpiry.REMOVER_SCRIPT_NAME),
        )
        assertTrue(
            HotspotExpiry.installSchedulerCommand("1h")
                .startsWith("/system scheduler add"),
        )
    }

    @Test
    fun escapeQuoted() {
        val e = HotspotExpiry.escapeForQuotedString("a\"b\$c\\d")
        assertTrue(!e.contains("\$c") || e.contains("\\\$c"))
        assertTrue(e.contains("\\\""))
    }
}
