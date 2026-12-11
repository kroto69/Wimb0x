package tik.foundation.winbox

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/**
 * Tes parseSfpRow — regresi bug TX power unsigned (laporan juragan
 * 2026-10-20: TX tampil 4294961.34 dBm, seharusnya ≈ -5.96 dBm).
 * Daya optik disimpan u32 signed satuan 0.001 dBm.
 */
class SfpParseTest {

    private fun row(txRaw: Long, rxRaw: Long): M2Message = M2Message(
        listOf(
            M2Field(InterfaceFields.SFP_VENDOR_NAME, M2Value.Str("OEM")),
            M2Field(InterfaceFields.SFP_TX_POWER, M2Value.U32(txRaw)),
            M2Field(InterfaceFields.SFP_RX_POWER, M2Value.U32(rxRaw)),
        ),
    )

    @Test
    fun txPowerNegativeIsSigned() {
        // Raw persis dari device juragan: 4294961336 → -5960 → -5.96 dBm.
        val info = parseSfpRow("sfp-sfpplus1", row(4294961336L, 4294941606L))
        assertNotNull(info)
        assertEquals(-5.96, info.txPowerDbm!!, 0.001)
    }

    @Test
    fun rxPowerNegativeIsSigned() {
        // 4294941606 → -25690 → -25.69 dBm (cocok screenshot juragan).
        val info = parseSfpRow("sfp-sfpplus1", row(4294961336L, 4294941606L))
        assertNotNull(info)
        assertEquals(-25.69, info.rxPowerDbm!!, 0.001)
    }

    @Test
    fun positivePowerUnchanged() {
        // +2.5 dBm = raw 2500 (di bawah 0x7FFFFFFF, tanpa konversi).
        val info = parseSfpRow("sfp1", row(2500L, 2500L))
        assertNotNull(info)
        assertEquals(2.5, info.txPowerDbm!!, 0.001)
        assertEquals(2.5, info.rxPowerDbm!!, 0.001)
    }
}
