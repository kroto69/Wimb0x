package tik.foundation.winbox

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Tes pure parts WinboxProbe — formatter field meta & penggabungan halaman. */
class WinboxProbeTest {

    @Test
    fun formatU8() {
        val f = formatProbeField(M2Field(0x1, M2Value.U8(42)))
        assertEquals("0x1", f.keyHex)
        assertEquals("U8", f.type)
        assertEquals("42", f.value)
    }

    @Test
    fun formatU32HexKey() {
        val f = formatProbeField(M2Field(0xFE0003, M2Value.U32(12345)))
        assertEquals("0xFE0003", f.keyHex)
        assertEquals("U32", f.type)
        assertEquals("12345", f.value)
    }

    @Test
    fun formatStr() {
        val f = formatProbeField(M2Field(0x9, M2Value.Str("hello")))
        assertEquals("Str", f.type)
        assertEquals("\"hello\"", f.value)
    }

    @Test
    fun formatRawShort() {
        val f = formatProbeField(M2Field(0xFE0015, M2Value.Raw(byteArrayOf(0x01, 0xAB.toByte(), 0xFF.toByte()))))
        assertEquals("Raw", f.type)
        assertEquals("01abff", f.value)
    }

    @Test
    fun formatRawTruncated32() {
        val big = ByteArray(40) { it.toByte() }
        val f = formatProbeField(M2Field(0x10, M2Value.Raw(big)))
        assertEquals("Raw", f.type)
        // 32 byte = 64 char hex + suffix.
        assertTrue(f.value.length == 64 + "…(40b)".length, "value=${f.value}")
        assertTrue(f.value.endsWith("…(40b)"))
    }

    @Test
    fun formatMsgArray() {
        val f = formatProbeField(M2Field(0xFE0002, M2Value.MsgArray(listOf(M2Message(emptyList())))))
        assertEquals("MsgArray", f.type)
        assertEquals("1 msgs", f.value)
    }

    @Test
    fun extractMetaSkipsRows() {
        val resp = M2Message(
            listOf(
                M2Field(0xFE0002, M2Value.MsgArray(emptyList())),
                M2Field(0xFE0003, M2Value.U32(7)),
                M2Field(0x9, M2Value.Str("x")),
            ),
        )
        val meta = extractProbeMeta(resp)
        assertEquals(2, meta.size)
        assertTrue(meta.none { it.keyHex == "0xFE0002" })
        assertTrue(meta.any { it.keyHex == "0xFE0003" })
    }

    @Test
    fun mergePagesSumsRows() {
        val pages = listOf(
            ProbePage(0, 86, 64000, emptyList()),
            ProbePage(1, 86, 64000, emptyList()),
            ProbePage(2, 43, 32000, emptyList()),
        )
        assertEquals(215, mergeProbePages(pages))
    }

    @Test
    fun mergePagesEmpty() {
        assertEquals(0, mergeProbePages(emptyList()))
    }
}
