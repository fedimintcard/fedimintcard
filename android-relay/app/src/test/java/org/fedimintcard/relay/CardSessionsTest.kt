package org.fedimintcard.relay

import java.io.IOException
import org.junit.Assert.*
import org.junit.Test

class CardSessionsTest {
    @Test fun expiredAndroidTagEndsPresencePolling() {
        assertTrue(tagStillConnected { true })
        assertFalse(tagStillConnected { false })
        assertFalse(tagStillConnected { throw SecurityException("Tag is out of date") })
    }

    private val sessions = CardSessions()
    private val card = CardLink { it }

    @Test fun onlyOneOperationOwnsTheCard() {
        val first = sessions.begin(card)!!
        assertNull(sessions.begin(card))
        assertArrayEquals(byteArrayOf(1), first.transceive(byteArrayOf(1)))
        first.close()
        val next = sessions.begin(card)!!
        assertThrows(IOException::class.java) { first.transceive(byteArrayOf(1)) }
        first.close()
        assertTrue(next.current)
    }

    @Test fun lostConnectionNotifiesBothEarlyAndLateLinkRegistrationOnce() {
        var count = 0
        val early = sessions.begin(card)!!
        early.reportLossTo { count++ }
        sessions.revoke()
        sessions.revoke()
        val late = sessions.begin(card)!!
        sessions.revoke()
        late.reportLossTo { count++ }
        assertEquals(2, count)
    }

    @Test fun revokedWorkerCannotTalkToEitherCardAfterANewTap() {
        var calls = 0
        val first = sessions.begin(CardLink { calls++; it })!!
        sessions.revoke()
        val next = sessions.begin(card)!!
        assertThrows(IOException::class.java) { first.transceive(byteArrayOf(1)) }
        assertEquals(0, calls)
        first.close()
        assertArrayEquals(byteArrayOf(2), next.transceive(byteArrayOf(2)))
    }
}
