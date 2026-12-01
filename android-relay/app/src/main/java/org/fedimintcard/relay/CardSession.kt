package org.fedimintcard.relay

import java.io.IOException
import java.util.concurrent.atomic.AtomicReference

fun interface CardLink {
    fun transceive(apdu: ByteArray): ByteArray
}

/** A card operation captures one physical connection. A late worker cannot borrow a later tap. */
internal class CardSessions {
    private val owner = AtomicReference<Session?>()

    inner class Session(private val card: CardLink) : CardLink, AutoCloseable {
        val current get() = owner.get() === this
        private val onLoss = AtomicReference<(() -> Unit)?>(null)

        fun reportLossTo(listener: () -> Unit) {
            onLoss.set(listener)
            if (!current) reportLoss()
        }

        internal fun reportLoss() { onLoss.getAndSet(null)?.invoke() }

        override fun transceive(apdu: ByteArray): ByteArray {
            if (!current) throw IOException("card session ended")
            return card.transceive(apdu)
        }

        override fun close() {
            owner.compareAndSet(this, null)
            onLoss.set(null)
        }
    }

    fun begin(card: CardLink): Session? {
        val session = Session(card)
        return if (owner.compareAndSet(null, session)) session else null
    }

    fun revoke() { owner.getAndSet(null)?.reportLoss() }
}

/** Android may invalidate the Tag handle as soon as the card leaves the reader. */
internal inline fun tagStillConnected(check: () -> Boolean): Boolean =
    try { check() } catch (_: SecurityException) { false }
