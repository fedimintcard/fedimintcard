package org.fedimintcard.relay

data class TillStatus(
    val federationId: String,
    val federationName: String?,
    val walletBalanceMsat: Long,
    val cardRelayOk: Boolean,
    val busy: Boolean,
    /** Offline charges queued on the till and not yet sent (`offline.queued`); 0 on a till without the field. */
    val offlineQueued: Long = 0,
    val offlineQueuedMsat: Long = 0,
    /**
     * Offline charges the registry refused as double spends (`offline.double_spent`); null when the
     * status has no such field, so Settings shows the count only for a till that reports it.
     */
    val offlineDoubleSpent: Long? = null,
)

data class Note(val slot: Int, val msat: Long)

/** One card slot's contents, from `POST /v1/card/balance`. */
data class CardNote(val slot: Int, val msat: Long, val status: String)

/**
 * What the card holds, read off the card itself rather than the till's wallet. [liveMsat] is what
 * the card can pay.
 */
data class CardBalance(
    val liveMsat: Long,
    val notes: List<CardNote>,
    val freeSlots: List<Int>,
    /** The card's id on the registry (`short_id`), when the till is on ops: a top-up started from
     *  the balance screen sends it so the till fits the amount to this card's free slots. */
    val shortId: String? = null,
    /**
     * Notes the till holds back as stranded (`stranded_msat`, docs/TILL-API.md): on the card, not
     * in [liveMsat], held for a sale that was never settled. Most are freed by the registry's
     * release after the grace; a double spend's still-live inputs stay held. 0 from a till from
     * before these fields.
     */
    val strandedMsat: Long = 0,
    /**
     * When the last of them may be released, by the registry's clock (`stranded_until_ms`); null
     * when there is no date to wait for, or the till does not say.
     */
    val strandedUntilMs: Long? = null,
    val holderPIN: HolderPINBinding? = null,
)

data class HolderPINBinding(val shortId: String, val first: Boolean, val till: String, val wallet: String?)
sealed class HolderPINReply {
    object Confirmed : HolderPINReply()
    object Uncertain : HolderPINReply()
    data class Declined(val message: String) : HolderPINReply()
}

data class ChargeReceipt(
    val saleId: Long,
    val txid: String,
    val priceMsat: Long,
    val receivedMsat: Long,
    val overpaidMsat: Long,
    val feesMsat: Long,
    val inputs: List<Note>,
    val change: List<Note>,
    val collectionPending: Boolean,
    val warnings: List<String>,
    val durationMs: Long,
    /** The till took this charge with no registry or federation reachable (`"offline": true`). */
    val offline: Boolean = false,
)

data class Sale(
    val id: Long,
    val tsUnixMs: Long,
    val priceMsat: Long,
    val receivedMsat: Long,
    val overpaidMsat: Long,
    val feesMsat: Long,
    val txid: String,
    val clientRef: String?,
)

data class SalesList(
    val count: Long,
    val totalPriceMsat: Long,
    val totalReceivedMsat: Long,
    val sales: List<Sale>,
)

enum class ChargeErrorCode(val wire: String) {
    BAD_REQUEST("bad_request"),
    BUSY("busy"),
    NO_CARD("no_card"),
    RELAY_UNREACHABLE("relay_unreachable"),
    CARD_ERROR("card_error"),
    INSUFFICIENT("insufficient"),
    /** The live notes do not pay; with the notes held for a sale the registry refused they would. Nothing ran. */
    NOTES_HELD("notes_held"),
    NO_EXACT_PLAN("no_exact_plan"),
    DECLINED("declined"),
    UNDECIDED("undecided"),
    RECOVERING("recovering"),
    CONFLICT("conflict"),
    HOLDER_PIN_REQUIRED("holder_pin_required"),
    PIN_REQUIRED("pin_required"),
    WRONG_PIN("wrong_pin"),
    /** The card is serving its PIN wait; tap again to finish it (`wait_s`). */
    PIN_WAIT("pin_wait"),
    /** An applet before 4.0: needs a reset and a new set-up. */
    OLD_CARD("old_card"),
    /** The card refused the signature; nothing was spent. */
    SIGN_CHECK_FAILED("sign_check_failed"),
    CARD_CHANGED("card_changed"),
    UNKNOWN_CARD("unknown_card"),
    OPS_UNREACHABLE("ops_unreachable"),
    OPS_REFUSED("ops_refused"),
    WRONG_FEDERATION("wrong_federation"),
    /** The till is on a registry and has no token yet; nothing ran (docs/TILL-API.md). */
    OPS_NOT_CONNECTED("ops_not_connected"),
    /** No bearer the till takes; nothing ran (docs/TILL-API.md). */
    UNAUTHORIZED("unauthorized"),
    /** A token with the pay scope; nothing ran (docs/TILL-API.md). */
    FORBIDDEN("forbidden"),
    /** Offline, the price needs change and the card has no slot for it; `suggested_msat` may say what it can pay. */
    OFFLINE_NO_CHANGE_ROOM("offline_no_change_room"),
    // The phone's own offline charge answers these (docs/POS-OFFLINE.md § Refusals). Some come from
    // the till's own offline path too: from the till, the first six read as they did before (PosFlow).
    /** No offline kit for this pairing yet (or no core): nothing was asked of the card. */
    OFFLINE_NOT_READY("offline_not_ready"),
    /** The kit is past its expiry, by the phone's clock or the card's. */
    OFFLINE_KIT_EXPIRED("offline_kit_expired"),
    /** What waits to sync has reached the kit's caps. */
    OFFLINE_CAP_REACHED("offline_cap_reached"),
    /** Notes that do not check against the kit's keys, and the rest do not pay. */
    OFFLINE_NOTE_INVALID("offline_note_invalid"),
    /** The kit has run out of a till note the price needs; `suggested_msat` is a price it still pays. */
    OFFLINE_POOL_EXHAUSTED("offline_pool_exhausted"),
    /** An applet 2.x card, which is taken online only. */
    OFFLINE_UNSUPPORTED_CARD("offline_unsupported_card"),
    /** The card's certificate or attestation does not check (a clone). */
    CARD_NOT_GENUINE("card_not_genuine"),
    /** The card's own daily limit. */
    CARD_LIMIT("card_limit"),
    INTERNAL("internal"),
    UNKNOWN("");

    companion object {
        /** Till :11 reports the card's explicit federation or mint mismatch inside an ops refusal. */
        fun fromTill(code: String?, detail: String): ChargeErrorCode =
            if (code == "ops_refused" && detail == "ops refused (409): the card belongs to a different federation or mint") WRONG_FEDERATION
            else fromWire(code)

        /** `card_link_gone` (the link closed before the job ran; nothing moved) reads as `no_card`. */
        fun fromWire(s: String?): ChargeErrorCode =
            if (s == "card_link_gone") NO_CARD else values().firstOrNull { it.wire.isNotEmpty() && it.wire == s } ?: UNKNOWN
    }
}
