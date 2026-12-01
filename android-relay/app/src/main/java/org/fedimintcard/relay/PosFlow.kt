package org.fedimintcard.relay

import java.util.UUID

enum class ErrorKind {
    BAD_REQUEST, BUSY, NO_CARD, RELAY_UNREACHABLE, CARD_ERROR, INSUFFICIENT, NOTES_HELD, NO_EXACT_PLAN,
    DECLINED, UNDECIDED, RECOVERING, CONFLICT, HOLDER_PIN_REQUIRED, PIN_REQUIRED, WRONG_PIN, PIN_WAIT, OLD_CARD, SIGN_CHECK_FAILED, CARD_CHANGED,
    UNKNOWN_CARD, OPS_UNREACHABLE, OPS_REFUSED, WRONG_FEDERATION, OFFLINE_NO_CHANGE_ROOM, INTERNAL, UNKNOWN, TILL_UNREACHABLE, TIMEOUT_UNKNOWN,
    OFFLINE_NOT_READY, OFFLINE_KIT_EXPIRED, OFFLINE_CAP_REACHED, OFFLINE_NOTE_INVALID, OFFLINE_POOL_EXHAUSTED,
    OFFLINE_UNSUPPORTED_CARD, CARD_NOT_GENUINE, CARD_LIMIT,
    /** The phone holds the sale signing: only that card's next tap on this phone finishes it. */
    HELD_ON_PHONE;

    /**
     * The outcome may already have happened (`undecided`, an answer from the till that does not say
     * whether it took the sale, a sale held on this phone): starts an unresolved sale.
     */
    val needsSalesCheck: Boolean get() = this == UNDECIDED || this == TIMEOUT_UNKNOWN || this == HELD_ON_PHONE

    /**
     * Said only of the phone's own offline charge (their copy speaks of the kit and the till). From
     * the till's own offline path they read as [UNKNOWN], as before the phone took charges.
     */
    val phoneOnly: Boolean get() = this in setOf(
        OFFLINE_NOT_READY, OFFLINE_KIT_EXPIRED, OFFLINE_CAP_REACHED, OFFLINE_POOL_EXHAUSTED, OFFLINE_UNSUPPORTED_CARD,
    )

    /**
     * Nothing moved: clears an unresolved sale. A PIN refusal comes from inside the spend, after
     * the till has settled any earlier attempt with the same ref, so it proves nothing is pending.
     * `pin_required`, `old_card` and the ops codes are answered before that check, so they prove
     * nothing about an earlier attempt: an unresolved sale stays unresolved.
     */
    val definitive: Boolean get() = this in setOf(INSUFFICIENT, NOTES_HELD, NO_EXACT_PLAN, OFFLINE_NO_CHANGE_ROOM, DECLINED, BAD_REQUEST, NO_CARD, CARD_ERROR, WRONG_PIN, PIN_WAIT, SIGN_CHECK_FAILED)

    /** Whether trying the same sale again can help. */
    val retryable: Boolean get() = this != OLD_CARD

    companion object {
        fun from(c: ChargeErrorCode): ErrorKind = when (c) {
            // Refused before anything ran: the till's own words, as before they were listed.
            ChargeErrorCode.OPS_NOT_CONNECTED, ChargeErrorCode.UNAUTHORIZED, ChargeErrorCode.FORBIDDEN -> UNKNOWN
            else -> valueOf(c.name)
        }
    }
}

enum class HolderPINStep(val title: String) {
    OLD("Enter your current PIN"), NEW("Choose your new PIN"), CONFIRM("Confirm your new PIN")
}

sealed class PosState {
    data class HolderEntry(val step: HolderPINStep, val mismatch: Boolean = false) : PosState()
    object HolderWaiting : PosState()
    data class HolderWriting(val job: Int) : PosState()
    data class HolderFinished(val message: String) : PosState()
    object Entering : PosState()
    /**
     * The holder types the PIN for [priceMsat]. The digits are in [PosFlow.pinPad], never here.
     * [wrongPin] after a refused PIN, with the wrong tries in a row ([wrongTries]) when the till said it.
     * [returnTo] is the unresolved Error that asked for the PIN (cancel goes back to it); null
     * means cancel goes back to the amount. [fresh] is a new sale from the amount screen, so a
     * card left on the phone by the last sale must be lifted before it is charged.
     */
    data class EnteringPin(
        val priceMsat: Long,
        val clientRef: String,
        val wrongPin: Boolean = false,
        val wrongTries: Int? = null,
        val returnTo: Error? = null,
        val fresh: Boolean = false,
    ) : PosState()
    data class WaitingForCard(val priceMsat: Long, val mustRemoveFirst: Boolean) : PosState()
    data class Signing(val priceMsat: Long, val chargeId: Int, val clientRef: String, val unresolvedRef: String? = null) : PosState()
    data class Receipt(val receipt: ChargeReceipt) : PosState()
    /**
     * [suggestedMsat]: a price that pays instead (`offline_no_change_room`, `offline_pool_exhausted`),
     * when one was said. [held]: the phone holds this unresolved sale signing (docs/POS-OFFLINE.md):
     * the till never saw it, so its sales are not polled, and only the core retries it.
     */
    data class Error(
        val priceMsat: Long,
        val kind: ErrorKind,
        val detail: String,
        val clientRef: String,
        val unresolvedRef: String? = null,
        val suggestedMsat: Long? = null,
        val held: Boolean = false,
        /** `pin_wait`: whole seconds the card still owes, when said. */
        val waitS: Int? = null,
    ) : PosState()
    /** [returnTo] is the unresolved Error to go back to, or null to go back to Entering. */
    data class Sales(val returnTo: Error? = null) : PosState()

    /** Check card balance: waiting for the holder to hold a card to the phone. */
    object BalanceWaiting : PosState()
    /** A card is on the phone and the till is reading it; [readId] matches the reply. */
    data class BalanceReading(val readId: Int) : PosState()
    /**
     * What the card holds, shown to the holder until Done or [PosFlow.BALANCE_SHOWN_MS] pass: what it
     * can pay, and what the till holds back ([CardBalance.strandedMsat], [CardBalance.strandedUntilMs]).
     */
    data class BalanceShown(
        val readId: Int,
        val liveMsat: Long,
        val shortId: String? = null,
        val waiting: WaitingTopUp? = null,
        val strandedMsat: Long = 0,
        val strandedUntilMs: Long? = null,
        val holder: HolderPINBinding? = null,
    ) : PosState() {
        val needsFirstPIN: Boolean get() = holder?.first == true
    }
    /** The read failed; [detail] is the till's own words, kept for diagnosis and never shown. */
    data class BalanceFailed(val problem: BalanceProblem, val detail: String = "") : PosState()

    // Top-up by Lightning (docs/TOPUP.md). The amount is typed on [PosFlow.topUpPad].
    /** Typing the top-up amount. */
    object TopUpEntering : PosState()
    /** Asking the till for the invoice; [clientRef] makes a repeat answer the same top-up. */
    data class TopUpCreating(val createId: Int, val requestedMsat: Long, val clientRef: String) : PosState()
    /** The invoice is on screen and the till is polled until it is paid. */
    data class TopUpInvoice(val topUp: TopUp, val clientRef: String, val showQR: Boolean = false) : PosState()
    /** Paid: waiting for the card. */
    data class TopUpWaitingForCard(val topUp: TopUp) : PosState()
    /** The till is loading the card; [loadId] matches the reply. */
    data class TopUpLoading(val loadId: Int, val topUp: TopUp) : PosState()
    data class TopUpLoaded(val amountMsat: Long, val loadTxid: String) : PosState()
    /**
     * A top-up step failed. [topUp] is null when the invoice was never made (Try again asks for
     * it again with [clientRef]); [paid] when the holder has paid and the card still waits.
     */
    data class TopUpFailed(
        val problem: TopUpProblem,
        val detail: String,
        val requestedMsat: Long,
        val clientRef: String,
        val topUp: TopUp? = null,
        val paid: Boolean = false,
    ) : PosState()
}

/** Why a balance read failed, in the terms the holder's screen needs. */
enum class BalanceProblem { CARD_MOVED, NOT_OUR_CARD, WRONG_FEDERATION, TILL_UNREACHABLE, RELAY_UNREACHABLE, BUSY, CARD_SERVICE, TIMEOUT, OTHER }

/** The till's reply to `POST /v1/card/balance`. */
sealed class BalanceResult {
    data class Read(val balance: CardBalance) : BalanceResult()
    data class Refused(val code: ChargeErrorCode, val detail: String) : BalanceResult()
    data class Failed(val error: TillError) : BalanceResult()
}

/** Sorts a failed read into what the holder can do about it. */
fun balanceProblem(r: BalanceResult): BalanceProblem = when (r) {
    is BalanceResult.Read -> BalanceProblem.OTHER
    is BalanceResult.Failed -> when (r.error) {
        TillError.Unreachable -> BalanceProblem.TILL_UNREACHABLE
        TillError.Timeout, TillError.Interrupted -> BalanceProblem.TIMEOUT
        is TillError.BadResponse -> BalanceProblem.OTHER
    }
    is BalanceResult.Refused -> when (r.code) {
        ChargeErrorCode.NO_CARD, ChargeErrorCode.CARD_CHANGED -> BalanceProblem.CARD_MOVED
        ChargeErrorCode.UNKNOWN_CARD -> BalanceProblem.NOT_OUR_CARD
        ChargeErrorCode.WRONG_FEDERATION -> BalanceProblem.WRONG_FEDERATION
        // A key that does not match, or an applet that is not there, is a card this till does
        // not know; anything else from the card mid-read is the card leaving the field.
        ChargeErrorCode.CARD_ERROR ->
            if (Regex("different card|6a82|6e00|6d00", RegexOption.IGNORE_CASE).containsMatchIn(r.detail)) BalanceProblem.NOT_OUR_CARD
            else BalanceProblem.CARD_MOVED
        ChargeErrorCode.RELAY_UNREACHABLE -> BalanceProblem.RELAY_UNREACHABLE
        ChargeErrorCode.BUSY, ChargeErrorCode.RECOVERING -> BalanceProblem.BUSY
        ChargeErrorCode.OPS_UNREACHABLE, ChargeErrorCode.OPS_REFUSED -> BalanceProblem.CARD_SERVICE
        else -> BalanceProblem.OTHER
    }
}

sealed class PosEvent {
    object ChargePressed : PosEvent()
    /** The holder confirmed the PIN on the pad. */
    object PinConfirmed : PosEvent()
    /** The activity stopped: any PIN typed or held is dropped. */
    object Backgrounded : PosEvent()
    object CancelPressed : PosEvent()
    object CardPresent : PosEvent()
    object CardLost : PosEvent()
    data class ChargeDone(val chargeId: Int, val result: ChargeResult) : PosEvent()
    object RetryPressed : PosEvent()
    object NewSalePressed : PosEvent()
    object BackPressed : PosEvent()
    object AbandonPressed : PosEvent()
    object SalesOpened : PosEvent()
    /** Check card balance, from the amount screen. The amount typed so far is kept. */
    object CardBalanceOpened : PosEvent()
    data class BalanceDone(val readId: Int, val result: BalanceResult) : PosEvent()
    /** The shown balance's time is up; ignored unless that same read is still on screen. */
    data class BalanceExpired(val readId: Int) : PosEvent()
    /** Done on the balance screens: back to the amount. */
    object DonePressed : PosEvent()
    /** The sales poll found a row carrying the unresolved sale's client_ref. */
    data class SaleFound(val sale: Sale) : PosEvent()
    /** On the balance screen: charge this card (the amount keypad, then the charge). */
    object ChargeCardPressed : PosEvent()
    /** On the balance screen: top up this card. */
    object TopUpPressed : PosEvent()
    object ChangePINPressed : PosEvent()
    data class HolderResult(val job: Int, val result: HolderPINReply) : PosEvent()
    /** On the top-up keypad. */
    object CreateInvoicePressed : PosEvent()
    object ShowInvoicePressed : PosEvent()
    data class TopUpCreated(val createId: Int, val result: TopUpReply<TopUp>) : PosEvent()
    /** A poll of the invoice on screen. */
    data class TopUpPolled(val topupId: String, val result: TopUpReply<TopUpStatus>) : PosEvent()
    data class TopUpLoadDone(val loadId: Int, val result: TopUpReply<TopUpStatus>) : PosEvent()
    /** The till's paid top-ups for the card just read (null: none, or the till could not say). */
    data class WaitingFetched(val readId: Int, val topUps: List<WaitingTopUp>?) : PosEvent()
    /** "Load waiting top-up" on the balance screen. */
    object LoadWaitingPressed : PosEvent()
}

sealed class PosEffect {
    /** [pin] is handed over to the request, which wipes it once sent. */
    data class StartCharge(val chargeId: Int, val priceMsat: Long, val clientRef: String, val pin: Pin? = null) : PosEffect()
    /** Ask the till to read the card now on the phone. */
    data class StartBalanceRead(val readId: Int) : PosEffect()
    data class SetHolderPIN(val job: Int, val binding: HolderPINBinding, val old: Pin?, val new: Pin) : PosEffect()
    /** `POST /v1/topup/fee-inclusive`. */
    data class CreateTopUp(val createId: Int, val amountMsat: Long, val clientRef: String, val shortId: String? = null) : PosEffect()
    /** `POST /v1/topup/{id}/load` over the card now on the phone. */
    data class LoadTopUp(val loadId: Int, val topupId: String) : PosEffect()
    /** Ask the till for paid top-ups waiting for the card just read; answers [PosEvent.WaitingFetched]. */
    data class FetchWaiting(val readId: Int, val shortId: String) : PosEffect()
}

/** Pure state machine for one till session. Not thread-safe: call from the UI thread. */
class PosFlow(private val newRef: () -> String = { UUID.randomUUID().toString() }) {
    companion object {
        /** How long the holder sees their balance before the amount comes back. */
        const val BALANCE_SHOWN_MS = 15_000L
    }
    val pad = AmountPad()
    /** The top-up amount: separate from [pad], which keeps the sale being typed. */
    val topUpPad = AmountPad()
    /** The card a top-up is for (from the balance read that started it), sent with every create. */
    var topUpCard: String? = null
        private set
    var holder: HolderPINBinding? = null
        private set
    private var oldHolderPIN: Pin? = null
    private var newHolderPIN: Pin? = null
    val pinPad = PinPad()
    /** The confirmed PIN between the pad and the charge request; handed to [PosEffect.StartCharge]. */
    private var heldPin: Pin? = null
    var state: PosState = PosState.Entering
        private set
    private var cardPresent = false
    private var lingering = false
    private var nextId = 0
    private var pendingRef = ""

    /** The client_ref of a sale whose outcome is unknown, while we are waiting to learn it. */
    val unresolvedRef: String?
        get() = when (val s = state) {
            is PosState.Error -> s.unresolvedRef
            is PosState.Signing -> s.unresolvedRef
            is PosState.Sales -> s.returnTo?.unresolvedRef
            is PosState.EnteringPin -> s.returnTo?.unresolvedRef
            else -> null
        }

    /** The unresolved sale is one the phone holds signing: the till's sales cannot tell its outcome. */
    val unresolvedHeld: Boolean
        get() = when (val s = state) {
            is PosState.Error -> s.held
            is PosState.Sales -> s.returnTo?.held == true
            is PosState.EnteringPin -> s.returnTo?.held == true
            else -> false
        }

    /** True while any PIN digits are typed on the pad or held for the card. */
    val holdsPin: Boolean get() = heldPin != null || pinPad.length > 0 || oldHolderPIN != null || newHolderPIN != null

    /** Wipes whatever PIN is typed or held. */
    private fun dropPin() {
        oldHolderPIN?.wipe()
        newHolderPIN?.wipe()
        oldHolderPIN = null
        newHolderPIN = null
        pinPad.clear()
        heldPin?.wipe()
        heldPin = null
    }

    private fun askPin(price: Long, ref: String, wrongPin: Boolean = false, wrongTries: Int? = null, returnTo: PosState.Error? = null, fresh: Boolean = false) {
        dropPin()
        state = PosState.EnteringPin(price, ref, wrongPin, wrongTries, returnTo, fresh)
    }

    /** What the Android back button should do in the current state (null = swallow it). */
    fun systemBack(): PosEvent? = when (val s = state) {
        is PosState.HolderEntry, PosState.HolderWaiting, is PosState.WaitingForCard -> PosEvent.CancelPressed
        is PosState.HolderFinished -> PosEvent.DonePressed
        is PosState.EnteringPin -> PosEvent.CancelPressed
        is PosState.Receipt -> PosEvent.NewSalePressed
        is PosState.Error -> if (s.unresolvedRef != null) null else PosEvent.BackPressed
        is PosState.Sales -> PosEvent.BackPressed
        PosState.BalanceWaiting, is PosState.BalanceReading -> PosEvent.CancelPressed
        is PosState.BalanceShown, is PosState.BalanceFailed -> PosEvent.DonePressed
        PosState.TopUpEntering, is PosState.TopUpInvoice, is PosState.TopUpWaitingForCard -> PosEvent.CancelPressed
        is PosState.TopUpFailed, is PosState.TopUpLoaded -> PosEvent.DonePressed
        else -> null
    }

    private fun createTopUp(msat: Long, ref: String): List<PosEffect> {
        val id = ++nextId
        state = PosState.TopUpCreating(id, msat, ref)
        return listOf(PosEffect.CreateTopUp(id, msat, ref, topUpCard))
    }

    /** Paid: a card already on the phone is loaded at once (loading spends nothing from it). */
    private fun loadWhenCard(t: TopUp): List<PosEffect> {
        if (!cardPresent) { state = PosState.TopUpWaitingForCard(t); return emptyList() }
        val id = ++nextId
        state = PosState.TopUpLoading(id, t)
        return listOf(PosEffect.LoadTopUp(id, t.topupId))
    }

    private fun holderPIN(e: PosEvent, s: PosState): List<PosEffect>? {
        when {
            e === PosEvent.TopUpPressed && s is PosState.BalanceShown && s.holder?.first == true -> {
                dropPin()
                holder = s.holder
                state = PosState.HolderEntry(HolderPINStep.NEW)
            }
            e === PosEvent.ChangePINPressed && s is PosState.BalanceShown && s.holder?.first == false -> {
                dropPin()
                holder = s.holder
                state = PosState.HolderEntry(HolderPINStep.OLD)
            }
            e === PosEvent.PinConfirmed && s is PosState.HolderEntry -> {
                val entered = pinPad.take() ?: return emptyList()
                when (s.step) {
                    HolderPINStep.OLD -> {
                        oldHolderPIN = entered
                        state = PosState.HolderEntry(HolderPINStep.NEW)
                    }
                    HolderPINStep.NEW -> {
                        newHolderPIN = entered
                        state = PosState.HolderEntry(HolderPINStep.CONFIRM)
                    }
                    HolderPINStep.CONFIRM -> {
                        var match = false
                        newHolderPIN?.withChars { a -> entered.withChars { match = a.contentEquals(it) } }
                        entered.wipe()
                        if (match) state = PosState.HolderWaiting
                        else {
                            dropPin()
                            state = PosState.HolderEntry(if (holder?.first == true) HolderPINStep.NEW else HolderPINStep.OLD, true)
                        }
                    }
                }
            }
            e === PosEvent.CardPresent && s === PosState.HolderWaiting -> {
                val binding = holder ?: return emptyList()
                val chosen = newHolderPIN ?: return emptyList()
                val old = oldHolderPIN
                newHolderPIN = null
                oldHolderPIN = null
                val job = ++nextId
                state = PosState.HolderWriting(job)
                return listOf(PosEffect.SetHolderPIN(job, binding, old, chosen))
            }
            e is PosEvent.HolderResult && s is PosState.HolderWriting && e.job == s.job -> {
                dropPin()
                if (e.result === HolderPINReply.Confirmed && holder?.first == true) {
                    topUpCard = holder?.shortId
                    topUpPad.clear()
                    state = PosState.TopUpEntering
                } else {
                    state = PosState.HolderFinished(when (val r = e.result) {
                        HolderPINReply.Confirmed -> "Your PIN has changed."
                        is HolderPINReply.Declined -> r.message
                        HolderPINReply.Uncertain -> "Check the balance again. If the card still needs its first PIN, enter the one you just chose."
                    })
                }
            }
            (e === PosEvent.Backgrounded || e === PosEvent.CancelPressed || e === PosEvent.BackPressed) &&
                (s is PosState.HolderEntry || s === PosState.HolderWaiting || s is PosState.HolderWriting) -> {
                dropPin()
                state = PosState.Entering
            }
            (e === PosEvent.DonePressed || e === PosEvent.BackPressed) && s is PosState.HolderFinished -> state = PosState.Entering
            else -> return null
        }
        return emptyList()
    }

    private fun topUp(e: PosEvent, s: PosState): List<PosEffect>? {
        when {
            e is PosEvent.TopUpPressed && s is PosState.BalanceShown -> { holder = s.holder; topUpPad.clear(); topUpCard = s.shortId; state = PosState.TopUpEntering }
            e is PosEvent.ChargeCardPressed && s is PosState.BalanceShown -> state = PosState.Entering
            e is PosEvent.WaitingFetched && s is PosState.BalanceShown && e.readId == s.readId ->
                state = s.copy(waiting = e.topUps?.firstOrNull())
            e is PosEvent.WaitingFetched -> {} // a stale reply: the balance it belonged to is gone
            e is PosEvent.LoadWaitingPressed && s is PosState.BalanceShown && s.waiting != null -> {
                topUpCard = s.shortId
                return loadWhenCard(s.waiting.toTopUp())
            }
            e is PosEvent.CreateInvoicePressed && s is PosState.TopUpEntering ->
                return if (topUpPad.isChargeable) createTopUp(topUpPad.msat, newRef()) else emptyList()
            e is PosEvent.ShowInvoicePressed && s is PosState.TopUpInvoice && s.topUp.quote != null -> state = s.copy(showQR = true)
            e is PosEvent.CancelPressed && (s is PosState.TopUpEntering || s is PosState.TopUpInvoice) -> state = PosState.Entering
            // Paid: cancelling the tap must not lose the top-up quietly.
            e is PosEvent.CancelPressed && s is PosState.TopUpWaitingForCard ->
                state = PosState.TopUpFailed(TopUpProblem.NOT_LOADED, "", s.topUp.amountMsat, "", s.topUp, paid = true)
            e is PosEvent.TopUpCreated && s is PosState.TopUpCreating && e.createId == s.createId -> state = when (val r = e.result) {
                is TopUpReply.Ok -> when (r.value.state) {
                    "waiting" -> if (r.value.quote != null) PosState.TopUpInvoice(r.value, s.clientRef)
                        else PosState.TopUpFailed(TopUpProblem.UNVERIFIED_QUOTE, "", s.requestedMsat, s.clientRef)
                    "paid" -> return loadWhenCard(r.value)
                    "loaded" -> PosState.TopUpLoaded(r.value.amountMsat, r.value.loadTxid ?: "")
                    "expired" -> PosState.TopUpFailed(TopUpProblem.EXPIRED, "", s.requestedMsat, s.clientRef)
                    "failed" -> PosState.TopUpFailed(TopUpProblem.FAILED, "", s.requestedMsat, s.clientRef)
                    else -> PosState.TopUpFailed(TopUpProblem.UNVERIFIED_QUOTE, "", s.requestedMsat, s.clientRef)
                }
                // A full card refused before any invoice exists: nothing was paid, nothing to retry.
                else -> PosState.TopUpFailed(
                    topUpProblem(r).let { if (it == TopUpProblem.CARD_FULL) TopUpProblem.NO_ROOM else it },
                    (r as? TopUpReply.Refused)?.detail ?: "", s.requestedMsat, s.clientRef,
                )
            }
            e is PosEvent.TopUpPolled && s is PosState.TopUpInvoice && e.topupId == s.topUp.topupId -> {
                val st = (e.result as? TopUpReply.Ok)?.value ?: return emptyList() // a failed poll: poll again
                if (st.topupId != s.topUp.topupId || st.amountMsat != s.topUp.amountMsat) return emptyList()
                val t = s.topUp.copy(state = st.state)
                when (st.state) {
                    "paid" -> return loadWhenCard(t)
                    "loaded" -> state = PosState.TopUpLoaded(st.amountMsat, st.loadTxid ?: "")
                    "expired" -> state = PosState.TopUpFailed(TopUpProblem.EXPIRED, "", t.amountMsat, s.clientRef, t)
                    "failed" -> state = PosState.TopUpFailed(TopUpProblem.FAILED, st.detail ?: "", t.amountMsat, s.clientRef, t)
                }
            }
            e is PosEvent.TopUpLoadDone && s is PosState.TopUpLoading && e.loadId == s.loadId -> state = when (val r = e.result) {
                is TopUpReply.Ok -> when {
                    r.value.topupId != s.topUp.topupId || r.value.amountMsat != s.topUp.amountMsat ->
                        PosState.TopUpFailed(TopUpProblem.OTHER, "The till returned a different top-up.", s.topUp.amountMsat, "", s.topUp, paid = true)
                    r.value.state == "loaded" -> PosState.TopUpLoaded(s.topUp.amountMsat, r.value.loadTxid ?: "")
                    r.value.state == "failed" -> PosState.TopUpFailed(TopUpProblem.FAILED, r.value.detail ?: "", s.topUp.amountMsat, "", s.topUp, paid = true)
                    else -> PosState.TopUpFailed(TopUpProblem.OTHER, r.value.detail ?: "", s.topUp.amountMsat, "", s.topUp, paid = true)
                }
                else -> {
                    val p = topUpProblem(r)
                    PosState.TopUpFailed(p, (r as? TopUpReply.Refused)?.detail ?: "", s.topUp.amountMsat, "", s.topUp, paid = p != TopUpProblem.EXPIRED)
                }
            }
            e is PosEvent.RetryPressed && s is PosState.TopUpFailed -> return when {
                s.problem == TopUpProblem.FAILED || s.problem == TopUpProblem.NO_ROOM -> emptyList()
                // A new invoice: a new ref, so the till makes a new top-up for the same amount.
                s.problem == TopUpProblem.EXPIRED -> createTopUp(s.requestedMsat, newRef())
                s.topUp == null -> createTopUp(s.requestedMsat, s.clientRef)
                else -> loadWhenCard(s.topUp)
            }
            (e is PosEvent.DonePressed || e is PosEvent.BackPressed) && s is PosState.TopUpFailed -> state = PosState.Entering
            (e is PosEvent.DonePressed || e is PosEvent.NewSalePressed) && s is PosState.TopUpLoaded -> state = PosState.Entering
            else -> return null
        }
        return emptyList()
    }

    /**
     * The read waits for a card: one already on the phone is read at once (reading is harmless,
     * and a holder who just paid may want the figure); otherwise the screen asks for it.
     */
    private fun balance(): List<PosEffect> {
        holder = null
        if (!cardPresent) { state = PosState.BalanceWaiting; return emptyList() }
        val id = ++nextId
        state = PosState.BalanceReading(id)
        return listOf(PosEffect.StartBalanceRead(id))
    }

    private fun sign(price: Long, ref: String, unresolved: String? = null): List<PosEffect> {
        val id = ++nextId
        state = PosState.Signing(price, id, ref, unresolved)
        val pin = heldPin
        heldPin = null // the request owns it now, and wipes it
        return listOf(PosEffect.StartCharge(id, price, ref, pin))
    }

    private fun wait(price: Long, ref: String): List<PosEffect> {
        pendingRef = ref
        return if (cardPresent) sign(price, ref) else { state = PosState.WaitingForCard(price, false); emptyList() }
    }

    /** Unresolved is sticky: only success, a found sale or a nothing-moved code clears it. */
    private fun error(s: PosState.Signing, kind: ErrorKind, detail: String, suggestedMsat: Long? = null): PosState.Error {
        val unresolved = when {
            kind.needsSalesCheck -> s.clientRef
            kind.definitive -> null
            else -> s.unresolvedRef
        }
        return PosState.Error(s.priceMsat, kind, detail, s.clientRef, unresolved, suggestedMsat)
    }

    /**
     * A refused charge. One the phone holds signing stays unresolved and held, whatever the card's
     * checks answered on the retap (docs/POS-OFFLINE.md): a wrong PIN asks again and comes back to
     * it; a PIN wait says so and stays held, with Try again. Any other answer, a refused signature
     * included, shows the held sale: part of it may already be signed.
     */
    private fun declined(s: PosState.Signing, r: ChargeResult.Declined) {
        val held = if (r.held) PosState.Error(s.priceMsat, ErrorKind.HELD_ON_PHONE, r.detail, s.clientRef, s.clientRef, held = true) else null
        if (r.code == ChargeErrorCode.WRONG_PIN) {
            // Nothing moved; the same ref is a fresh attempt (TILL-API, wrong_pin).
            askPin(s.priceMsat, s.clientRef, wrongPin = true, wrongTries = r.wrongTries, returnTo = held)
            return
        }
        if (held != null && r.code == ChargeErrorCode.PIN_WAIT) {
            // The card is tapped again to finish the wait. The sale stays held.
            state = PosState.Error(s.priceMsat, ErrorKind.from(r.code), r.detail, s.clientRef, s.clientRef, held = true, waitS = r.waitS)
            return
        }
        if (held != null) {
            state = held
            return
        }
        val kind = ErrorKind.from(r.code).let {
            when {
                // From the till, a 500 and a code outside its documented list do not say whether it took the sale.
                !r.local && (r.code == ChargeErrorCode.INTERNAL || r.code == ChargeErrorCode.UNKNOWN) -> ErrorKind.TIMEOUT_UNKNOWN
                it.phoneOnly && !r.local -> ErrorKind.UNKNOWN
                else -> it
            }
        }
        state = error(s, kind, r.detail, r.suggestedMsat).copy(waitS = r.waitS)
    }

    fun dispatch(e: PosEvent): List<PosEffect> {
        holderPIN(e, state)?.let { return it }
        val s = state
        when (e) {
            PosEvent.CardPresent -> {
                cardPresent = true
                if (s is PosState.WaitingForCard && !s.mustRemoveFirst) return sign(s.priceMsat, pendingRef)
                if (s is PosState.BalanceWaiting) return balance()
                if (s is PosState.TopUpWaitingForCard) return loadWhenCard(s.topUp)
                return emptyList()
            }
            PosEvent.CardLost -> {
                cardPresent = false
                lingering = false
                if (s is PosState.WaitingForCard && s.mustRemoveFirst) state = s.copy(mustRemoveFirst = false)
                return emptyList()
            }
            else -> {}
        }
        topUp(e, s)?.let { return it }
        when {
            e is PosEvent.ChargePressed && s is PosState.Entering -> {
                if (!pad.isChargeable) return emptyList()
                askPin(pad.msat, newRef(), fresh = true)
            }
            e is PosEvent.PinConfirmed && s is PosState.EnteringPin -> {
                val pin = pinPad.take() ?: return emptyList()
                heldPin?.wipe()
                heldPin = pin
                // Unresolved: re-POST the same ref at once; the till settles the earlier attempt
                // first and only signs if it is proven to have left nothing behind.
                if (s.returnTo != null) return sign(s.priceMsat, s.clientRef, s.returnTo.unresolvedRef)
                if (!s.fresh) return wait(s.priceMsat, s.clientRef)
                pendingRef = s.clientRef
                return if (cardPresent && !lingering) sign(s.priceMsat, s.clientRef)
                else { state = PosState.WaitingForCard(s.priceMsat, cardPresent && lingering); emptyList() }
            }
            e is PosEvent.CancelPressed && s is PosState.EnteringPin -> { dropPin(); state = s.returnTo ?: PosState.Entering }
            e is PosEvent.CancelPressed && s is PosState.WaitingForCard -> { dropPin(); state = PosState.Entering }
            e is PosEvent.Backgrounded -> {
                dropPin()
                // Without its PIN the sale cannot go on: put the amount back on screen.
                if (s is PosState.EnteringPin) state = s.returnTo ?: PosState.Entering
                if (s is PosState.WaitingForCard) state = PosState.Entering
                if (s.isBalance) state = PosState.Entering
            }
            e is PosEvent.CardBalanceOpened && s is PosState.Entering -> return balance()
            e is PosEvent.CancelPressed && (s is PosState.BalanceWaiting || s is PosState.BalanceReading) -> state = PosState.Entering
            e is PosEvent.BalanceDone && s is PosState.BalanceReading && e.readId == s.readId -> {
                state = when (val r = e.result) {
                    is BalanceResult.Read -> r.balance.let {
                        PosState.BalanceShown(s.readId, it.liveMsat, it.shortId, strandedMsat = it.strandedMsat, strandedUntilMs = it.strandedUntilMs, holder = it.holderPIN)
                    }
                    is BalanceResult.Refused -> PosState.BalanceFailed(balanceProblem(r), r.detail)
                    is BalanceResult.Failed -> PosState.BalanceFailed(balanceProblem(r), (r.error as? TillError.BadResponse)?.detail ?: "")
                }
                // The balance shows at once; a paid top-up waiting for this card is offered when
                // the till answers.
                val id = (e.result as? BalanceResult.Read)?.balance?.shortId
                if (id != null && (state as? PosState.BalanceShown)?.holder?.first != true) return listOf(PosEffect.FetchWaiting(s.readId, id))
            }
            e is PosEvent.BalanceExpired && s is PosState.BalanceShown && e.readId == s.readId && !s.needsFirstPIN -> state = PosState.Entering
            e is PosEvent.DonePressed && (s is PosState.BalanceShown || s is PosState.BalanceFailed) -> state = PosState.Entering
            e is PosEvent.BackPressed && s is PosState.BalanceFailed -> state = PosState.Entering
            e is PosEvent.RetryPressed && s is PosState.BalanceFailed -> return balance()
            e is PosEvent.ChargeDone && s is PosState.Signing && e.chargeId == s.chargeId -> {
                lingering = true // the card is still on the phone after any outcome
                dropPin()
                when (val r = e.result) {
                    is ChargeResult.Success -> state = PosState.Receipt(r.receipt)
                    is ChargeResult.Declined -> declined(s, r)
                    is ChargeResult.Failed -> state = error(
                        s,
                        when (r.error) {
                            TillError.Unreachable -> ErrorKind.TILL_UNREACHABLE
                            TillError.Timeout, TillError.Interrupted -> ErrorKind.TIMEOUT_UNKNOWN
                            is TillError.BadResponse -> ErrorKind.INTERNAL
                        },
                        (r.error as? TillError.BadResponse)?.detail ?: "",
                    )
                }
            }
            // Every attempt carries the holder's PIN (a till on ops refuses one without it, before it
            // can replay or settle anything unfinished), and the last one was wiped once sent.
            e is PosEvent.RetryPressed && s is PosState.Error && s.unresolvedRef != null ->
                askPin(s.priceMsat, s.clientRef, returnTo = s)
            e is PosEvent.RetryPressed && s is PosState.Error -> if (s.kind.retryable) askPin(s.priceMsat, s.clientRef)
            e is PosEvent.BackPressed && s is PosState.Error -> if (s.unresolvedRef == null) state = PosState.Entering
            e is PosEvent.AbandonPressed && s is PosState.Error && s.unresolvedRef != null -> { pad.clear(); state = PosState.Entering }
            e is PosEvent.BackPressed && s is PosState.Sales -> state = s.returnTo ?: PosState.Entering
            e is PosEvent.NewSalePressed && s is PosState.Receipt -> { pad.clear(); state = PosState.Entering }
            e is PosEvent.SalesOpened && s is PosState.Entering -> state = PosState.Sales(null)
            e is PosEvent.SalesOpened && s is PosState.Error -> state = PosState.Sales(s)
            e is PosEvent.SaleFound -> {
                val ref = unresolvedRef
                if (ref != null && e.sale.clientRef == ref) {
                    dropPin()
                    val x = e.sale
                    state = PosState.Receipt(
                        ChargeReceipt(x.id, x.txid, x.priceMsat, x.receivedMsat, x.overpaidMsat, x.feesMsat,
                            emptyList(), emptyList(), false, emptyList(), 0)
                    )
                }
            }
        }
        return emptyList()
    }
}

private val PosState.isBalance: Boolean
    get() = this is PosState.BalanceWaiting || this is PosState.BalanceReading || this is PosState.BalanceShown || this is PosState.BalanceFailed

/** Generation counter so only the newest sales-poll loop keeps running. */
class PollGeneration {
    private var gen = 0
    fun next(): Int = ++gen
    fun cancel() { gen++ }
    fun isCurrent(g: Int): Boolean = g == gen
}
