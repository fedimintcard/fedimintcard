package org.fedimintcard.relay

import org.junit.Assert.*
import org.junit.Test
import java.io.IOException
import java.net.SocketTimeoutException

class TillClientTest {
    private class Fake(var resp: RawResponse? = null, var ex: Exception? = null) : Transport {
        var method = ""; var url = ""; var body: String? = null; var readMs = 0
        override fun send(method: String, url: String, body: String?, connectMs: Int, readMs: Int): RawResponse {
            this.method = method; this.url = url; this.body = body; this.readMs = readMs
            ex?.let { throw it }
            return resp!!
        }
    }
    private fun client(f: Fake, base: String = "http://h:1") = TillClient({ base }, f)
    private fun raw(s: Int, b: String) = RawResponse(s, b)

    private val okCharge = """{"ok":true,"sale_id":3,"txid":"abcdef0123456789","price_msat":5000000,"received_msat":5000000,"overpaid_msat":0,"fees_msat":10,
        "inputs":[{"slot":0,"msat":4000000},{"slot":2,"msat":4000000}],"change":[{"slot":1,"msat":3000000}],"collection_pending":true,"warnings":["w"],"duration_ms":900}"""

    @Test fun holderPINUsesScopedCardAndRefusesChangedRecipientOrTill() {
        val f = Fake(raw(200, """{"ok":true,"short_id":"00001235","pin_set":true}"""))
        val origin = "https://till.test"
        val client = TillClient({ origin }, f) { "test" }
        val binding = HolderPINBinding("00001234", true, origin, "a".repeat(64))
        val pin = Pin("0123".toCharArray())
        assertEquals(HolderPINReply.Uncertain, client.holderPIN(binding, null, pin, "fresh"))
        assertTrue(pin.isWiped)
        assertEquals("$origin/v1/card/first-pin", f.url)
        val fields = org.json.JSONObject(f.body!!)
        assertEquals("0123", fields.getString("new_pin")); assertEquals("00001234", fields.getString("short_id"))
        assertFalse(fields.has("old_pin"))
        f.url = ""
        assertTrue(client.holderPIN(binding.copy(till = "https://other.test"), null, Pin("5678".toCharArray()), "fresh") is HolderPINReply.Declined)
        assertEquals("", f.url)
    }

    @Test fun firstPINExplainsAMissingOrRejectedTillHeader() {
        val till = "https://till.test"
        val binding = HolderPINBinding("00001234", true, till, null)
        for (code in listOf("header_required", "header_rejected")) {
            val transport = Fake(raw(503, """{"ok":false,"error":"$code"}"""))
            val reply = TillClient({ till }, transport) { "test" }.holderPIN(binding, null, Pin("0123".toCharArray()), "fresh")
            assertEquals(HolderPINReply.Declined("Till needs a current Bitcoin header. Try again when the till is online."), reply)
        }
    }

    @Test fun rejectsConflictingHolderPolicyAndReadsOlderBalances() {
        assertNull((parseCardBalance(200, """{"ok":true,"live_msat":1234}""") as BalanceResult.Read).balance.holderPIN)
        assertTrue(parseCardBalance(200, """{"ok":true,"short_id":"abcdef01","card_version":"4.0","holder_pin_required":true}""") is BalanceResult.Failed)
    }

    @Test fun statusOk() {
        val f = Fake(raw(200, """{"federation_id":"ab","federation_name":null,"wallet_balance_msat":42,"card_relay_ok":true,"busy":false}"""))
        val r = client(f).status() as TillResult.Ok
        assertNull(r.value.federationName); assertEquals(42L, r.value.walletBalanceMsat); assertTrue(r.value.cardRelayOk)
        assertEquals("http://h:1/v1/status", f.url); assertEquals("GET", f.method)
    }
    @Test fun statusMissingFieldsIsBadResponse() {
        val r = client(Fake(raw(200, """{"federation_id":"ab"}"""))).status()
        assertTrue((r as TillResult.Err).error is TillError.BadResponse)
    }
    @Test fun statusReadsTheOfflineQueue() {
        val r = parseStatus("""{"federation_id":"ab","federation_name":null,"wallet_balance_msat":1,"card_relay_ok":true,"busy":false,
            "offline":{"queued":3,"queued_msat":4500000,"double_spent":1,"cap_msat":100000000,"cap_count":20}}""") as TillResult.Ok
        assertEquals(3L, r.value.offlineQueued); assertEquals(4_500_000L, r.value.offlineQueuedMsat); assertEquals(1L, r.value.offlineDoubleSpent)
    }
    /** Nothing queued, and no double-spend count (null, not 0: Settings then shows no line). */
    @Test fun statusWithoutOrWithOddOfflineFieldsIsNothingQueued() {
        val base = """"federation_id":"ab","wallet_balance_msat":1,"card_relay_ok":true,"busy":false"""
        for (extra in listOf("", ""","offline":null""", ""","offline":true""", ""","offline":{}""", ""","offline":{"queued":"many"}""",
            ""","offline":{"double_spent":null}""", ""","offline":{"double_spent":"2"}""")) {
            val r = parseStatus("{$base$extra}") as TillResult.Ok
            assertEquals(extra, 0L, r.value.offlineQueued); assertNull(extra, r.value.offlineDoubleSpent)
        }
    }
    @Test fun statusReadsAReportedZeroDoubleSpends() {
        val r = parseStatus("""{"federation_id":"ab","federation_name":null,"wallet_balance_msat":1,"card_relay_ok":true,"busy":false,"offline":{"double_spent":0}}""") as TillResult.Ok
        assertEquals(0L, r.value.offlineDoubleSpent)
    }
    @Test fun chargeAnsweredOfflineIsMarked() {
        val s = parseCharge(200, """{"ok":true,"offline":true,"txid":"t","price_msat":5000,"received_msat":5000}""") as ChargeResult.Success
        assertTrue(s.receipt.offline); assertEquals(5000L, s.receipt.priceMsat)
    }
    @Test fun chargeOnlineOrWithoutTheFieldIsNotOffline() {
        assertFalse((parseCharge(200, okCharge) as ChargeResult.Success).receipt.offline)
        assertFalse((parseCharge(200, """{"ok":true,"offline":false,"price_msat":1}""") as ChargeResult.Success).receipt.offline)
    }
    @Test fun chargeSuccess() {
        val s = client(Fake(raw(200, okCharge))).charge(5_000_000, "r") as ChargeResult.Success
        assertEquals(3L, s.receipt.saleId); assertEquals(2, s.receipt.inputs.size); assertEquals(1, s.receipt.change.size)
        assertEquals(3_000_000L, s.receipt.change[0].msat); assertTrue(s.receipt.collectionPending); assertEquals(10L, s.receipt.feesMsat)
        assertEquals(0L, s.receipt.overpaidMsat); assertEquals(listOf("w"), s.receipt.warnings)
    }
    @Test fun chargeEmptyChange() {
        val s = parseCharge(200, """{"ok":true,"txid":"t","price_msat":1,"received_msat":2,"overpaid_msat":1,"change":[]}""") as ChargeResult.Success
        assertTrue(s.receipt.change.isEmpty()); assertEquals(1L, s.receipt.overpaidMsat)
    }
    @Test fun everyErrorCodeMaps() {
        for (c in ChargeErrorCode.values()) {
            if (c == ChargeErrorCode.UNKNOWN) continue
            val d = parseCharge(409, """{"ok":false,"error":"${c.wire}","detail":"x"}""") as ChargeResult.Declined
            assertEquals(c, d.code); assertEquals("x", d.detail); assertEquals(409, d.httpStatus)
        }
    }
    @Test fun unknownCode() {
        assertEquals(ChargeErrorCode.UNKNOWN, (parseCharge(500, """{"ok":false,"error":"wat"}""") as ChargeResult.Declined).code)
        assertEquals(ChargeErrorCode.UNKNOWN, ChargeErrorCode.fromWire(""))
    }
    /**
     * Every code docs/TILL-API.md gives `POST /v1/charge` (its table, and `card_link_gone`,
     * `unauthorized` and `forbidden` above it) is one the app knows. An `error` the app does not
     * know leaves the sale unresolved, so a documented refusal missing from [ChargeErrorCode] would
     * read as "Outcome unknown". The list is copied from the doc.
     */
    @Test fun everyDocumentedChargeCodeIsKnown() {
        val documented = listOf(
            "bad_request", "conflict", "busy", "no_card", "relay_unreachable", "card_error", "insufficient", "notes_held", "no_exact_plan",
            "declined", "undecided", "recovering", "pin_required", "wrong_pin", "pin_wait", "old_card", "sign_check_failed", "card_changed", "unknown_card",
            "ops_unreachable", "ops_refused", "ops_not_connected", "card_limit", "offline_unsupported_card", "offline_not_ready",
            "card_not_genuine", "offline_no_change_room", "offline_cap_reached", "offline_note_invalid", "offline_kit_expired",
            "offline_pool_exhausted", "internal",
            // § Auth and the card link.
            "card_link_gone", "unauthorized", "forbidden",
        )
        assertEquals(emptyList<String>(), documented.filter { ChargeErrorCode.fromWire(it) == ChargeErrorCode.UNKNOWN })
    }
    @Test fun okTrueWithMissingFieldsIsStillSuccess() {
        val r = parseCharge(200, """{"ok":true}""")
        assertTrue(r is ChargeResult.Success)
    }
    @Test fun unparsable2xxIsOutcomeUnknown() {
        assertEquals(ChargeResult.Failed(TillError.Interrupted), parseCharge(200, "<html>"))
        assertEquals(ChargeResult.Declined(ChargeErrorCode.UNDECIDED, "", 202), parseCharge(202, "oops"))
        assertEquals(ChargeResult.Failed(TillError.Interrupted), parseCharge(502, "<html>"))
    }
    @Test fun postConnectFailureIsInterrupted() {
        assertEquals(ChargeResult.Failed(TillError.Interrupted), client(Fake(ex = PostConnectException(IOException("reset")))).charge(1, "r"))
    }
    @Test fun nonJsonIsBadResponse() {
        val r = client(Fake(raw(404, "<html>"))).charge(1, "r")
        assertTrue((r as ChargeResult.Failed).error is TillError.BadResponse)
        // At a 5xx the till may still take the sale: outcome unknown (unreadable5xxIsOutcomeUnknown).
        assertEquals(ChargeResult.Failed(TillError.Interrupted), client(Fake(raw(502, "<html>"))).charge(1, "r"))
    }
    /**
     * A 5xx whose body is not the till's JSON comes from something in front of the till (a
     * gateway, a proxy that gave up first) while the till may still take the sale: outcome unknown,
     * as a connection cut after the request was sent. The till's own JSON at a 5xx is its answer,
     * as before.
     */
    @Test fun unreadable5xxIsOutcomeUnknown() {
        val html = "<html><body><h1>502 Bad Gateway</h1></body></html>"
        for (body in listOf(html, "", """{"message":"upstream timed out"}""")) {
            for (status in listOf(500, 502, 503, 504)) {
                assertEquals("$status $body", ChargeResult.Failed(TillError.Interrupted), parseCharge(status, body))
            }
        }
        assertEquals(ChargeResult.Failed(TillError.Interrupted), client(Fake(raw(504, html))).charge(1, "r"))
        assertEquals(ChargeResult.Declined(ChargeErrorCode.UNDECIDED, "", 202), parseCharge(202, html))
        assertEquals(ChargeResult.Declined(ChargeErrorCode.RECOVERING, "d", 503), parseCharge(503, """{"ok":false,"error":"recovering","detail":"d"}"""))
    }
    /** An unreadable 3xx or 4xx stays a plain error, as before: the till's own 4xx answers are JSON. */
    @Test fun unreadable4xxIsStillABadResponse() {
        for (status in listOf(302, 400, 404, 413)) {
            val r = parseCharge(status, "<html><body><h1>$status</h1></body></html>")
            assertTrue("$status", (r as ChargeResult.Failed).error is TillError.BadResponse)
        }
    }
    @Test fun http500WithOkFalseIsDeclined() {
        val r = client(Fake(raw(500, """{"ok":false,"error":"internal","detail":"boom"}"""))).charge(1, "r") as ChargeResult.Declined
        assertEquals(ChargeErrorCode.INTERNAL, r.code); assertEquals(500, r.httpStatus)
    }
    @Test fun http202Undecided() {
        val r = client(Fake(raw(202, """{"ok":false,"error":"undecided","detail":"pending"}"""))).charge(1, "r") as ChargeResult.Declined
        assertEquals(ChargeErrorCode.UNDECIDED, r.code)
    }
    @Test fun salesEmptyAndMany() {
        val e = client(Fake(raw(200, """{"count":0,"total_price_msat":0,"total_received_msat":0,"sales":[]}"""))).sales() as TillResult.Ok
        assertEquals(0, e.value.sales.size)
        val m = client(Fake(raw(200, """{"count":2,"total_price_msat":3000,"total_received_msat":3000,"sales":[
          {"id":1,"ts_unix_ms":10,"price_msat":1000,"received_msat":1000,"overpaid_msat":0,"fees_msat":0,"txid":"aa","inputs":[],"change":[],"client_ref":null},
          {"id":2,"ts_unix_ms":20,"price_msat":2000,"received_msat":2000,"overpaid_msat":0,"fees_msat":1,"txid":"bb","inputs":[],"change":[],"client_ref":"u"}]}"""))).sales() as TillResult.Ok
        assertEquals(2, m.value.sales.size); assertNull(m.value.sales[0].clientRef); assertEquals("u", m.value.sales[1].clientRef); assertEquals(3000L, m.value.totalPriceMsat)
    }
    @Test fun transportExceptions() {
        assertEquals(ChargeResult.Failed(TillError.Timeout), client(Fake(ex = SocketTimeoutException())).charge(1, "r"))
        assertEquals(ChargeResult.Failed(TillError.Unreachable), client(Fake(ex = IOException("x"))).charge(1, "r"))
        assertEquals(TillResult.Err(TillError.Unreachable), client(Fake(ex = IOException())).status())
        assertEquals(TillResult.Err(TillError.Timeout), client(Fake(ex = SocketTimeoutException())).sales())
    }
    @Test fun requestShape() {
        val f = Fake(raw(200, okCharge))
        client(f, "http://h:1///").charge(7000, "ref-1")
        assertEquals("http://h:1/v1/charge", f.url); assertEquals("POST", f.method)
        assertTrue(f.body!!.contains("\"price_msat\":7000")); assertTrue(f.body!!.contains("\"client_ref\":\"ref-1\""))
        assertTrue(f.readMs >= 120_000)
    }

    // ---- top-up (docs/TOPUP.md) ----
    private class HeaderFake(val resp: RawResponse) : Transport {
        var method = ""; var url = ""; var body: String? = null; var headers: Map<String, String> = emptyMap()
        override fun send(method: String, url: String, body: String?, connectMs: Int, readMs: Int): RawResponse = resp
        override fun send(method: String, url: String, body: String?, connectMs: Int, readMs: Int, headers: Map<String, String>): RawResponse {
            this.method = method; this.url = url; this.body = body; this.headers = headers
            return resp
        }
    }

    // BOLT 11's signed 250,000-sat coffee invoice.
    private val invoice = "lnbc2500u1pvjluezsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygspp5qqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqqqsyqcyq5rqwzqfqypqdq5xysxxatsyp3k7enxv4jsxqzpu9qrsgquk0rl77nj30yxdy8j9vdx85fkpmdla2087ne0xh8nhedh8w27kyke0lp53ut353s06fv3qfegext0eh0ymjpf39tuven09sam30g4vgpfna3rh"
    private val quoteBody = """{"ok":true,"topup_id":"t1","amount_msat":249900000,"invoice_amount_msat":250000000,"topup_fee_msat":100000,"fee_quote_version":1,"invoice":"$invoice","expires_at_ms":99,"state":"waiting"}"""

    @Test fun createTopUpOk() {
        val f = HeaderFake(raw(200, quoteBody))
        val r = TillClient({ "http://h:1" }, f, { "tok" }).createTopUp(249_900_000, "r1") as TopUpReply.Ok
        assertEquals(TopUp("t1", 249_900_000, invoice, 99, "waiting", TopUpQuote(250_000_000, 100_000)), r.value)
        assertEquals("POST", f.method); assertEquals("http://h:1/v1/topup/fee-inclusive", f.url)
        assertTrue(f.body!!.contains("\"fee_quote_version\":1"))
        assertTrue(f.body!!.contains("\"amount_msat\":249900000")); assertTrue(f.body!!.contains("\"client_ref\":\"r1\""))
        assertEquals("Bearer tok", f.headers["Authorization"])
    }

    @Test fun unverifiedQuotesNeverReachThePaymentScreen() {
        val malformed = listOf(
            quoteBody.replace("\"fee_quote_version\":1,", ""),
            quoteBody.replace("\"fee_quote_version\":1", "\"fee_quote_version\":2"),
            quoteBody.replace("249900000", "249899999"),
            quoteBody.replace("249900000", "249900000.5"),
            quoteBody.replace("249900000", "9223372036854775808"),
            quoteBody.replace("250000000", "249999999").replace("249900000", "249899999"),
            quoteBody.replace(invoice, invoice.dropLast(1) + "q"),
        )
        for (body in malformed) assertEquals(TopUpProblem.UNVERIFIED_QUOTE, topUpProblem(parseTopUp(200, body)))
        assertEquals(TopUpProblem.UNVERIFIED_QUOTE, topUpProblem(parseTopUp(405, "")))
    }

    @Test fun alreadyPaidLegacyReplayNeedsNoNewInvoice() {
        val old = """{"ok":true,"topup_id":"old","state":"paid","amount_msat":100352}"""
        assertEquals(TopUpReply.Ok(TopUp("old", 100_352, "", 0, "paid")), parseTopUp(200, old))
    }

    @Test fun zeroFeeQuoteStillVerifiesTheSignedTotal() {
        val free = quoteBody.replace("249900000", "250000000")
            .replace("\"topup_fee_msat\":100000", "\"topup_fee_msat\":0")
        val t = (parseTopUp(200, free) as TopUpReply.Ok).value
        assertEquals(TopUpQuote(t.amountMsat, 0), t.quote)
    }

    @Test fun createTopUpSendsTheCard() {
        val f = HeaderFake(raw(200, quoteBody))
        TillClient({ "http://h:1" }, f, { "tok" }).createTopUp(100_000, "r1", "6f94b19b") as TopUpReply.Ok
        assertTrue(f.body!!.contains("\"short_id\":\"6f94b19b\""))
        val g = HeaderFake(raw(200, quoteBody))
        TillClient({ "http://h:1" }, g, { "tok" }).createTopUp(100_000, "r1")
        assertFalse(g.body!!.contains("short_id"))
    }

    @Test fun cardBalanceShortId() {
        val r = parseCardBalance(200, """{"ok":true,"live_msat":5,"notes":[],"free_slots":[1,4],"short_id":"6f94b19b"}""") as BalanceResult.Read
        assertEquals("6f94b19b", r.balance.shortId)
        val n = parseCardBalance(200, """{"ok":true,"live_msat":5,"notes":[],"free_slots":[]}""") as BalanceResult.Read
        assertNull(n.balance.shortId)
    }

    /** ENG-867: the till's reply carries what it holds back beside the payable `live_msat`. */
    @Test fun cardBalanceReadsWhatIsOnHold() {
        val f = Fake(raw(200, """{"ok":true,"live_msat":65536,"stranded_msat":131072,"stranded_until_ms":1798000000000,
            "notes":[{"slot":0,"msat":65536,"status":"live"},{"slot":1,"msat":131072,"status":"live","stranded":true}],"free_slots":[],"short_id":"6f94b19b"}"""))
        val b = (client(f).cardBalance() as BalanceResult.Read).balance
        assertEquals("http://h:1/v1/card/balance", f.url); assertEquals("POST", f.method)
        assertEquals(CardBalance(65_536, listOf(CardNote(0, 65_536, "live"), CardNote(1, 131_072, "live")), emptyList(), "6f94b19b", 131_072, 1_798_000_000_000), b)
        val due = parseCardBalance(200, """{"ok":true,"live_msat":0,"stranded_msat":131072,"stranded_until_ms":null,"notes":[],"free_slots":[]}""") as BalanceResult.Read
        assertEquals(131_072L, due.balance.strandedMsat); assertNull(due.balance.strandedUntilMs)
    }

    /** A till from before these fields sends neither: nothing on hold and no date. */
    @Test fun cardBalanceFromAnOlderTill() {
        val b = (client(Fake(raw(200, """{"ok":true,"live_msat":21000,"notes":[{"slot":0,"msat":21000,"status":"live"}],"free_slots":[1,2]}"""))).cardBalance() as BalanceResult.Read).balance
        assertEquals(CardBalance(21_000, listOf(CardNote(0, 21_000, "live")), listOf(1, 2)), b)
        assertEquals(0L, b.strandedMsat); assertNull(b.strandedUntilMs)
    }

    @Test fun createTopUpRefused() {
        val r = client(Fake(raw(400, """{"ok":false,"error":"bad_amount","detail":"too much"}"""))).createTopUp(1, "r") as TopUpReply.Refused
        assertEquals("bad_amount", r.error); assertEquals("too much", r.detail); assertEquals(400, r.httpStatus)
        assertEquals(TopUpProblem.BAD_AMOUNT, topUpProblem(r))
    }

    @Test fun createTopUpMissingInvoiceIsBadResponse() {
        val r = client(Fake(raw(200, """{"topup_id":"t1","amount_msat":1}"""))).createTopUp(1, "r")
        assertTrue((r as TopUpReply.Failed).error is TillError.BadResponse)
    }

    @Test fun createTopUpUnreachable() {
        val r = client(Fake(ex = IOException("x"))).createTopUp(1, "r") as TopUpReply.Failed
        assertEquals(TillError.Unreachable, r.error)
        assertEquals(TopUpProblem.TILL_UNREACHABLE, topUpProblem(r))
    }

    @Test fun topUpStatusOk() {
        val f = Fake(raw(200, """{"topup_id":"t 1","amount_msat":5,"state":"paid","load_txid":null}"""))
        val r = client(f).topUpStatus("t 1") as TopUpReply.Ok
        assertEquals(TopUpStatus("t 1", 5, "paid", null, null), r.value)
        assertEquals("GET", f.method); assertEquals("http://h:1/v1/topup/t+1", f.url)
    }

    @Test fun loadTopUpSendsTheLinkAndParsesLoaded() {
        val f = HeaderFake(raw(200, """{"topup_id":"t1","amount_msat":5,"state":"loaded","load_txid":"abc"}"""))
        val r = TillClient({ "http://h:1/" }, f).loadTopUp("t1", "L9") as TopUpReply.Ok
        assertEquals("abc", r.value.loadTxid)
        assertEquals("http://h:1/v1/topup/t1/load", f.url); assertEquals("POST", f.method)
        assertEquals("L9", f.headers["X-Card-Link"])
    }

    @Test fun loadTopUpErrorsSort() {
        fun p(code: String, s: Int = 409, d: String = "") = topUpProblem(client(Fake(raw(s, """{"ok":false,"error":"$code","detail":"$d"}"""))).loadTopUp("t1"))
        assertEquals(TopUpProblem.CARD_FULL, p("card_full"))
        assertEquals(TopUpProblem.EXPIRED, p("expired", 410))
        assertEquals(TopUpProblem.CARD_MOVED, p("card_link_gone"))
        assertEquals(TopUpProblem.CARD_MOVED, p("card_lost"))
        assertEquals(TopUpProblem.NOT_OUR_CARD, p("card_error", 502, "a different card"))
        assertEquals(TopUpProblem.CARD_SERVICE, p("ops_not_connected", 503))
        assertEquals(TopUpProblem.OTHER, p("not_paid"))
        val t = client(Fake(ex = SocketTimeoutException())).loadTopUp("t1") as TopUpReply.Failed
        assertEquals(TopUpProblem.TIMEOUT, topUpProblem(t))
    }

    @Test fun waitingTopUpsParsesAndAsksForTheCard() {
        val f = Fake(raw(200, """{"ok":true,"topups":[{"topup_id":"w1","amount_msat":100352,"for_card":null,"created_at_ms":7},{"topup_id":"w2","amount_msat":65536,"for_card":"6f94b19b","created_at_ms":9}]}"""))
        val r = client(f).waitingTopUps("6f94b19b")!!
        assertEquals(listOf(WaitingTopUp("w1", 100_352, null, 7), WaitingTopUp("w2", 65_536, "6f94b19b", 9)), r)
        assertEquals("GET", f.method); assertEquals("http://h:1/v1/topups/waiting?short_id=6f94b19b", f.url)
    }

    // ---- the phone's offline kit and sync (docs/TILL-API.md) ----

    @Test fun offlineKitAsksForThisPhoneUnderTheTokenAndAnswersTheWholeBody() {
        val body = """{"ok":true,"kit":{"phone_id":"0123456789abcdef0123456789abcdef","expires_at_ms":9}}"""
        val f = HeaderFake(raw(200, body))
        val r = TillClient({ "http://h:1/" }, f, { "tok" }).offlineKit("0123456789abcdef0123456789abcdef") as TillResult.Ok
        assertEquals(body, r.value)
        assertEquals("GET", f.method); assertEquals("http://h:1/v1/offline/kit?phone=0123456789abcdef0123456789abcdef", f.url)
        assertNull(f.body); assertEquals("Bearer tok", f.headers["Authorization"])
    }

    @Test fun postOfflineChargesSendsTheDrainAsItIs() {
        val drain = """{"phone_id":"0123456789abcdef0123456789abcdef","charges":[{"txid":"aa"}]}"""
        val answer = """{"ok":true,"results":[{"txid":"aa","status":"queued","retry":false}]}"""
        val f = HeaderFake(raw(200, answer))
        val r = TillClient({ "http://h:1" }, f, { "tok" }).postOfflineCharges(drain) as TillResult.Ok
        assertEquals(answer, r.value)
        assertEquals("POST", f.method); assertEquals("http://h:1/v1/offline/charges", f.url)
        assertEquals(drain, f.body); assertEquals("Bearer tok", f.headers["Authorization"])
    }

    @Test fun theOfflineRoutesAnswerOnlyA200() {
        val c = { r: RawResponse -> client(Fake(r)) }
        assertEquals(TillResult.Err(TillError.BadResponse("HTTP 503 offline_not_ready")), c(raw(503, """{"ok":false,"error":"offline_not_ready","detail":"x"}""")).offlineKit("p"))
        assertEquals(TillResult.Err(TillError.BadResponse("HTTP 404")), c(raw(404, "<html>")).offlineKit("p"))
        assertEquals(TillResult.Err(TillError.BadResponse("HTTP 413")), c(raw(413, "")).postOfflineCharges("{}"))
        assertEquals(TillResult.Err(TillError.BadResponse("HTTP 400 bad_request")), c(raw(400, """{"ok":false,"error":"bad_request"}""")).postOfflineCharges("{}"))
        assertEquals(TillResult.Err(TillError.Unreachable), client(Fake(ex = IOException("x"))).offlineKit("p"))
        assertEquals(TillResult.Err(TillError.Interrupted), client(Fake(ex = PostConnectException(IOException("reset")))).postOfflineCharges("{}"))
        assertEquals(TillResult.Err(TillError.Timeout), client(Fake(ex = SocketTimeoutException())).postOfflineCharges("{}"))
    }

    @Test fun theOfflineCodesParse() {
        for (wire in listOf("offline_not_ready", "offline_kit_expired", "offline_cap_reached", "offline_note_invalid", "offline_pool_exhausted",
            "offline_unsupported_card", "card_not_genuine", "card_limit")) {
            val d = parseCharge(409, """{"ok":false,"error":"$wire","detail":"x"}""") as ChargeResult.Declined
            assertEquals(wire, d.code.wire); assertFalse(d.local); assertFalse(d.held)
        }
        val p = parseCharge(409, """{"ok":false,"error":"offline_pool_exhausted","suggested_msat":49000}""") as ChargeResult.Declined
        assertEquals(49_000L, p.suggestedMsat)
    }

    @Test fun waitingTopUpsIsNullOnAnyError() {
        assertNull(client(Fake(raw(404, """{"ok":false,"error":"not_found","detail":""}"""))).waitingTopUps("x"))
        assertNull(client(Fake(raw(200, "not json"))).waitingTopUps("x"))
        assertNull(client(Fake(raw(200, """{"ok":true}"""))).waitingTopUps("x"))
        assertNull(client(Fake(ex = IOException("x"))).waitingTopUps("x"))
        assertEquals(emptyList<WaitingTopUp>(), client(Fake(raw(200, """{"ok":true,"topups":[]}"""))).waitingTopUps("x"))
    }
}
