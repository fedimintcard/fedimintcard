import XCTest
@testable import FedimintCardPOS

final class MockTransport: HTTPTransport {
    var reply: Result<RawResponse, TransportError> = .success(RawResponse(status: 200, body: Data("{}".utf8)))
    private(set) var requests: [HTTPRequest] = []
    func send(_ req: HTTPRequest) async throws -> RawResponse {
        requests.append(req)
        return try reply.get()
    }
}

private func body(_ s: String) -> Data { Data(s.utf8) }

final class TillClientTests: XCTestCase {
    let pairing = TillPairing(baseURL: "http://10.0.0.2:9877", token: "deadbeef")

    func testHolderPINBindsScopePreservesLeadingZeroAndRejectsWrongReply() async throws {
        let t = MockTransport()
        let till = TillPairing(baseURL: "https://till.test", token: "test")
        let client = TillClient(pairing: { till }, transport: t)
        let wallet = String(repeating: "a", count: 64)
        let binding = HolderPINBinding(shortID: "00001234", first: true, wallet: wallet, till: till.baseURL)
        t.reply = .success(RawResponse(status: 200, body: body(#"{"ok":true,"short_id":"00001235","pin_set":true}"#)))
        let pin = Pin(bytes: Array("0123".utf8))
        let result = await client.setHolderPIN(binding, old: nil, new: pin, cardLink: "fresh")
        XCTAssertTrue(pin.isWiped)
        XCTAssertEqual(result, .uncertain)
        let req = try XCTUnwrap(t.requests.first)
        XCTAssertEqual(req.url.path, "/v1/card/first-pin")
        XCTAssertEqual(req.headers["X-Fedimint-Wallet"], wallet)
        XCTAssertEqual(req.headers["X-Card-Link"], "fresh")
        let fields = try XCTUnwrap(JSONSerialization.jsonObject(with: try XCTUnwrap(req.body)) as? [String: String])
        XCTAssertEqual(fields, ["short_id":"00001234", "new_pin":"0123"])
        let changedTill = TillClient(pairing: { self.pairing }, transport: t)
        _ = await changedTill.setHolderPIN(binding, old: nil, new: Pin(bytes: Array("5678".utf8)), cardLink: "fresh")
        XCTAssertEqual(t.requests.count, 1)
    }

    func testFirstPINExplainsAMissingOrRejectedTillHeader() async throws {
        let transport = MockTransport()
        let till = TillPairing(baseURL: "https://till.test", token: "test")
        let client = TillClient(pairing: { till }, transport: transport)
        let binding = HolderPINBinding(shortID: "00001234", first: true, wallet: nil, till: till.baseURL)
        for code in ["header_required", "header_rejected"] {
            transport.reply = .success(RawResponse(status: 503, body: body(#"{"ok":false,"error":"\#(code)"}"#)))
            let reply = await client.setHolderPIN(binding, old: nil, new: Pin(bytes: Array("0123".utf8)), cardLink: "fresh")
            XCTAssertEqual(reply, .declined("Till needs a current Bitcoin header. Try again when the till is online."))
        }
    }

    func testRefusesInvalidNewPINMetadataAndPreservesLegacyBalances() {
        let legacy = body(#"{"ok":true,"live_msat":1234}"#)
        guard case .read(let b) = TillParse.cardBalance(status: 200, body: legacy) else { return XCTFail() }
        XCTAssertNil(b.holderPIN)
        let wrong = body(#"{"ok":true,"short_id":"abcdef01","card_version":"4.0","holder_pin_required":true}"#)
        guard case .failed = TillParse.cardBalance(status: 200, body: wrong) else { return XCTFail() }
    }

    func testChargeSendsBearerLinkAndPinThenWipesPin() async throws {
        let t = MockTransport()
        t.reply = .success(RawResponse(status: 200, body: body(#"{"ok":true,"sale_id":7,"txid":"abcdef0123456789","price_msat":5000,"received_msat":5000,"overpaid_msat":0,"fees_msat":0,"inputs":[{"slot":0,"msat":8000}],"change":[{"slot":1,"msat":3000}],"collection_pending":false,"warnings":[],"duration_ms":900}"#)))
        let c = TillClient(pairing: { self.pairing }, transport: t)
        let pad = PinPad(); for d in [2, 4, 6, 8] { pad.press(d) }
        let pin = pad.take()!
        let r = await c.charge(priceMsat: 5000, clientRef: "ref-1", pin: pin, cardLink: "0123456789abcdef")
        XCTAssertTrue(pin.isWiped)
        guard case .success(let rc) = r else { return XCTFail("\(r)") }
        XCTAssertEqual(rc.saleId, 7); XCTAssertEqual(rc.change, [Note(slot: 1, msat: 3000)])
        let req = try XCTUnwrap(t.requests.first)
        XCTAssertEqual(req.method, "POST"); XCTAssertEqual(req.url.absoluteString, "http://10.0.0.2:9877/v1/charge")
        XCTAssertEqual(req.headers["Authorization"], "Bearer deadbeef")
        XCTAssertEqual(req.headers["X-Card-Link"], "0123456789abcdef")
        XCTAssertGreaterThanOrEqual(req.timeout, 120)
        let o = try JSONSerialization.jsonObject(with: try XCTUnwrap(req.body)) as! [String: Any]
        XCTAssertEqual(o["price_msat"] as? Int, 5000); XCTAssertEqual(o["client_ref"] as? String, "ref-1"); XCTAssertEqual(o["pin"] as? String, "2468")
    }

    func testChargeBodyWithoutPinAndEscaping() throws {
        let d = TillClient.chargeBody(priceMsat: 1, clientRef: "a\"b\\c", pin: nil)
        let o = try JSONSerialization.jsonObject(with: d) as! [String: Any]
        XCTAssertEqual(o["client_ref"] as? String, "a\"b\\c"); XCTAssertNil(o["pin"])
    }

    func testBalanceUsesLink() async {
        let t = MockTransport()
        t.reply = .success(RawResponse(status: 200, body: body(#"{"ok":true,"live_msat":21000,"notes":[{"slot":0,"msat":21000,"status":"live"}],"free_slots":[1,2]}"#)))
        let c = TillClient(pairing: { self.pairing }, transport: t)
        let r = await c.cardBalance(cardLink: "ffff")
        XCTAssertEqual(r, .read(CardBalance(liveMsat: 21000, notes: [CardNote(slot: 0, msat: 21000, status: "live")], freeSlots: [1, 2])))
        XCTAssertEqual(t.requests.first?.headers["X-Card-Link"], "ffff")
        XCTAssertEqual(t.requests.first?.url.path, "/v1/card/balance")
    }

    /// ENG-867: the till's reply carries what it holds back beside the payable `live_msat`.
    func testBalanceReadsWhatIsOnHold() async {
        let t = MockTransport()
        t.reply = .success(RawResponse(status: 200, body: body(#"{"ok":true,"live_msat":65536,"stranded_msat":131072,"stranded_until_ms":1798000000000,"notes":[{"slot":0,"msat":65536,"status":"live"},{"slot":1,"msat":131072,"status":"live","stranded":true}],"free_slots":[],"short_id":"6f94b19b"}"#)))
        let c = TillClient(pairing: { self.pairing }, transport: t)
        let r = await c.cardBalance(cardLink: "ffff")
        XCTAssertEqual(r, .read(CardBalance(liveMsat: 65_536, notes: [CardNote(slot: 0, msat: 65_536, status: "live"), CardNote(slot: 1, msat: 131_072, status: "live")],
                                            freeSlots: [], shortId: "6f94b19b", strandedMsat: 131_072, strandedUntilMs: 1_798_000_000_000)))
        let due = TillParse.cardBalance(status: 200, body: body(#"{"ok":true,"live_msat":0,"stranded_msat":131072,"stranded_until_ms":null,"notes":[],"free_slots":[]}"#))
        XCTAssertEqual(due, .read(CardBalance(liveMsat: 0, notes: [], freeSlots: [], strandedMsat: 131_072, strandedUntilMs: nil)), "no date to wait for")
    }

    /// A till from before these fields sends neither: nothing on hold and no date.
    func testABalanceFromAnOlderTillHasNothingOnHold() {
        guard case .read(let b) = TillParse.cardBalance(status: 200, body: body(#"{"ok":true,"live_msat":21000,"notes":[],"free_slots":[1,2]}"#)) else {
            return XCTFail("not read")
        }
        XCTAssertEqual(b.liveMsat, 21_000)
        XCTAssertEqual(b.strandedMsat, 0)
        XCTAssertNil(b.strandedUntilMs)
        XCTAssertNil(onHoldText(strandedMsat: b.strandedMsat, untilMs: b.strandedUntilMs, nowMs: 0, timeZone: .current))
    }

    /// A value that is not a number reads as absent; the payable balance still shows.
    func testOddHoldValuesReadAsAbsent() {
        for (extra, held) in [(#""stranded_msat":null"#, Int64(0)), (#""stranded_msat":"65536""#, 0), (#""stranded_msat":{}"#, 0),
                              (#""stranded_msat":65536,"stranded_until_ms":"soon""#, 65_536), (#""stranded_msat":65536,"stranded_until_ms":[1]"#, 65_536)] {
            guard case .read(let b) = TillParse.cardBalance(status: 200, body: body(#"{"ok":true,"live_msat":5,"# + extra + #","notes":[],"free_slots":[]}"#)) else {
                XCTFail(extra); continue
            }
            XCTAssertEqual(b.liveMsat, 5, extra)
            XCTAssertEqual(b.strandedMsat, held, extra)
            XCTAssertNil(b.strandedUntilMs, extra)
        }
    }

    func testNotPairedSendsNothing() async {
        let t = MockTransport()
        let c = TillClient(pairing: { nil }, transport: t)
        let pin = Pin(bytes: Array("1234".utf8))
        let r = await c.charge(priceMsat: 1, clientRef: "r", pin: pin, cardLink: nil)
        XCTAssertEqual(r, .failed(.notPaired)); XCTAssertTrue(pin.isWiped); XCTAssertTrue(t.requests.isEmpty)
    }

    func testTransportFailuresMap() async {
        let t = MockTransport()
        let c = TillClient(pairing: { self.pairing }, transport: t)
        t.reply = .failure(.timeout)
        let r1 = await c.charge(priceMsat: 1, clientRef: "r", pin: nil, cardLink: nil)
        XCTAssertEqual(r1, .failed(.timeout))
        t.reply = .failure(.unreachable)
        let r2 = await c.status()
        XCTAssertEqual(r2, .err(.unreachable))
        t.reply = .failure(.interrupted)
        let r3 = await c.charge(priceMsat: 1, clientRef: "r", pin: nil, cardLink: nil)
        XCTAssertEqual(r3, .failed(.interrupted))
    }

    func testStatusAndUnauthorized() async {
        let t = MockTransport()
        let c = TillClient(pairing: { self.pairing }, transport: t)
        t.reply = .success(RawResponse(status: 200, body: body(#"{"federation_id":"ab","federation_name":"Island","wallet_balance_msat":123000,"card_relay_ok":false,"busy":false}"#)))
        let s = await c.status()
        XCTAssertEqual(s, .ok(TillStatus(federationId: "ab", federationName: "Island", walletBalanceMsat: 123000, cardRelayOk: false, busy: false)))
        XCTAssertEqual(t.requests.last?.headers["Authorization"], "Bearer deadbeef")
        t.reply = .success(RawResponse(status: 401, body: body(#"{"ok":false,"error":"unauthorized"}"#)))
        let s2 = await c.status()
        XCTAssertEqual(s2, .err(.unauthorized))
        let s3 = await c.charge(priceMsat: 1, clientRef: "r", pin: nil, cardLink: "x")
        XCTAssertEqual(s3, .declined(code: .unauthorized, detail: "", httpStatus: 401))
    }

    func testStatusReadsTheOfflineQueue() {
        let r = TillParse.status(body(#"{"federation_id":"ab","federation_name":null,"wallet_balance_msat":1,"card_relay_ok":true,"busy":false,"offline":{"queued":3,"queued_msat":4500000,"double_spent":1,"cap_msat":100000000,"cap_count":20}}"#))
        guard case .ok(let s) = r else { return XCTFail() }
        XCTAssertEqual(s.offlineQueued, 3); XCTAssertEqual(s.offlineQueuedMsat, 4_500_000); XCTAssertEqual(s.offlineDoubleSpent, 1)
        XCTAssertEqual(waitingToSyncText(s.offlineQueued), "3 payments waiting to sync")
        XCTAssertEqual(waitingToSyncText(1), "1 payment waiting to sync")
        XCTAssertNil(waitingToSyncText(0))
    }

    func testStatusWithoutOrWithOddOfflineFieldsIsNothingQueued() {
        let base = #""federation_id":"ab","wallet_balance_msat":1,"card_relay_ok":true,"busy":false"#
        for extra in ["", #","offline":null"#, #","offline":true"#, #","offline":{}"#, #","offline":{"queued":"many"}"#,
                      #","offline":{"double_spent":null}"#, #","offline":{"double_spent":"2"}"#] {
            guard case .ok(let s) = TillParse.status(body("{" + base + extra + "}")) else { return XCTFail(extra) }
            XCTAssertEqual(s.offlineQueued, 0, extra); XCTAssertNil(s.offlineDoubleSpent, extra)
        }
    }

    func testChargeAnsweredOfflineIsMarkedAndSaysPaidOffline() {
        guard case .success(let rc) = TillParse.charge(status: 200, body: body(#"{"ok":true,"offline":true,"txid":"t","price_msat":5000,"received_msat":5000}"#)) else { return XCTFail() }
        XCTAssertTrue(rc.offline)
        XCTAssertEqual(receiptHeadline(rc), "Paid offline · 5 sats")
        guard case .success(let on) = TillParse.charge(status: 200, body: body(#"{"ok":true,"txid":"t","price_msat":5000}"#)) else { return XCTFail() }
        XCTAssertFalse(on.offline)
        XCTAssertEqual(receiptHeadline(on), "Paid 5 sats")
        guard case .success(let no) = TillParse.charge(status: 200, body: body(#"{"ok":true,"offline":false,"price_msat":5000}"#)) else { return XCTFail() }
        XCTAssertFalse(no.offline)
    }

    func testSalesParse() {
        let r = TillParse.sales(body(#"{"count":1,"total_price_msat":5000,"total_received_msat":5000,"sales":[{"id":1,"ts_unix_ms":1700000000000,"price_msat":5000,"received_msat":5000,"overpaid_msat":0,"fees_msat":0,"txid":"t","inputs":[],"change":[],"client_ref":null}]}"#))
        guard case .ok(let l) = r else { return XCTFail() }
        XCTAssertEqual(l.sales.first?.clientRef, nil); XCTAssertEqual(l.count, 1)
    }
}

final class ErrorMappingTests: XCTestCase {
    func testEveryWireCodeParses() {
        for c in ChargeErrorCode.allCases where c != .unknown {
            let r = TillParse.charge(status: 409, body: Data(#"{"ok":false,"error":"\#(c.rawValue)","detail":"x"}"#.utf8))
            XCTAssertEqual(r, .declined(code: c, detail: "x", httpStatus: 409))
            // `ops_not_connected` and `forbidden` are listed so that they stay refusals (a code the app
            // does not know leaves the sale unresolved), and read in the till's own words, as before
            // they were listed.
            XCTAssertEqual(ErrorKind.from(c) == .unknown, c == .opsNotConnected || c == .forbidden, c.rawValue)
        }
        XCTAssertEqual(ChargeErrorCode.fromWire("nonsense"), .unknown)
        XCTAssertEqual(ChargeErrorCode.fromWire(nil), .unknown)
    }

    func testNoRoomForChangeOfflineCarriesTheSuggestion() {
        let body = #"{"ok":false,"error":"offline_no_change_room","detail":"d","suggested_msat":12000,"suggest_below_msat":12000,"suggest_above_msat":null}"#
        XCTAssertEqual(TillParse.charge(status: 409, body: Data(body.utf8)),
                       .declined(code: .offlineNoChangeRoom, detail: "d", httpStatus: 409, suggestedMsat: 12_000))
        let none = #"{"ok":false,"error":"offline_no_change_room","detail":"d","suggested_msat":null}"#
        XCTAssertEqual(TillParse.charge(status: 409, body: Data(none.utf8)), .declined(code: .offlineNoChangeRoom, detail: "d", httpStatus: 409))
    }

    func testUnreadableBodies() {
        XCTAssertEqual(TillParse.charge(status: 202, body: Data("x".utf8)), .declined(code: .undecided, detail: "", httpStatus: 202))
        XCTAssertEqual(TillParse.charge(status: 200, body: Data("x".utf8)), .failed(.interrupted))
        XCTAssertEqual(TillParse.charge(status: 500, body: Data("x".utf8)), .failed(.interrupted))
        XCTAssertEqual(TillParse.charge(status: 400, body: Data("x".utf8)), .failed(.badResponse("bad json")))
    }

    /// A 5xx whose body is not the till's JSON comes from something in front of the till (a
    /// gateway, a proxy that gave up first) while the till may still take the sale: outcome
    /// unknown, as a connection cut after the request was sent. An unreadable 3xx or 4xx stays a
    /// plain error, and the till's own JSON at a 5xx is its answer, as before.
    func testAnUnreadable5xxIsAnOutcomeUnknown() {
        let html = "<html><body><h1>502 Bad Gateway</h1></body></html>"
        for body in [html, "", #"{"message":"upstream timed out"}"#] {
            for status in [500, 502, 503, 504] {
                XCTAssertEqual(TillParse.charge(status: status, body: Data(body.utf8)), .failed(.interrupted), "\(status) \(body)")
            }
        }
        for status in [302, 400, 404, 413] {
            XCTAssertEqual(TillParse.charge(status: status, body: Data(html.utf8)), .failed(.badResponse("bad json")), "\(status)")
        }
        XCTAssertEqual(TillParse.charge(status: 401, body: Data(html.utf8)), .declined(code: .unauthorized, detail: "", httpStatus: 401))
        XCTAssertEqual(TillParse.charge(status: 202, body: Data(html.utf8)), .declined(code: .undecided, detail: "", httpStatus: 202))
        XCTAssertEqual(TillParse.charge(status: 503, body: Data(#"{"ok":false,"error":"recovering","detail":"d"}"#.utf8)),
                       .declined(code: .recovering, detail: "d", httpStatus: 503))
    }

    func testBalanceDistinguishesFederationMismatchFromRegistryFailure() {
        func result(_ status: Int, _ code: String, _ detail: String) -> BalanceProblem {
            let body = Data(#"{"ok":false,"error":"\#(code)","detail":"\#(detail)"}"#.utf8)
            return balanceProblem(TillParse.cardBalance(status: status, body: body))
        }
        let deployed = "ops refused (409): the card belongs to a different federation or mint"
        XCTAssertEqual(result(502, "ops_refused", deployed), .wrongFederation)
        XCTAssertEqual(result(409, "wrong_federation", ""), .wrongFederation)
        XCTAssertEqual(result(502, "ops_refused", "ops refused (403): forbidden"), .cardService)
        XCTAssertEqual(result(502, "ops_refused", deployed + " elsewhere"), .cardService)
        XCTAssertEqual(result(502, "ops_unreachable", deployed), .cardService)
        XCTAssertEqual(balanceErrorCopy(.wrongFederation).0, "Different federation or mint")
        XCTAssertEqual(balanceErrorCopy(.wrongFederation).1, "Use a till connected to this card's federation and mint.")
    }

    /// Every code docs/TILL-API.md gives `POST /v1/charge` (its table, and `card_link_gone`,
    /// `unauthorized` and `forbidden` above it) is one the app knows. An `error` the app does not
    /// know leaves the sale unresolved, so a documented refusal missing from `ChargeErrorCode` would
    /// read as "Outcome unknown". The list is copied from the doc.
    func testEveryDocumentedChargeCodeIsKnown() {
        let documented = [
            "bad_request", "conflict", "busy", "no_card", "relay_unreachable", "card_error", "insufficient", "notes_held", "no_exact_plan",
            "declined", "undecided", "recovering", "pin_required", "wrong_pin", "pin_wait", "old_card", "sign_check_failed", "card_changed", "unknown_card",
            "ops_unreachable", "ops_refused", "ops_not_connected", "card_limit", "offline_unsupported_card", "offline_not_ready",
            "card_not_genuine", "offline_no_change_room", "offline_cap_reached", "offline_note_invalid", "offline_kit_expired",
            "offline_pool_exhausted", "internal",
            // § Auth and the card link.
            "card_link_gone", "unauthorized", "forbidden",
        ]
        for code in documented { XCTAssertNotEqual(ChargeErrorCode.fromWire(code), .unknown, code) }
    }

    /// What the screen says for each outcome the card or the till can report (DESIGN 4.0 sections 3, 5, 7).
    func testOutcomeMessages() {
        XCTAssertEqual(wrongPinCopy(1), "Wrong PIN. 1 wrong try in a row")
        XCTAssertEqual(wrongPinCopy(15), "Wrong PIN. 15 wrong tries in a row")
        XCTAssertEqual(wrongPinCopy(nil), "Wrong PIN")
        XCTAssertEqual(wrongPinCopy(0), "Wrong PIN")
        XCTAssertEqual(errorCopy(.wrongPin, "d", wrongTries: 3).0, "Wrong PIN. 3 wrong tries in a row")
        XCTAssertEqual(errorCopy(.pinWait, "d", waitS: 12).0, "Hold the card, about 12 s")
        XCTAssertEqual(errorCopy(.pinWait, "d", waitS: 12).1, "Tap again to finish the wait")
        XCTAssertEqual(errorCopy(.pinWait, "d").0, "Hold the card")
        XCTAssertEqual(errorCopy(.signCheckFailed, "d").0, "Nothing was spent")
        XCTAssertEqual(errorCopy(.signCheckFailed, "d").1, "The card did not sign. Tap again.")
        XCTAssertEqual(errorCopy(.oldCard, "d").0, "Old card")
        XCTAssertEqual(errorCopy(.oldCard, "d").1, "This card needs a reset and a new set-up.")
        XCTAssertEqual(holdingCopy(5), "Hold the card, about 5 s")
        XCTAssertEqual(holdingCopy(0), "Paying… keep the card on the phone")
        for k in [ErrorKind.pinWait, .signCheckFailed, .wrongPin] { XCTAssertTrue(k.definitive, "\(k)") }
        // Answered before the till settles an earlier attempt: it proves nothing about one.
        XCTAssertFalse(ErrorKind.oldCard.definitive)
    }

    func testNoScreenSaysTriesLeftOrBlocked() {
        for k in ErrorKind.allCases {
            let (t, d) = errorCopy(k, "d", waitS: 3, wrongTries: 3)
            for text in [t, d] { XCTAssertNil(text.range(of: "tries left|try left|blocked", options: [.regularExpression, .caseInsensitive]), "\(k): \(text)") }
        }
    }

    func testDeclinedFieldsParse() {
        let w = TillParse.charge(status: 423, body: Data(#"{"ok":false,"error":"pin_wait","detail":"d","wait_s":12}"#.utf8))
        XCTAssertEqual(w, .declined(code: .pinWait, detail: "d", httpStatus: 423, suggestedMsat: nil, wrongTries: nil, waitS: 12))
        let r = TillParse.charge(status: 403, body: Data(#"{"ok":false,"error":"wrong_pin","detail":"d","wrong_tries":3,"wait_s":4}"#.utf8))
        XCTAssertEqual(r, .declined(code: .wrongPin, detail: "d", httpStatus: 403, suggestedMsat: nil, wrongTries: 3, waitS: 4))
        XCTAssertEqual(ChargeErrorCode.fromWire("old_card"), .oldCard)
        XCTAssertEqual(ChargeErrorCode.fromWire("sign_check_failed"), .signCheckFailed)
        XCTAssertEqual(ChargeErrorCode.fromWire("pin_blocked"), .unknown)
    }

    func testKinds() {
        XCTAssertTrue(ErrorKind.undecided.needsSalesCheck); XCTAssertTrue(ErrorKind.timeoutUnknown.needsSalesCheck)
        for k: ErrorKind in [.pinRequired, .cardChanged, .unknownCard, .opsUnreachable, .opsRefused, .cardLinkGone, .unauthorized] {
            XCTAssertFalse(k.definitive, "\(k) proves nothing about an earlier attempt")
        }
        XCTAssertTrue(ErrorKind.wrongPin.definitive); XCTAssertTrue(ErrorKind.insufficient.definitive)
        XCTAssertFalse(ErrorKind.oldCard.retryable); XCTAssertTrue(ErrorKind.pinWait.retryable); XCTAssertTrue(ErrorKind.signCheckFailed.retryable); XCTAssertTrue(ErrorKind.busy.retryable)
        XCTAssertEqual(ErrorKind.from(TillError.unreachable), .tillUnreachable)
        XCTAssertEqual(ErrorKind.from(TillError.interrupted), .timeoutUnknown)
    }

    func testBalanceProblems() {
        XCTAssertEqual(balanceProblem(.refused(code: .cardError, detail: "different card presented")), .notOurCard)
        XCTAssertEqual(balanceProblem(.refused(code: .cardError, detail: "SW 6A82")), .notOurCard)
        XCTAssertEqual(balanceProblem(.refused(code: .cardError, detail: "tag lost")), .cardMoved)
        XCTAssertEqual(balanceProblem(.refused(code: .cardLinkGone, detail: "")), .cardMoved)
        XCTAssertEqual(balanceProblem(.refused(code: .busy, detail: "")), .busy)
        XCTAssertEqual(balanceProblem(.refused(code: .opsRefused, detail: "")), .cardService)
        XCTAssertEqual(balanceProblem(.refused(code: .unauthorized, detail: "")), .notPaired)
        XCTAssertEqual(balanceProblem(.failed(.timeout)), .timeout)
        XCTAssertEqual(balanceProblem(.failed(.unreachable)), .tillUnreachable)
    }

    func testCopyIsPlainAndNeverEmptyTitle() {
        let kinds: [ErrorKind] = [.badRequest, .busy, .noCard, .relayUnreachable, .cardError, .insufficient, .noExactPlan, .declined,
                                  .undecided, .recovering, .conflict, .pinRequired, .wrongPin, .pinWait, .oldCard, .signCheckFailed, .cardChanged, .unknownCard,
                                  .opsUnreachable, .opsRefused, .cardLinkGone, .unauthorized, .internal, .unknown, .tillUnreachable,
                                  .timeoutUnknown, .notPaired, .offlineNoChangeRoom, .notesHeld]
        for k in kinds {
            let (t, d) = errorCopy(k, "")
            XCTAssertFalse(t.isEmpty)
            XCTAssertFalse((t + d).lowercased().contains("adb"), "\(k) mentions adb")
        }
        XCTAssertEqual(errorCopy(.pinWait, "", waitS: 12).0, "Hold the card, about 12 s")
        XCTAssertEqual(errorCopy(.insufficient, "").0, "Card balance too low")
        // `notes_held` (402): a refusal of its own, never "Outcome unknown"; nothing moved; the till's msat detail is not shown.
        XCTAssertEqual(ErrorKind.from(ChargeErrorCode.fromWire("notes_held")), .notesHeld)
        XCTAssertTrue(ErrorKind.notesHeld.definitive)
        XCTAssertFalse(ErrorKind.notesHeld.needsSalesCheck)
        XCTAssertEqual(errorCopy(.notesHeld, "the card can pay 1000 msat now").0, "Part of the balance is on hold")
        XCTAssertEqual(errorCopy(.notesHeld, "the card can pay 1000 msat now").1, "Some of this card's money can't be used. A smaller amount may work, or take another payment.")
        XCTAssertEqual(errorCopy(.noExactPlan, "").0, "Can't take this amount")
        XCTAssertEqual(errorCopy(.noExactPlan, "").1, "This card can't pay it in one tap. Try a smaller amount, or take this sale another way.")
        // Offline with no slot for change is not a full card (OFFLINE-PLAN.md § 10).
        XCTAssertEqual(errorCopy(.offlineNoChangeRoom, "d", suggestedMsat: 12_000).0, "No room for change offline")
        XCTAssertEqual(errorCopy(.offlineNoChangeRoom, "d", suggestedMsat: 12_000).1, "This card can't take change while offline. Try 12 sats")
        XCTAssertEqual(errorCopy(.offlineNoChangeRoom, "d").1, "This card can't take change while offline. Try another amount")
        for p: BalanceProblem in [.cardMoved, .notOurCard, .tillUnreachable, .relayUnreachable, .busy, .cardService, .timeout, .notPaired, .other] {
            XCTAssertFalse(balanceErrorCopy(p).0.isEmpty)
        }
    }

    /// `no_exact_plan` reads the same whatever the till's `detail` says: each sentence the planner
    /// gives a charge it refuses with this code today, the first of them without its "cash out and
    /// reload" clause, or nothing. The detail speaks of msat, notes and slots, and asks for a top up
    /// or a cash out nobody at the counter can give, so it is never shown.
    func testNoExactPlanReadsTheSameWhateverTheTillSays() throws {
        let title = "Can't take this amount"
        let body = "This card can't pay it in one tap. Try a smaller amount, or take this sale another way."
        let details = [
            "a spend of 60000 msat needs more than 3 of the card's notes; spend a smaller amount, or cash out and reload to merge notes",
            "no exact-balance spend of 60000 msat with 2 free slot(s); top up to get more free slots, or spend a different amount",
            "33 live notes is more than a card can hold; state file is inconsistent",
            "a spend of 60000 msat needs more than 3 of the card's notes; spend a smaller amount, or pay another way",
            "",
        ]
        for detail in details {
            let answer = try JSONSerialization.data(withJSONObject: ["ok": false, "error": "no_exact_plan", "detail": detail] as [String: Any])
            let r = TillParse.charge(status: 422, body: answer)
            XCTAssertEqual(r, .declined(code: .noExactPlan, detail: detail, httpStatus: 422), detail)
            guard case .declined(let code, let d, _, _, _, _) = r else { return XCTFail(detail) }
            let (t, b) = errorCopy(ErrorKind.from(code), d)
            XCTAssertEqual(t, title, detail)
            XCTAssertEqual(b, body, detail)
            for word in ["top up", "cash out", "msat", "slot", "note"] {
                XCTAssertFalse((t + " " + b).lowercased().contains(word), "\"\(word)\" shown for: \(detail)")
            }
        }
    }
}

/// The phone's offline routes (docs/TILL-API.md): the kit and the sync.
final class OfflineRoutesTests: XCTestCase {
    let pairing = TillPairing(baseURL: "http://10.0.0.2:9877", token: "deadbeef")

    func testTheKitIsAskedForThisPhone() async throws {
        let t = MockTransport()
        t.reply = .success(RawResponse(status: 200, body: Data(#"{"ok":true,"kit":{}}"#.utf8)))
        let c = TillClient(pairing: { self.pairing }, transport: t)
        let r = await c.offlineKit(phoneId: "0123456789abcdef0123456789abcdef")
        XCTAssertEqual(r, .ok(Data(#"{"ok":true,"kit":{}}"#.utf8)), "the answer as it is: the core takes it whole")
        let req = try XCTUnwrap(t.requests.first)
        XCTAssertEqual(req.method, "GET")
        XCTAssertEqual(req.url.absoluteString, "http://10.0.0.2:9877/v1/offline/kit?phone=0123456789abcdef0123456789abcdef")
        XCTAssertEqual(req.headers["Authorization"], "Bearer deadbeef")
        XCTAssertNil(req.body)
        XCTAssertEqual(req.timeout, 30)
    }

    func testTheSyncPostsTheDrainedBodyAsItIs() async throws {
        let t = MockTransport()
        t.reply = .success(RawResponse(status: 200, body: Data(#"{"ok":true,"results":[]}"#.utf8)))
        let c = TillClient(pairing: { self.pairing }, transport: t)
        let body = #"{"phone_id":"ab","charges":[{"txid":"t1"}]}"#
        let r = await c.postOfflineCharges(body)
        XCTAssertEqual(r, .ok(Data(#"{"ok":true,"results":[]}"#.utf8)))
        let req = try XCTUnwrap(t.requests.first)
        XCTAssertEqual(req.method, "POST")
        XCTAssertEqual(req.url.path, "/v1/offline/charges")
        XCTAssertEqual(req.headers["Content-Type"], "application/json")
        XCTAssertEqual(req.headers["Authorization"], "Bearer deadbeef")
        XCTAssertEqual(req.body, Data(body.utf8))
        XCTAssertNil(req.headers["X-Card-Link"])
    }

    func testOnlyA200IsAnAnswer() async {
        let t = MockTransport()
        let c = TillClient(pairing: { self.pairing }, transport: t)
        let cases: [(Result<RawResponse, TransportError>, TillResult<Data>)] = [
            (.success(RawResponse(status: 401, body: Data())), .err(.unauthorized)),
            (.success(RawResponse(status: 403, body: Data())), .err(.unauthorized)),
            (.success(RawResponse(status: 503, body: Data(#"{"ok":false,"error":"offline_not_ready"}"#.utf8))), .err(.badResponse("HTTP 503"))),
            (.success(RawResponse(status: 413, body: Data())), .err(.badResponse("HTTP 413"))),
            (.success(RawResponse(status: 202, body: Data())), .err(.badResponse("HTTP 202"))),
            (.failure(.unreachable), .err(.unreachable)),
            (.failure(.timeout), .err(.timeout)),
        ]
        for (reply, want) in cases {
            t.reply = reply
            let kit = await c.offlineKit(phoneId: "ab")
            XCTAssertEqual(kit, want, "\(reply)")
            let sync = await c.postOfflineCharges("{}")
            XCTAssertEqual(sync, want, "\(reply)")
        }
        let none = TillClient(pairing: { nil }, transport: t)
        let r = await none.offlineKit(phoneId: "ab")
        XCTAssertEqual(r, .err(.notPaired))
    }
}
