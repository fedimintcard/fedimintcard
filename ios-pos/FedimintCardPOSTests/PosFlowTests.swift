import XCTest
@testable import FedimintCardPOS

final class PosFlowTests: XCTestCase {
    private var n = 0
    private func flow(_ sats: Int = 5) -> PosFlow {
        let f = PosFlow { self.n += 1; return "ref\(self.n)" }
        for c in String(sats) { f.pad.press(Int(String(c))!) }
        return f
    }
    private let receipt = ChargeReceipt(saleId: 1, txid: "t", priceMsat: 5000, receivedMsat: 5000, overpaidMsat: 0, feesMsat: 0,
                                        inputs: [], change: [], collectionPending: false, warnings: [], durationMs: 1)
    private func declined(_ c: ChargeErrorCode, _ d: String = "d") -> ChargeResult { .declined(code: c, detail: d, httpStatus: 409) }
    private func typePin(_ f: PosFlow, _ p: String = "1234") { for c in p { f.pinPad.press(Int(String(c))!) } }

    /// Charge, PIN, Pay, card tapped: returns the StartCharge effect.
    @discardableResult
    private func chargeToSigning(_ f: PosFlow, pin: String = "1234") -> (Int, String, Pin?) {
        if case .entering = f.state { f.dispatch(.chargePressed) }
        typePin(f, pin)
        let fx = f.dispatch(.pinConfirmed)
        guard case .startCardSession(.charge)? = fx.first else { XCTFail("no NFC session: \(fx)"); return (0, "", nil) }
        let fx2 = f.dispatch(.cardPresent)
        guard case .startCharge(let id, _, let ref, let pin)? = fx2.first else { XCTFail("no charge"); return (0, "", nil) }
        return (id, ref, pin)
    }

    private func signingId(_ f: PosFlow) -> Int { if case .signing(_, let id, _, _) = f.state { return id }; return -1 }

    private func showHolder(_ f: PosFlow, first: Bool) {
        f.dispatch(.cardBalanceOpened)
        guard case .startBalanceRead(let id)? = f.dispatch(.cardPresent).first else { return XCTFail() }
        let b = HolderPINBinding(shortID: "01234567", first: first, wallet: nil, till: "https://till.test")
        f.dispatch(.balanceDone(readId: id, result: .read(CardBalance(liveMsat: 0, notes: [], freeSlots: [], shortId: b.shortID, holderPIN: b))))
    }

    func testBalanceWaitsForFirstPINButActivatedCardsStillTimeOut() {
        for isNew in [true, false] {
            let f = flow()
            showHolder(f, first: isNew)
            guard case .balanceShown(let id, _, _, _, _) = f.state else { return XCTFail() }
            XCTAssertEqual(f.needsFirstPIN, isNew)
            f.dispatch(.balanceExpired(readId: id))
            if isNew {
                f.dispatch(.topUpPressed)
                XCTAssertEqual(f.state, .holderEntry(.new, mismatch: false))
            } else {
                XCTAssertEqual(f.state, .entering)
            }
        }
    }

    func testFirstHolderPINNeedsConfirmationSameCardAndSuccessfulReplyBeforeFunding() {
        let f = flow()
        showHolder(f, first: true)
        f.dispatch(.topUpPressed)
        XCTAssertEqual(f.state, .holderEntry(.new, mismatch: false))
        typePin(f, "0123"); f.dispatch(.pinConfirmed)
        typePin(f, "0124"); XCTAssertTrue(f.dispatch(.pinConfirmed).isEmpty)
        XCTAssertEqual(f.state, .holderEntry(.new, mismatch: true))
        XCTAssertFalse(f.holdsPin)
        typePin(f, "0123"); f.dispatch(.pinConfirmed)
        typePin(f, "0123")
        guard case .startCardSession(.holderPIN)? = f.dispatch(.pinConfirmed).first else { return XCTFail() }
        guard case .setHolderPIN(let job, let b, let old, let pin)? = f.dispatch(.cardPresent).first else { return XCTFail() }
        XCTAssertEqual(b.shortID, "01234567"); XCTAssertNil(old); pin.wipe()
        f.dispatch(.holderReply(job + 1, .confirmed)); XCTAssertEqual(f.state, .holderWriting(job))
        f.dispatch(.holderReply(job, .confirmed)); XCTAssertEqual(f.state, .topUpEntering)
        XCTAssertEqual(f.topUpCard, "01234567")
    }

    func testHolderChangeAsksForExistingPINAndDropsDigitsOnBackground() {
        let f = flow()
        showHolder(f, first: false)
        f.dispatch(.changePINPressed)
        XCTAssertEqual(f.state, .holderEntry(.old, mismatch: false))
        typePin(f, "0123"); f.dispatch(.pinConfirmed)
        typePin(f, "1234"); f.dispatch(.pinConfirmed)
        XCTAssertTrue(f.holdsPin)
        f.dispatch(.backgrounded)
        XCTAssertFalse(f.holdsPin); XCTAssertEqual(f.state, .entering)
    }

    func testHappyPath() {
        let f = flow()
        f.dispatch(.chargePressed)
        guard case .enteringPin(5000, "ref1", false, nil, nil) = f.state else { return XCTFail("\(f.state)") }
        typePin(f)
        let fx = f.dispatch(.pinConfirmed)
        XCTAssertEqual(f.state, .waitingForCard(priceMsat: 5000, clientRef: "ref1", returnTo: nil))
        guard case .startCardSession(.charge)? = fx.first else { return XCTFail() }
        XCTAssertTrue(f.holdsPin)
        let fx2 = f.dispatch(.cardPresent)
        guard case .startCharge(let id, 5000, "ref1", let pin?)? = fx2.first else { return XCTFail() }
        XCTAssertEqual(pin.withBytes { String(decoding: $0, as: UTF8.self) }, "1234")
        XCTAssertFalse(f.holdsPin, "the request owns the PIN once signing starts")
        f.dispatch(.chargeDone(chargeId: id, result: .success(receipt)))
        XCTAssertEqual(f.state, .receipt(receipt))
        f.dispatch(.newSalePressed)
        XCTAssertEqual(f.state, .entering); XCTAssertEqual(f.pad.sats, 0)
    }

    func testZeroAmountDoesNothing() {
        let f = PosFlow()
        XCTAssertTrue(f.dispatch(.chargePressed).isEmpty)
        XCTAssertEqual(f.state, .entering)
    }

    func testPinConfirmNeedsFourDigits() {
        let f = flow()
        f.dispatch(.chargePressed)
        typePin(f, "123")
        XCTAssertTrue(f.dispatch(.pinConfirmed).isEmpty)
        guard case .enteringPin = f.state else { return XCTFail() }
    }

    func testCancelPinWipesAndKeepsAmount() {
        let f = flow(42)
        f.dispatch(.chargePressed); typePin(f, "99")
        f.dispatch(.cancelPressed)
        XCTAssertEqual(f.state, .entering); XCTAssertEqual(f.pad.sats, 42)
        XCTAssertFalse(f.holdsPin); XCTAssertTrue(f.pinPad.bufferIsZeroed)
    }

    func testNfcCancelledWhileWaitingDropsPin() {
        let f = flow()
        f.dispatch(.chargePressed); typePin(f); f.dispatch(.pinConfirmed)
        XCTAssertTrue(f.holdsPin)
        f.dispatch(.cardSessionEnded)
        XCTAssertEqual(f.state, .entering); XCTAssertFalse(f.holdsPin); XCTAssertEqual(f.pad.sats, 5)
    }

    func testAppCancelWhileWaitingEndsSession() {
        let f = flow()
        f.dispatch(.chargePressed); typePin(f); f.dispatch(.pinConfirmed)
        guard case .endCardSession? = f.dispatch(.cancelPressed).first else { return XCTFail() }
        XCTAssertEqual(f.state, .entering)
    }

    func testBackgroundWipesPin() {
        let f = flow()
        f.dispatch(.chargePressed); typePin(f, "12")
        f.dispatch(.backgrounded)
        XCTAssertEqual(f.state, .entering); XCTAssertFalse(f.holdsPin)
        f.dispatch(.chargePressed); typePin(f); f.dispatch(.pinConfirmed)
        guard case .endCardSession? = f.dispatch(.backgrounded).first else { return XCTFail() }
        XCTAssertEqual(f.state, .entering); XCTAssertFalse(f.holdsPin)
    }

    func testWrongPinGoesBackToPadSameAmountSameRef() {
        let f = flow()
        let (id, ref, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id, result: .declined(code: .wrongPin, detail: "wrong PIN", httpStatus: 403, wrongTries: 2, waitS: 2)))
        XCTAssertEqual(f.state, .enteringPin(priceMsat: 5000, clientRef: ref, wrongPin: true, wrongTries: 2, returnTo: nil))
        XCTAssertFalse(f.holdsPin)
        let (_, ref2, pin2) = chargeToSigning(f, pin: "4321")
        XCTAssertEqual(ref2, ref, "a wrong-PIN retry resends the same client_ref")
        XCTAssertEqual(pin2?.withBytes { String(decoding: $0, as: UTF8.self) }, "4321")
    }

    func testManyWrongTriesStillAskForThePinAgain() {
        let f = flow()
        let (id, ref, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id, result: .declined(code: .wrongPin, detail: "wrong PIN", httpStatus: 403, wrongTries: 15, waitS: 12288)))
        XCTAssertEqual(f.state, .enteringPin(priceMsat: 5000, clientRef: ref, wrongPin: true, wrongTries: 15, returnTo: nil))
    }

    func testPinWaitIsRetryableNeverADeadEnd() {
        let f = flow()
        let (id, _, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id, result: .declined(code: .pinWait, detail: "", httpStatus: 423, waitS: 7)))
        guard case .error(let e) = f.state else { return XCTFail() }
        XCTAssertEqual(e.kind, .pinWait); XCTAssertEqual(e.waitS, 7); XCTAssertNil(e.unresolvedRef); XCTAssertTrue(e.kind.retryable)
        f.dispatch(.backPressed)
        XCTAssertEqual(f.state, .entering)
    }

    func testStaleChargeDoneIgnored() {
        let f = flow()
        let (id, _, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id + 7, result: .success(receipt)))
        XCTAssertEqual(signingId(f), id)
    }

    func testNoRoomForChangeOfflineKeepsTheSuggestionAndMovedNothing() {
        let f = flow()
        let (id, ref, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id, result: .declined(code: .offlineNoChangeRoom, detail: "d", httpStatus: 409, suggestedMsat: 12_000)))
        guard case .error(let e) = f.state else { return XCTFail("\(f.state)") }
        XCTAssertEqual(e.kind, .offlineNoChangeRoom)
        XCTAssertEqual(e.suggestedMsat, 12_000)
        XCTAssertEqual(e.clientRef, ref)
        XCTAssertNil(e.unresolvedRef)
    }

    func testRetryableErrorKeepsRef() {
        let f = flow()
        let (id, ref, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id, result: declined(.busy)))
        guard case .error(let e) = f.state else { return XCTFail() }
        XCTAssertEqual(e.kind, .busy); XCTAssertNil(e.unresolvedRef)
        f.dispatch(.retryPressed)
        guard case .enteringPin(_, ref, false, nil, nil) = f.state else { return XCTFail("\(f.state)") }
    }

    func testUndecidedIsStickyUntilSaleFound() {
        let f = flow()
        let (id, ref, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id, result: .declined(code: .undecided, detail: "", httpStatus: 202)))
        XCTAssertEqual(f.unresolvedRef, ref)
        f.dispatch(.backPressed)
        guard case .error = f.state else { return XCTFail("back is not offered while unresolved") }
        // Try again: PIN, new NFC session, and ops-code failure keeps it unresolved.
        f.dispatch(.retryPressed)
        XCTAssertEqual(f.unresolvedRef, ref)
        let (id2, ref2, _) = chargeToSigning(f)
        XCTAssertEqual(ref2, ref)
        f.dispatch(.chargeDone(chargeId: id2, result: declined(.opsUnreachable)))
        XCTAssertEqual(f.unresolvedRef, ref)
        // Cancel from the NFC sheet on a retry goes back to the unresolved error, not the amount.
        f.dispatch(.retryPressed); typePin(f); f.dispatch(.pinConfirmed)
        f.dispatch(.cardSessionEnded)
        XCTAssertEqual(f.unresolvedRef, ref)
        f.dispatch(.saleFound(Sale(id: 9, tsUnixMs: 0, priceMsat: 5000, receivedMsat: 5000, overpaidMsat: 0, feesMsat: 0, txid: "x", clientRef: "other")))
        guard case .error = f.state else { return XCTFail() }
        f.dispatch(.saleFound(Sale(id: 9, tsUnixMs: 0, priceMsat: 5000, receivedMsat: 5000, overpaidMsat: 0, feesMsat: 0, txid: "x", clientRef: ref)))
        guard case .receipt(let r) = f.state else { return XCTFail() }
        XCTAssertEqual(r.saleId, 9)
    }

    func testTimeoutIsUnresolvedAndDefinitiveClears() {
        let f = flow()
        let (id, ref, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id, result: .failed(.timeout)))
        guard case .error(let e) = f.state else { return XCTFail() }
        XCTAssertEqual(e.kind, .timeoutUnknown); XCTAssertEqual(e.unresolvedRef, ref)
        f.dispatch(.retryPressed)
        let (id2, _, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id2, result: declined(.insufficient)))
        XCTAssertNil(f.unresolvedRef)
    }

    /// A lost reply leaves the sale unresolved. An old card tapped on Try again says nothing about
    /// the first card's attempt: the sale stays unresolved, with no Back, until it is found or abandoned.
    func testAnOldCardOnTheRetryOfALostReplyLeavesTheSaleUnresolved() {
        let f = flow()
        let (id, ref, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id, result: .failed(.timeout)))
        f.dispatch(.retryPressed)
        let (id2, _, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id2, result: declined(.oldCard)))
        guard case .error(let e) = f.state else { return XCTFail("\(f.state)") }
        XCTAssertEqual(e.kind, .oldCard); XCTAssertEqual(e.unresolvedRef, ref); XCTAssertEqual(f.unresolvedRef, ref)
        f.dispatch(.backPressed)
        guard case .error = f.state else { return XCTFail("no Back while the sale is unresolved") }
        f.dispatch(.abandonPressed); XCTAssertEqual(f.state, .entering)
    }

    private func saysNothingWasSpent(_ f: PosFlow) -> Bool {
        guard case .error(let e) = f.state else { return false }
        let (t, d) = errorCopy(e.kind, e.detail, suggestedMsat: e.suggestedMsat, unresolved: e.unresolvedRef != nil, waitS: e.waitS)
        return "\(t)\n\(d)".range(of: "nothing was spent", options: .caseInsensitive) != nil
    }

    /// Every answer the till can give, and every kind's copy: only a refused signature says nothing was spent.
    func testOnlyARefusedSignatureSaysNothingWasSpent() {
        var answers: [(ChargeResult, Bool)] = ChargeErrorCode.allCases.map { (declined($0), $0 == .signCheckFailed) }
        let failures: [TillError] = [.notPaired, .unreachable, .timeout, .interrupted, .unauthorized, .badResponse("x")]
        answers += failures.map { (ChargeResult.failed($0), false) }
        for (r, says) in answers {
            let f = flow()
            let (id, _, _) = chargeToSigning(f)
            f.dispatch(.chargeDone(chargeId: id, result: r))
            XCTAssertEqual(saysNothingWasSpent(f), says, "\(r)")
        }
        for k in ErrorKind.allCases {
            for u in [false, true] {
                let (t, d) = errorCopy(k, "d", suggestedMsat: 1000, unresolved: u, waitS: 3, wrongTries: 3)
                XCTAssertEqual("\(t)\n\(d)".range(of: "nothing was spent", options: .caseInsensitive) != nil, k == .signCheckFailed, "\(k)")
            }
        }
    }

    func testAbandonUnresolved() {
        let f = flow()
        let (id, _, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id, result: .failed(.interrupted)))
        f.dispatch(.abandonPressed)
        XCTAssertEqual(f.state, .entering); XCTAssertEqual(f.pad.sats, 0)
    }

    /// An answer from the till that does not say whether it took the sale leaves the sale
    /// unresolved, as a lost reply does: "Outcome unknown", no Back, Try again asks the PIN for the
    /// same sale (the same `client_ref`), and Abandon clears the sale and the amount.
    private func assertUnresolvedSale(_ answer: ChargeResult, file: StaticString = #filePath, line: UInt = #line) {
        let f = flow()
        let (id, ref, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id, result: answer))
        guard case .error(let e) = f.state else { return XCTFail("\(answer): \(f.state)", file: file, line: line) }
        XCTAssertEqual(e.kind, .timeoutUnknown, "\(answer)", file: file, line: line)
        XCTAssertEqual(e.unresolvedRef, ref, "\(answer)", file: file, line: line)
        XCTAssertEqual(errorCopy(e.kind, e.detail, unresolved: true).0, "Outcome unknown", "\(answer)", file: file, line: line)
        f.dispatch(.backPressed)
        XCTAssertEqual(f.state, .error(e), "\(answer): no Back while the outcome is unknown", file: file, line: line)
        f.dispatch(.retryPressed)
        XCTAssertEqual(f.state, .enteringPin(priceMsat: 5000, clientRef: ref, wrongPin: false, wrongTries: nil, returnTo: e),
                       "\(answer)", file: file, line: line)
        let (id2, ref2, _) = chargeToSigning(f)
        XCTAssertEqual(ref2, ref, "\(answer): Try again sends the same client_ref", file: file, line: line)
        f.dispatch(.chargeDone(chargeId: id2, result: answer))
        XCTAssertEqual(f.unresolvedRef, ref, "\(answer)", file: file, line: line)
        f.dispatch(.abandonPressed)
        XCTAssertEqual(f.state, .entering, "\(answer)", file: file, line: line)
        XCTAssertEqual(f.pad.sats, 0, "\(answer): Abandon clears the amount", file: file, line: line)
    }

    /// A 500 `internal`: the till may have taken the sale (an error after the federation accepted
    /// it, or the till service stopping before it answered).
    func testAnInternalAnswerFromTheTillIsAnUnresolvedSale() {
        assertUnresolvedSale(.declined(code: .internal, detail: "the till service stopped before answering", httpStatus: 500))
    }

    /// A code the app does not know (a newer till, or JSON from something in front of the till),
    /// whatever its status.
    func testACodeTheAppDoesNotKnowIsAnUnresolvedSale() {
        assertUnresolvedSale(.declined(code: .unknown, detail: "", httpStatus: 500))
        assertUnresolvedSale(.declined(code: .unknown, detail: "something new", httpStatus: 409))
    }

    /// Every other code the app knows is a refusal of this request, as before: nothing is left
    /// unresolved and Back goes back to the amount. A code added to `ChargeErrorCode` lands here,
    /// so whether it leaves a sale unresolved is decided when it is added.
    func testEveryOtherCodeTheAppKnowsStillOffersBack() {
        let unclear: Set<ChargeErrorCode> = [.undecided, .internal, .unknown]
        for code in ChargeErrorCode.allCases where !unclear.contains(code) && code != .wrongPin {
            let f = flow()
            let (id, _, _) = chargeToSigning(f)
            f.dispatch(.chargeDone(chargeId: id, result: declined(code)))
            guard case .error(let e) = f.state else { XCTFail("\(code): \(f.state)"); continue }
            XCTAssertNil(e.unresolvedRef, "\(code)")
            f.dispatch(.backPressed)
            XCTAssertEqual(f.state, .entering, "\(code)")
        }
    }

    /// `forbidden` answers a token with the pay scope (docs/TILL-API.md): nothing ran, so it reads
    /// as before, "Something went wrong" in the till's own words with Back, and leaves no sale
    /// unresolved.
    func testATillsForbiddenIsAPlainRefusal() {
        let f = flow()
        let (id, _, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id, result: .declined(code: ChargeErrorCode.fromWire("forbidden"), detail: "the till's words", httpStatus: 403)))
        guard case .error(let e) = f.state else { return XCTFail("\(f.state)") }
        XCTAssertEqual(e.kind, .unknown)
        XCTAssertNil(e.unresolvedRef); XCTAssertNil(f.unresolvedRef)
        XCTAssertEqual(errorCopy(e.kind, e.detail).0, "Something went wrong")
        XCTAssertEqual(errorCopy(e.kind, e.detail).1, "the till's words")
        f.dispatch(.backPressed)
        XCTAssertEqual(f.state, .entering)
    }

    /// Nor does `forbidden` settle an unresolved sale: it comes before the till looks at the earlier
    /// attempt with the same `client_ref`, so it proves nothing about it.
    func testFederationRefusalOnARetryKeepsTheOriginalUnresolvedReference() {
        let f = flow()
        let (id, ref, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id, result: .failed(.timeout)))
        f.dispatch(.retryPressed)
        let (retry, retryRef, _) = chargeToSigning(f)
        XCTAssertEqual(retryRef, ref)
        f.dispatch(.chargeDone(chargeId: retry, result: declined(.wrongFederation)))
        guard case .error(let info) = f.state else { return XCTFail() }
        XCTAssertEqual(info.kind, .wrongFederation)
        XCTAssertEqual(info.unresolvedRef, ref)
        XCTAssertEqual(errorCopy(info.kind, "", unresolved: true).1,
                       "Use a till connected to this card's federation and mint. Check Sales on this till before trying again.")
    }

    func testAForbiddenRetryLeavesAnUnresolvedSaleUnresolved() {
        let f = flow()
        let (id, ref, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id, result: .failed(.timeout)))
        f.dispatch(.retryPressed)
        let (id2, _, _) = chargeToSigning(f)
        f.dispatch(.chargeDone(chargeId: id2, result: .declined(code: ChargeErrorCode.fromWire("forbidden"), detail: "d", httpStatus: 403)))
        XCTAssertEqual(f.unresolvedRef, ref)
        f.dispatch(.backPressed)
        guard case .error = f.state else { return XCTFail("no Back while the sale is unresolved: \(f.state)") }
    }

    func testLinkFailureBeforeChargeKeepsUnresolvedState() {
        let f = flow()
        f.dispatch(.chargePressed); typePin(f); f.dispatch(.pinConfirmed)
        f.dispatch(.linkFailed(.unauthorized))
        guard case .error(let e) = f.state else { return XCTFail() }
        XCTAssertEqual(e.kind, .unauthorized); XCTAssertNil(e.unresolvedRef); XCTAssertFalse(f.holdsPin)
        let g = flow()
        g.dispatch(.chargePressed); typePin(g); g.dispatch(.pinConfirmed)
        g.dispatch(.linkFailed(.notPaired))
        guard case .error(let e2) = g.state else { return XCTFail() }
        XCTAssertEqual(e2.kind, .notPaired)
    }

    func testSalesFromEntering() {
        let f = flow()
        f.dispatch(.salesOpened); XCTAssertEqual(f.state, .sales(returnTo: nil))
        f.dispatch(.backPressed); XCTAssertEqual(f.state, .entering)
    }

    // MARK: balance

    func testBalanceReadAndAutoReturnKeepsAmount() {
        let f = flow(321)
        guard case .startCardSession(.balance)? = f.dispatch(.cardBalanceOpened).first else { return XCTFail() }
        XCTAssertEqual(f.state, .balanceWaiting)
        guard case .startBalanceRead(let rid)? = f.dispatch(.cardPresent).first else { return XCTFail() }
        f.dispatch(.balanceDone(readId: rid, result: .read(CardBalance(liveMsat: 21_000, notes: [], freeSlots: []))))
        XCTAssertEqual(f.state, .balanceShown(readId: rid, liveMsat: 21_000))
        f.dispatch(.balanceExpired(readId: rid + 1))
        XCTAssertEqual(f.state, .balanceShown(readId: rid, liveMsat: 21_000), "a stale timer is ignored")
        f.dispatch(.balanceExpired(readId: rid))
        XCTAssertEqual(f.state, .entering)
        XCTAssertEqual(f.pad.sats, 321, "the typed amount survives a balance check")
    }

    func testBalanceDone() {
        let f = flow()
        f.dispatch(.cardBalanceOpened)
        guard case .startBalanceRead(let rid)? = f.dispatch(.cardPresent).first else { return XCTFail() }
        f.dispatch(.balanceDone(readId: rid, result: .read(CardBalance(liveMsat: 1, notes: [], freeSlots: []))))
        f.dispatch(.donePressed)
        XCTAssertEqual(f.state, .entering)
    }

    func testBalanceFailureAndRetry() {
        let f = flow()
        f.dispatch(.cardBalanceOpened)
        guard case .startBalanceRead(let rid)? = f.dispatch(.cardPresent).first else { return XCTFail() }
        f.dispatch(.balanceDone(readId: rid, result: .refused(code: .unknownCard, detail: "no such card")))
        XCTAssertEqual(f.state, .balanceFailed(.notOurCard, detail: "no such card"))
        guard case .startCardSession(.balance)? = f.dispatch(.retryPressed).first else { return XCTFail() }
        XCTAssertEqual(f.state, .balanceWaiting)
        f.dispatch(.cardSessionEnded)
        XCTAssertEqual(f.state, .entering)
    }

    func testBalanceLinkFailure() {
        let f = flow()
        f.dispatch(.cardBalanceOpened)
        f.dispatch(.linkFailed(.unreachable))
        XCTAssertEqual(f.state, .balanceFailed(.tillUnreachable, detail: ""))
    }

    func testBalanceNotOfferedMidSale() {
        let f = flow()
        f.dispatch(.chargePressed)
        XCTAssertTrue(f.dispatch(.cardBalanceOpened).isEmpty)
        guard case .enteringPin = f.state else { return XCTFail() }
    }

    /// ENG-867: the shown balance is still what the card can pay, with what is on hold beside it.
    func testWhatIsOnHoldGoesToTheScreenBesideThePayableBalance() {
        let f = flow()
        f.dispatch(.cardBalanceOpened)
        guard case .startBalanceRead(let rid)? = f.dispatch(.cardPresent).first else { return XCTFail() }
        let held = CardBalance(liveMsat: 65_536, notes: [], freeSlots: [], strandedMsat: 131_072, strandedUntilMs: 1_798_000_000_000)
        f.dispatch(.balanceDone(readId: rid, result: .read(held)))
        XCTAssertEqual(f.state, .balanceShown(readId: rid, liveMsat: 65_536, strandedMsat: 131_072, strandedUntilMs: 1_798_000_000_000))
        f.dispatch(.balanceExpired(readId: rid))
        XCTAssertEqual(f.state, .entering, "the hold goes with the balance")
    }
}

/// The copy for the phone as an offline till (ENG-843, one set for both apps).
final class OfflineCopyTests: XCTestCase {
    func testEveryNewKindHasItsTitle() {
        let titles: [(ErrorKind, String)] = [
            (.offlineNoKit, "Till service unreachable"), (.offlineKitExpired, "Till service unreachable"),
            (.offlineCapReached, "Till service unreachable"), (.offlineNoteInvalid, "Couldn’t verify card notes"),
            (.offlinePoolExhausted, "Amount not available offline"), (.offlineUnsupportedCard, "This card pays online only"),
            (.cardNotGenuine, "Card declined"), (.cardLimit, "Card limit reached"), (.heldOnPhone, "Payment not finished"),
        ]
        for (k, title) in titles {
            let (t, d) = errorCopy(k, "")
            XCTAssertEqual(t, title, "\(k)")
            XCTAssertFalse(d.isEmpty, "\(k)")
        }
        XCTAssertEqual(errorCopy(.offlineNoteInvalid, "").1, "Connect to the till to check this card’s federation and mint.")
        XCTAssertEqual(errorCopy(.offlineUnsupportedCard, "").1, "It can't be taken without the till.")
        XCTAssertEqual(errorCopy(.cardNotGenuine, "").1, "This isn't a genuine Fedimint Card.")
        XCTAssertEqual(errorCopy(.cardLimit, "").1, "This card has reached its daily limit.")
    }

    func testOneCopyForATillOutOfReach() {
        XCTAssertEqual(errorCopy(.tillUnreachable, "").0, "Till service unreachable")
        XCTAssertTrue(errorCopy(.tillUnreachable, "") == balanceErrorCopy(.tillUnreachable), "the sale and the balance say the same")
        XCTAssertTrue(errorCopy(.tillUnreachable, "") == tillUnreachableCopy)
        XCTAssertEqual(errorCopy(.tillUnreachable, "", unresolved: true).1,
                       "The last reply was lost, so this sale can't be taken on the phone. Try again once the till answers.")
        XCTAssertEqual(errorCopy(.tillUnreachable, "", unresolved: true).0, "Till service unreachable")
    }

    func testPoolExhaustedQuotesThePriceTheKitPays() {
        XCTAssertEqual(errorCopy(.offlinePoolExhausted, "d", suggestedMsat: 12_000).1, "Try 12 sats, or reach the till for a new kit.")
        XCTAssertEqual(errorCopy(.offlinePoolExhausted, "d").1, "Try another amount, or reach the till for a new kit.")
        XCTAssertEqual(errorCopy(.offlinePoolExhausted, "d", suggestedMsat: 1_234_500).1, "Try 1,234.5 sats, or reach the till for a new kit.")
    }

    func testTheAbandonAlertSaysAHeldSaleStillFinishes() {
        // Held: the sale's client_ref is in the phone's localOnlyRefs, whatever its screen's kind
        // (OfflineFlowTests drive both from the flow).
        XCTAssertEqual(abandonCopy(held: true), "The card already signed part of this payment. Its next tap on this phone still finishes it.")
        XCTAssertEqual(abandonCopy(held: false), "If the payment did go through, the customer will have paid without a receipt. Check Sales first.")
    }

    func testTheNewKindsHold() {
        XCTAssertTrue(ErrorKind.heldOnPhone.needsSalesCheck, "a held sale stays unresolved")
        let new: [ErrorKind] = [.offlineNoKit, .offlineKitExpired, .offlineCapReached, .offlineNoteInvalid, .offlinePoolExhausted,
                                .offlineUnsupportedCard, .cardNotGenuine, .cardLimit, .heldOnPhone]
        for k in new { XCTAssertFalse(k.definitive, "\(k) proves nothing about an earlier attempt") }
        for k: ErrorKind in [.offlineUnsupportedCard, .cardNotGenuine, .cardLimit] { XCTAssertFalse(k.retryable, "\(k)") }
        XCTAssertTrue(ErrorKind.offlineNoteInvalid.retryable)
        XCTAssertFalse(ErrorKind.offlineNoteInvalid.phoneOnly)
        for k: ErrorKind in [.offlineNoKit, .offlineKitExpired, .offlineCapReached, .offlinePoolExhausted, .heldOnPhone] {
            XCTAssertTrue(k.retryable, "\(k)")
            XCTAssertTrue(k.phoneOnly, "\(k)")
        }
        XCTAssertEqual(ErrorKind.from(ChargeErrorCode.offlineNotReady), .offlineNoKit)
    }

    func testTheWaitingCountAddsThePhonesToTheTills() {
        let till = TillStatus(federationId: "f", federationName: nil, walletBalanceMsat: 0, cardRelayOk: true, busy: false, offlineQueued: 2)
        XCTAssertEqual(waitingToSyncText(till: till, phone: OfflineStats(waiting: 3)), "5 payments waiting to sync")
        XCTAssertEqual(waitingToSyncText(till: nil, phone: OfflineStats(waiting: 1)), "1 payment waiting to sync", "no till in reach")
        XCTAssertEqual(waitingToSyncText(till: till, phone: OfflineStats()), "2 payments waiting to sync")
        XCTAssertNil(waitingToSyncText(till: nil, phone: OfflineStats(signing: 1)), "a held sale is not waiting to sync")
    }

    func testTheHeldLine() {
        XCTAssertNil(heldOnPhoneText(0))
        XCTAssertEqual(heldOnPhoneText(1), "1 payment is waiting for its card: tap that card to finish it.")
        XCTAssertEqual(heldOnPhoneText(3), "3 payments are waiting for their cards: tap those cards to finish them.")
    }

    func testSettingsLines() {
        let t0: Int64 = 1_800_000_000_000
        XCTAssertEqual(durationText(45_000), "45 s")
        XCTAssertEqual(durationText(12 * 60_000), "12 min")
        XCTAssertEqual(durationText(5 * 3_600_000), "5 h")
        XCTAssertEqual(durationText(6 * 86_400_000), "6 days")
        XCTAssertEqual(kitAgeText(fetchedAtMs: t0, expiresAtMs: t0 + 7 * 86_400_000, nowMs: t0 + 3 * 60_000),
                       "Kit fetched 3 min ago · expires in 6 days")
        XCTAssertEqual(kitAgeText(fetchedAtMs: t0, expiresAtMs: t0 + 1000, nowMs: t0 + 1000), "Kit fetched 1 s ago · expired")
        XCTAssertEqual(refusedChargeText(priceMsat: 21_000, code: "pool_entry_unknown"),
                       "21 sats · pool_entry_unknown: the till refused it after the card paid.")
        XCTAssertEqual(unpairWarningText(2), "2 payments are waiting to sync with this till. They stay on this phone and can't be synced to another till.")
        XCTAssertEqual(unpairWarningText(1), "1 payment is waiting to sync with this till. It stays on this phone and can't be synced to another till.")
        let kit = KitInfo(kitId: "k", phoneId: "p", federationId: "f", capMsat: 100_000_000, capCount: 200, issuedAtMs: t0,
                          expiresAtMs: t0 + 7 * 86_400_000, poolEntries: 40, fetchedAtMs: t0)
        let on = OfflineSnapshot(enabled: true, disabledReason: nil, kit: kit, stats: OfflineStats(waiting: 2, waitingMsat: 7000, signing: 1, refused: 0, synced: 4))
        XCTAssertEqual(offlinePanelLines(on, nowMs: t0 + 60_000), [
            "Kit fetched 1 min ago · expires in 6 days",
            "Caps: 200 payments or 100,000 sats waiting to sync",
            "2 waiting to sync · 1 held for their cards · 4 synced",
        ])
        XCTAssertEqual(offlinePanelLines(OfflineSnapshot(enabled: true), nowMs: t0),
                       ["No offline kit yet. Reach the till once while online.", "0 waiting to sync · 0 held for their cards · 0 synced"])
        XCTAssertEqual(offlinePanelLines(.disabled, nowMs: t0), ["Offline payments are off on this phone."])
    }

    func testSettingsSaysWhyTheLastSyncStopped() {
        var phone = OfflineSnapshot(enabled: true, stats: OfflineStats(waiting: 2))
        phone.syncStopped = "2 payments wait for the till they were taken for"
        XCTAssertEqual(offlinePanelLines(phone, nowMs: 0), [
            "No offline kit yet. Reach the till once while online.",
            "2 waiting to sync · 0 held for their cards · 0 synced",
            "Sync stopped: 2 payments wait for the till they were taken for",
        ])
        phone.syncStopped = nil
        XCTAssertFalse(offlinePanelLines(phone, nowMs: 0).contains { $0.hasPrefix("Sync stopped") })
    }

    /// Each `offline.double_spent` is a sale answered as paid that the registry found spent
    /// elsewhere: the line names the loss (the till refused nothing).
    func testSettingsCountsTheDoubleSpendsTheTillLost() {
        func till(_ offline: String) -> TillStatus? {
            let body = #"{"federation_id":"f","federation_name":null,"wallet_balance_msat":0,"card_relay_ok":true,"busy":false,"offline":"# + offline + "}"
            guard case .ok(let s) = TillParse.status(Data(body.utf8)) else { return nil }
            return s
        }
        var phone = OfflineSnapshot(enabled: true, stats: OfflineStats(waiting: 1))
        phone.syncStopped = "the till did not answer"
        let kitAndCounts = ["No offline kit yet. Reach the till once while online.", "1 waiting to sync · 0 held for their cards · 0 synced"]
        let stopped = "Sync stopped: the till did not answer"
        XCTAssertEqual(offlinePanelLines(phone, nowMs: 0, till: till(#"{"queued":0,"queued_msat":0,"double_spent":2}"#)),
                       kitAndCounts + ["Offline payments lost to double spends: 2", stopped])
        XCTAssertEqual(offlinePanelLines(phone, nowMs: 0, till: till(#"{"queued":0,"queued_msat":0,"double_spent":0}"#)),
                       kitAndCounts + ["Offline payments lost to double spends: 0", stopped], "a count of 0 the till reported")
        for absent in ["null", #"{"queued":0,"queued_msat":0}"#] {
            XCTAssertNotNil(till(absent), absent)
            XCTAssertEqual(offlinePanelLines(phone, nowMs: 0, till: till(absent)), kitAndCounts + [stopped], "no double_spent in \(absent)")
        }
        XCTAssertEqual(offlinePanelLines(phone, nowMs: 0), kitAndCounts + [stopped], "no till status read yet")
        XCTAssertEqual(offlinePanelLines(.disabled, nowMs: 0, till: till(#"{"double_spent":2}"#)),
                       ["Offline payments are off on this phone.", "Offline payments lost to double spends: 2"])
    }
}

/// The line for what the till holds back from a card (ENG-867), on a fixed clock in a fixed zone:
/// Jamaica keeps UTC-5 all year.
final class OnHoldCopyTests: XCTestCase {
    private let zone = TimeZone(identifier: "America/Jamaica")!
    private let utc = TimeZone(identifier: "UTC")!

    private func at(_ year: Int, _ month: Int, _ day: Int, _ hour: Int, _ minute: Int = 0, _ second: Int = 0, in tz: TimeZone? = nil) -> Int64 {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = tz ?? zone
        let d = cal.date(from: DateComponents(year: year, month: month, day: day, hour: hour, minute: minute, second: second))!
        return Int64((d.timeIntervalSince1970 * 1000).rounded())
    }
    private var now: Int64 { at(2026, 12, 1, 12) }
    private func line(_ msat: Int64, _ until: Int64?, in tz: TimeZone? = nil) -> String? {
        onHoldText(strandedMsat: msat, untilMs: until, nowMs: now, timeZone: tz ?? zone)
    }

    func testNothingOnHoldIsNoLine() {
        XCTAssertNil(line(0, nil))
        XCTAssertNil(line(0, at(2026, 12, 21, 15)))
        XCTAssertNil(line(-65_536, at(2026, 12, 21, 15)))
    }

    func testAHoldWithNoDateSaysOnlyHowMuch() {
        XCTAssertEqual(line(65_536, nil), "65.536 sats on hold")
    }

    /// Due now or already: the notes come back within a tap or two, so no date.
    func testAHoldThatIsNoLongerAheadHasNoDate() {
        XCTAssertEqual(line(200_000, now), "200 sats on hold")
        XCTAssertEqual(line(200_000, now - 1), "200 sats on hold")
        XCTAssertEqual(line(200_000, at(2026, 11, 3, 9)), "200 sats on hold")
    }

    /// The first whole day the notes can come back: a hold ending mid-afternoon names the next day.
    func testAHoldAheadNamesTheFirstWholeDayAfterIt() {
        XCTAssertEqual(line(12_345_000, at(2026, 12, 21, 15)), "12,345 sats on hold until Dec 22")
        XCTAssertEqual(line(200_000, now + 1), "200 sats on hold until Dec 2")
        XCTAssertEqual(line(200_000, at(2027, 1, 6, 23, 59, 59)), "200 sats on hold until Jan 7")
    }

    /// A hold ending exactly at local midnight names the day that midnight starts, and not a ms later.
    func testTheMidnightEdge() {
        let midnight = at(2026, 12, 21, 0)
        XCTAssertEqual(line(200_000, midnight), "200 sats on hold until Dec 21")
        XCTAssertEqual(line(200_000, midnight + 1), "200 sats on hold until Dec 22")
        XCTAssertEqual(line(200_000, midnight - 1), "200 sats on hold until Dec 21")
    }

    /// The day is the phone's: 03:00 UTC on Dec 22 is still Dec 21 in Jamaica.
    func testTheDayIsInThePhonesTimeZone() {
        let t = at(2026, 12, 22, 3, in: utc)
        XCTAssertEqual(line(200_000, t), "200 sats on hold until Dec 22")
        XCTAssertEqual(line(200_000, t, in: utc), "200 sats on hold until Dec 23")
    }

    func testTheSheetAndVoiceOverSayTheHoldAfterTheBalance() {
        XCTAssertEqual(balanceSpoken(liveMsat: 1_000_000, onHold: nil), "1,000 sats on this card")
        XCTAssertEqual(balanceSpoken(liveMsat: 1_000_000, onHold: line(200_000, at(2026, 12, 21, 15))),
                       "1,000 sats on this card. 200 sats on hold until Dec 22")
    }
}
