import Foundation
import CoreFoundation

struct HTTPRequest {
    let method: String
    let url: URL
    var headers: [String: String]
    var body: Data?
    let timeout: TimeInterval
}

struct RawResponse: Equatable {
    let status: Int
    let body: Data
    var wallet: String? = nil
}

/// How a transport fails. `interrupted`: the request may have reached the till.
enum TransportError: Error, Equatable {
    case unreachable
    case timeout
    case interrupted
}

protocol HTTPTransport {
    func send(_ req: HTTPRequest) async throws -> RawResponse
}

enum TillError: Error, Equatable {
    case notPaired
    case unreachable
    case timeout
    /// Failure after the request was (or may have been) written: outcome unknown.
    case interrupted
    case unauthorized
    case badResponse(String)
}

enum TillResult<T: Equatable>: Equatable {
    case ok(T)
    case err(TillError)
}

enum ChargeResult: Equatable {
    case success(ChargeReceipt)
    /// `suggestedMsat`: `suggested_msat`, a price the card can pay instead (`offline_no_change_room`).
    /// `wrongTries`: `wrong_pin`'s wrong tries in a row. `waitS`: `wrong_pin`'s next wait, or `pin_wait`'s seconds still owed.
    case declined(code: ChargeErrorCode, detail: String, httpStatus: Int, suggestedMsat: Int64? = nil, wrongTries: Int? = nil, waitS: Int? = nil)
    case failed(TillError)
}

enum BalanceResult: Equatable {
    case read(CardBalance)
    case refused(code: ChargeErrorCode, detail: String)
    case failed(TillError)
}

final class TillClient {
    static let quickTimeout: TimeInterval = 10
    static let chargeTimeout: TimeInterval = 125 // contract: at least 120 s
    static let balanceTimeout: TimeInterval = 60

    private let pairing: () -> TillPairing?
    private let transport: HTTPTransport

    init(pairing: @escaping () -> TillPairing?, transport: HTTPTransport) {
        self.pairing = pairing
        self.transport = transport
    }

    fileprivate func request(_ method: String, _ path: String, body: Data?, timeout: TimeInterval, cardLink: String? = nil) -> HTTPRequest? {
        guard let p = pairing(), let url = URL(string: p.baseURL + path) else { return nil }
        var h = ["Accept": "application/json"]
        if let t = p.token { h["Authorization"] = "Bearer \(t)" }
        if body != nil { h["Content-Type"] = "application/json" }
        if let cardLink { h["X-Card-Link"] = cardLink }
        return HTTPRequest(method: method, url: url, headers: h, body: body, timeout: timeout)
    }

    fileprivate func call(_ req: HTTPRequest?) async -> Result<RawResponse, TillError> {
        guard let req else { return .failure(.notPaired) }
        do {
            return .success(try await transport.send(req))
        } catch let e as TransportError {
            switch e {
            case .unreachable: return .failure(.unreachable)
            case .timeout: return .failure(.timeout)
            case .interrupted: return .failure(.interrupted)
            }
        } catch {
            return .failure(.unreachable)
        }
    }

    func status() async -> TillResult<TillStatus> {
        switch await call(request("GET", "/v1/status", body: nil, timeout: Self.quickTimeout)) {
        case .failure(let e): return .err(e)
        case .success(let r):
            if r.status == 401 { return .err(.unauthorized) }
            return TillParse.status(r.body)
        }
    }

    func sales() async -> TillResult<SalesList> {
        switch await call(request("GET", "/v1/sales", body: nil, timeout: Self.quickTimeout)) {
        case .failure(let e): return .err(e)
        case .success(let r):
            if r.status == 401 { return .err(.unauthorized) }
            return TillParse.sales(r.body)
        }
    }

    /// The charge body. The PIN goes in as bytes, never as a `String`.
    static func chargeBody(priceMsat: Int64, clientRef: String, pin: Pin?) -> Data {
        var d = Data("{\"price_msat\":\(priceMsat),\"client_ref\":".utf8)
        d.append(jsonString(clientRef))
        if let pin {
            d.append(Data(",\"pin\":\"".utf8))
            pin.withBytes { d.append(contentsOf: $0) }
            d.append(Data("\"".utf8))
        }
        d.append(Data("}".utf8))
        return d
    }

    private static func jsonString(_ s: String) -> Data {
        let arr = (try? JSONSerialization.data(withJSONObject: [s])) ?? Data("[\"\"]".utf8)
        return arr.subdata(in: 1..<(arr.count - 1))
    }

    /// Posts a charge with the card on `cardLink`. `pin` is consumed: it is wiped as soon as the
    /// request body is built, whatever happens next.
    func charge(priceMsat: Int64, clientRef: String, pin: Pin?, cardLink: String?) async -> ChargeResult {
        var body = Self.chargeBody(priceMsat: priceMsat, clientRef: clientRef, pin: pin)
        pin?.wipe()
        let req = request("POST", "/v1/charge", body: body, timeout: Self.chargeTimeout, cardLink: cardLink)
        body.resetBytes(in: 0..<body.count)
        switch await call(req) {
        case .failure(let e): return .failed(e)
        case .success(let r): return TillParse.charge(status: r.status, body: r.body)
        }
    }

    func setHolderPIN(_ binding: HolderPINBinding, old: Pin?, new: Pin, cardLink: String?) async -> HolderPINReply {
        defer { old?.wipe(); new.wipe() }
        guard binding.first == (old == nil), let cardLink, !cardLink.isEmpty, let pair = pairing(),
              pair.baseURL == binding.till, pair.token?.isEmpty == false,
              let url = URL(string: pair.baseURL),
              url.scheme == "https" || (url.scheme == "http" && ["127.0.0.1", "::1", "[::1]"].contains(url.host ?? "")) else {
            return .declined("Use a secure, paired till and tap the card again.")
        }
        let path = binding.first ? "/v1/card/first-pin" : "/v1/card/change-pin"
        var digits = Data("{\"short_id\":\"".utf8)
        digits.append(contentsOf: binding.shortID.utf8)
        digits.append(contentsOf: "\",\"new_pin\":\"".utf8)
        new.withBytes { digits.append(contentsOf: $0) }
        if let old {
            digits.append(contentsOf: "\",\"old_pin\":\"".utf8)
            old.withBytes { digits.append(contentsOf: $0) }
        }
        digits.append(contentsOf: "\"}".utf8)
        var req = request("POST", path, body: digits, timeout: Self.balanceTimeout, cardLink: cardLink)
        guard req?.url.absoluteString == binding.till + path else { return .declined("Pair the original till and check the balance again.") }
        req?.headers["X-Fedimint-Wallet"] = binding.wallet
        digits.resetBytes(in: 0..<digits.count)
        guard case .success(let result) = await call(req) else { return .uncertain }
        guard let value = try? JSONSerialization.jsonObject(with: result.body) as? [String: Any] else { return .uncertain }
        guard result.status == 200, value["short_id"] as? String == binding.shortID,
              let ok = value["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID(), ok.boolValue,
              let set = value["pin_set"] as? NSNumber, CFGetTypeID(set) == CFBooleanGetTypeID(), set.boolValue else {
            switch value["error"] as? String {
            case "header_required", "header_rejected": return .declined("Till needs a current Bitcoin header. Try again when the till is online.")
            case "wrong_recipient": return .declined("Tap the card you checked.")
            case "wrong_pin": return .declined("The card declined that PIN.")
            case "pin_wait": return .declined("The card needs a moment before you try its PIN again.")
            case "card_not_new": return .declined("This card already has a PIN. Check its balance again.")
            default: return .uncertain
            }
        }
        return .confirmed
    }

    func cardBalance(cardLink: String?) async -> BalanceResult {
        let req = request("POST", "/v1/card/balance", body: Data(), timeout: Self.balanceTimeout, cardLink: cardLink)
        switch await call(req) {
        case .failure(let e): return .failed(e)
        case .success(let r): return TillParse.cardBalance(status: r.status, body: r.body, wallet: r.wallet, till: req.map { String($0.url.absoluteString.dropLast("/v1/card/balance".count)) } ?? "")
        }
    }
}

extension TillClient {
    static let topUpCreateTimeout: TimeInterval = 30

    /// Makes a top-up invoice (docs/TOPUP.md). The same `clientRef` answers the same top-up. With
    /// `shortId` the till fits the amount to that card's free slots, or refuses a full card
    /// (`card_full`) before any invoice exists.
    func createTopUp(amountMsat: Int64, clientRef: String, shortId: String? = nil, scope: HolderPINBinding? = nil) async -> TopUpReply<TopUp> {
        var o: [String: Any] = ["amount_msat": amountMsat, "client_ref": clientRef, "fee_quote_version": 1]
        if let shortId { o["short_id"] = shortId }
        let body = try? JSONSerialization.data(withJSONObject: o)
        var req = request("POST", "/v1/topup/fee-inclusive", body: body, timeout: Self.topUpCreateTimeout)
        if let scope {
            guard shortId == scope.shortID, req?.url.absoluteString == scope.till + "/v1/topup/fee-inclusive" else { return .failed(.notPaired) }
            req?.headers["X-Fedimint-Wallet"] = scope.wallet
        }
        switch await call(req) {
        case .failure(let e): return .failed(e)
        case .success(let r): return TillParse.topUp(status: r.status, body: r.body)
        }
    }

    func topUpStatus(_ topupId: String) async -> TopUpReply<TopUpStatus> {
        switch await call(request("GET", "/v1/topup/" + Self.pathSegment(topupId), body: nil, timeout: Self.quickTimeout)) {
        case .failure(let e): return .failed(e)
        case .success(let r): return TillParse.topUpStatus(status: r.status, body: r.body)
        }
    }

    /// The paid top-ups waiting for `shortId` (or for no card), oldest first. Nil on any error or a
    /// till without the route: the screen then just shows no button.
    func waitingTopUps(shortId: String) async -> [WaitingTopUp]? {
        switch await call(request("GET", "/v1/topups/waiting?short_id=" + Self.pathSegment(shortId), body: nil, timeout: Self.quickTimeout)) {
        case .failure: return nil
        case .success(let r): return TillParse.waitingTopUps(status: r.status, body: r.body)
        }
    }

    /// Loads a paid top-up onto the card on `cardLink`. Safe to repeat: a loaded top-up answers again.
    func loadTopUp(_ topupId: String, cardLink: String?) async -> TopUpReply<TopUpStatus> {
        let path = "/v1/topup/" + Self.pathSegment(topupId) + "/load"
        switch await call(request("POST", path, body: Data("{}".utf8), timeout: Self.chargeTimeout, cardLink: cardLink)) {
        case .failure(let e): return .failed(e)
        case .success(let r): return TillParse.topUpStatus(status: r.status, body: r.body, loadingPaidCard: true)
        }
    }

    static func pathSegment(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-._~"))) ?? s
    }
}

/// The phone's offline routes (docs/TILL-API.md): here, beside `request` and `call`, which are
/// this file's own.
extension TillClient {
    static let offlineTimeout: TimeInterval = 30

    /// `GET /v1/offline/kit?phone=<id>`: the till's answer as it is, on 200 (the core takes it
    /// whole); 401 and 403 are `unauthorized`, any other status `badResponse`.
    func offlineKit(phoneId: String) async -> TillResult<Data> {
        Self.raw(await call(request("GET", "/v1/offline/kit?phone=" + Self.pathSegment(phoneId), body: nil, timeout: Self.offlineTimeout)))
    }

    /// `POST /v1/offline/charges` with the body the core drained: the till's answer on 200.
    func postOfflineCharges(_ body: String) async -> TillResult<Data> {
        Self.raw(await offlineChargesReply(body))
    }

    /// The same request, the till's reply whatever its status: the sync names the status that
    /// stopped it.
    func offlineChargesReply(_ body: String) async -> Result<RawResponse, TillError> {
        await call(request("POST", "/v1/offline/charges", body: Data(body.utf8), timeout: Self.offlineTimeout))
    }

    private static func raw(_ r: Result<RawResponse, TillError>) -> TillResult<Data> {
        switch r {
        case .failure(let e): return .err(e)
        case .success(let r) where r.status == 200: return .ok(r.body)
        case .success(let r) where r.status == 401 || r.status == 403: return .err(.unauthorized)
        case .success(let r): return .err(.badResponse("HTTP \(r.status)"))
        }
    }
}

/// The pairing identifies the only server allowed to receive card traffic and PINs.
final class PairedTillSessionDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

final class URLSessionTransport: HTTPTransport {
    func send(_ req: HTTPRequest) async throws -> RawResponse {
        var r = URLRequest(url: req.url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: req.timeout)
        r.httpMethod = req.method
        for (k, v) in req.headers { r.setValue(v, forHTTPHeaderField: k) }
        r.httpBody = req.body
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = req.timeout
        cfg.timeoutIntervalForResource = req.timeout + 5
        cfg.waitsForConnectivity = false
        let session = URLSession(configuration: cfg, delegate: PairedTillSessionDelegate(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        do {
            let (data, resp) = try await session.data(for: r)
            let http = resp as? HTTPURLResponse
            return RawResponse(status: http?.statusCode ?? 0, body: data, wallet: http?.value(forHTTPHeaderField: "X-Fedimint-Wallet"))
        } catch let e as URLError {
            switch e.code {
            case .timedOut: throw TransportError.timeout
            case .networkConnectionLost, .badServerResponse, .cannotParseResponse, .zeroByteResource:
                throw TransportError.interrupted
            case .cancelled: throw TransportError.interrupted
            default: throw TransportError.unreachable
            }
        }
    }
}

// MARK: - Parsing

enum TillParse {
    private struct Bad: Error { let msg: String }

    private static func obj(_ d: Data) throws -> [String: Any] {
        guard let o = try? JSONSerialization.jsonObject(with: d) as? [String: Any] else { throw Bad(msg: "bad json") }
        return o
    }
    private static func reqLong(_ o: [String: Any], _ k: String) throws -> Int64 {
        guard let n = o[k] as? NSNumber else { throw Bad(msg: "missing \(k)") }
        return n.int64Value
    }
    private static func optLong(_ o: [String: Any], _ k: String, _ d: Int64 = 0) -> Int64 {
        (o[k] as? NSNumber)?.int64Value ?? d
    }
    private static func reqStr(_ o: [String: Any], _ k: String) throws -> String {
        guard let s = o[k] as? String else { throw Bad(msg: "missing \(k)") }
        return s
    }
    private static func reqBool(_ o: [String: Any], _ k: String) throws -> Bool {
        guard let n = o[k] as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { throw Bad(msg: "missing \(k)") }
        return n.boolValue
    }
    private static func optBool(_ o: [String: Any], _ k: String) -> Bool {
        guard let n = o[k] as? NSNumber, CFGetTypeID(n) == CFBooleanGetTypeID() else { return false }
        return n.boolValue
    }
    private static func optStr(_ o: [String: Any], _ k: String) -> String? { o[k] as? String }

    private static func notes(_ a: Any?) throws -> [Note] {
        guard let a = a as? [[String: Any]] else { return [] }
        return try a.map { Note(slot: Int(try reqLong($0, "slot")), msat: try reqLong($0, "msat")) }
    }

    static func status(_ body: Data) -> TillResult<TillStatus> {
        do {
            let o = try obj(body)
            // Absent on a till from before offline payments, or not an object: read as nothing queued
            // and no double-spend count.
            let offline = o["offline"] as? [String: Any] ?? [:]
            return .ok(TillStatus(
                federationId: try reqStr(o, "federation_id"),
                federationName: optStr(o, "federation_name"),
                walletBalanceMsat: try reqLong(o, "wallet_balance_msat"),
                cardRelayOk: try reqBool(o, "card_relay_ok"),
                busy: try reqBool(o, "busy"),
                offlineQueued: optLong(offline, "queued"),
                offlineQueuedMsat: optLong(offline, "queued_msat"),
                offlineDoubleSpent: (offline["double_spent"] as? NSNumber)?.int64Value))
        } catch let e as Bad { return .err(.badResponse(e.msg)) } catch { return .err(.badResponse("bad json")) }
    }

    static func charge(status: Int, body: Data) -> ChargeResult {
        do {
            let o = try obj(body)
            guard let okv = o["ok"] as? NSNumber else { throw Bad(msg: "missing ok") }
            if !okv.boolValue {
                let suggested = (o["suggested_msat"] as? NSNumber)?.int64Value
                let detail = optStr(o, "detail") ?? ""
                return .declined(code: .fromWire(optStr(o, "error"), detail: detail), detail: detail, httpStatus: status,
                                 suggestedMsat: suggested.flatMap { $0 > 0 ? $0 : nil },
                                 wrongTries: (o["wrong_tries"] as? NSNumber)?.intValue, waitS: (o["wait_s"] as? NSNumber)?.intValue)
            }
            return .success(ChargeReceipt(
                saleId: optLong(o, "sale_id"),
                txid: optStr(o, "txid") ?? "",
                priceMsat: optLong(o, "price_msat"),
                receivedMsat: optLong(o, "received_msat"),
                overpaidMsat: optLong(o, "overpaid_msat"),
                feesMsat: optLong(o, "fees_msat"),
                inputs: try notes(o["inputs"]),
                change: try notes(o["change"]),
                collectionPending: (o["collection_pending"] as? NSNumber)?.boolValue ?? false,
                warnings: (o["warnings"] as? [Any])?.compactMap { $0 as? String } ?? [],
                durationMs: optLong(o, "duration_ms"),
                offline: optBool(o, "offline")))
        } catch {
            let msg = (error as? Bad)?.msg ?? "bad json"
            switch status {
            case 202: return .declined(code: .undecided, detail: "", httpStatus: status)
            case 401: return .declined(code: .unauthorized, detail: "", httpStatus: status)
            case 200...299, 500...599: return .failed(.interrupted) // unreadable: a 2xx was accepted, a 5xx may have been; outcome unknown
            default: return .failed(.badResponse(msg))
            }
        }
    }

    static func sales(_ body: Data) -> TillResult<SalesList> {
        do {
            let o = try obj(body)
            guard let a = o["sales"] as? [[String: Any]] else { throw Bad(msg: "missing sales") }
            let rows = try a.map { s in
                Sale(id: try reqLong(s, "id"), tsUnixMs: optLong(s, "ts_unix_ms"), priceMsat: try reqLong(s, "price_msat"),
                     receivedMsat: optLong(s, "received_msat"), overpaidMsat: optLong(s, "overpaid_msat"),
                     feesMsat: optLong(s, "fees_msat"), txid: optStr(s, "txid") ?? "", clientRef: optStr(s, "client_ref"))
            }
            return .ok(SalesList(count: optLong(o, "count", Int64(rows.count)), totalPriceMsat: try reqLong(o, "total_price_msat"),
                                 totalReceivedMsat: try reqLong(o, "total_received_msat"), sales: rows))
        } catch { return .err(.badResponse((error as? Bad)?.msg ?? "bad json")) }
    }

    static func cardBalance(status: Int, body: Data, wallet: String? = nil, till: String = "") -> BalanceResult {
        do {
            let o = try obj(body)
            if !((o["ok"] as? NSNumber)?.boolValue ?? false) {
                // A card error or a missing card is a normal answer from this route, not a parse failure.
                let code = optStr(o, "error")
                let detail = optStr(o, "detail") ?? code ?? "card unreadable"
                return .refused(code: .fromWire(code, detail: detail), detail: detail)
            }
            let rows = try ((o["notes"] as? [[String: Any]]) ?? []).map {
                CardNote(slot: Int(try reqLong($0, "slot")), msat: try reqLong($0, "msat"), status: optStr($0, "status") ?? "")
            }
            let free = ((o["free_slots"] as? [Any]) ?? []).compactMap { ($0 as? NSNumber)?.intValue }
            let shortId = optStr(o, "short_id").flatMap { $0.isEmpty ? nil : $0 }
            // A till from before these fields sends neither, and a value that is not a number reads
            // as absent: nothing on hold, no date.
            return .read(CardBalance(liveMsat: optLong(o, "live_msat"), notes: rows, freeSlots: free, shortId: shortId,
                                     strandedMsat: optLong(o, "stranded_msat"),
                                     strandedUntilMs: (o["stranded_until_ms"] as? NSNumber)?.int64Value,
                                     holderPIN: try HolderPINBinding.parse(o, shortID: shortId, wallet: wallet, till: till)))
        } catch {
            if status == 401 { return .refused(code: .unauthorized, detail: "unauthorized") }
            return .failed(.badResponse((error as? Bad)?.msg ?? "bad json"))
        }
    }

    private static func topUpRefused(_ status: Int, _ o: [String: Any]) -> Bool {
        if let okv = o["ok"] as? NSNumber, !okv.boolValue { return true }
        return status >= 400
    }

    /// Require an exact JSON integer. NSNumber.int64Value truncates fractions and wraps overflow.
    private static func quoteInteger(_ o: [String: Any], _ key: String) -> Int64? {
        guard let number = o[key] as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else { return nil }
        return Int64(number.stringValue)
    }

    static func topUp(status: Int, body: Data) -> TopUpReply<TopUp> {
        let invalid: TopUpReply<TopUp> = .refused(error: "invalid_topup_quote", detail: "", httpStatus: status)
        if status == 404 || status == 405 { return .refused(error: "topup_quote_version", detail: "", httpStatus: status) }
        do {
            let o = try obj(body)
            if topUpRefused(status, o) {
                return .refused(error: optStr(o, "error") ?? (status == 401 ? "unauthorized" : ""), detail: optStr(o, "detail") ?? "", httpStatus: status)
            }
            let id = try reqStr(o, "topup_id"), state = try reqStr(o, "state")
            guard !id.isEmpty, let face = quoteInteger(o, "amount_msat"), face > 0 else { return invalid }
            // An idempotent replay may find an older, already-paid invoice. It only needs loading.
            if ["paid", "loaded", "expired", "failed"].contains(state) {
                return .ok(TopUp(topupId: id, amountMsat: face, invoice: "", expiresAtMs: 0, state: state, loadTxid: optStr(o, "load_txid")))
            }
            guard state == "waiting", quoteInteger(o, "fee_quote_version") == 1,
                  let fee = quoteInteger(o, "topup_fee_msat"), let total = quoteInteger(o, "invoice_amount_msat"),
                  fee >= 0, total >= face, total - face == fee,
                  let invoice = o["invoice"] as? String, verifiedInvoiceTotal(invoice, total),
                  let expiry = quoteInteger(o, "expires_at_ms"), expiry > 0 else { return invalid }
            return .ok(TopUp(topupId: id, amountMsat: face, invoice: invoice, expiresAtMs: expiry, state: state,
                             quote: TopUpQuote(invoiceAmountMsat: total, topupFeeMsat: fee)))
        } catch {
            if status == 401 { return .failed(.unauthorized) }
            return .failed(.badResponse((error as? Bad)?.msg ?? "bad json"))
        }
    }

    /// `GET /v1/topup/{id}` and `POST …/load`: `{topup_id, amount_msat, state, load_txid?, detail?}`.
    /// `GET /v1/topups/waiting`: `{ok:true, topups:[{topup_id, amount_msat, for_card, created_at_ms}]}`.
    static func waitingTopUps(status: Int, body: Data) -> [WaitingTopUp]? {
        guard status < 400, let o = try? obj(body), (o["ok"] as? Bool) ?? true,
              let a = o["topups"] as? [[String: Any]] else { return nil }
        var out: [WaitingTopUp] = []
        for t in a {
            guard let id = try? reqStr(t, "topup_id"), !id.isEmpty, let amount = quoteInteger(t, "amount_msat"), amount > 0 else { return nil }
            let card = optStr(t, "for_card").flatMap { $0.isEmpty ? nil : $0 }
            out.append(WaitingTopUp(topupId: id, amountMsat: amount, forCard: card, createdAtMs: optLong(t, "created_at_ms")))
        }
        return out
    }

    private static func legacyLoadFederationMismatch(_ detail: String) -> Bool {
        if detail == "the registry mint version differs from this wallet" { return true }
        let pattern = #/card [0-9a-f]{8} belongs to federation ([0-9a-f]{64}), and this wallet is in ([0-9a-f]{64})/#
        guard let match = detail.wholeMatch(of: pattern) else { return false }
        return match.1 != match.2
    }

    static func topUpStatus(status: Int, body: Data, loadingPaidCard: Bool = false) -> TopUpReply<TopUpStatus> {
        do {
            let o = try obj(body)
            if topUpRefused(status, o) {
                let code = optStr(o, "error") ?? (status == 401 ? "unauthorized" : "")
                let detail = optStr(o, "detail") ?? ""
                // :11 reports these two holder checks as internal only on the paid load route.
                if loadingPaidCard, status == 500, code == "internal", legacyLoadFederationMismatch(detail) {
                    return .refused(error: "wrong_federation", detail: "", httpStatus: status)
                }
                return .refused(error: code, detail: detail, httpStatus: status)
            }
            let txid = optStr(o, "load_txid").flatMap { $0.isEmpty ? nil : $0 }
            let detail = optStr(o, "detail").flatMap { $0.isEmpty ? nil : $0 }
            guard let face = quoteInteger(o, "amount_msat"), face > 0 else { throw Bad(msg: "invalid top-up amount") }
            return .ok(TopUpStatus(topupId: try reqStr(o, "topup_id"), amountMsat: face,
                                   state: try reqStr(o, "state"), loadTxid: txid, detail: detail))
        } catch {
            if status == 401 { return .failed(.unauthorized) }
            return .failed(.badResponse((error as? Bad)?.msg ?? "bad json"))
        }
    }
}
