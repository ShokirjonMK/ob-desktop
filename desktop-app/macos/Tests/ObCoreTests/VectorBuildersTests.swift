// 0-bosqich konformans bo'shliqlari (V03, V07, V12, apple cbor): ilovaning O'Z quruvchilari (Frames.hbDoc/intentDoc, TamperReport) vektor hujjatlari bilan
// bayt-bayt; `negative` holatlar tashlab ketilmaydi. RS256 (TPM DSK) imzo baytlari macOS'da N/A (APPLE.md §3: DSK = Secure Enclave ES256) —
// o'rniga xuddi shu salbiy holatlar ES256 (ilova imzolovchisi) bilan tekshiriladi.
import Foundation
import XCTest
@testable import ObCore
@testable import ObTestKit

final class VectorBuildersTests: XCTestCase {
    func arr(_ j: JSON?) -> [JSON] { j?.array ?? [] }

    func hbFromVector(_ d: JSON, tamper: JSON?) -> JSON {
        Frames.hbDoc(deviceId: d["device_id"]!.string!, seq: d["seq"]!.int!, n: d["n"]!.string!, ts: d["ts"]!.int!, state: d["state"]!.string!,
                     fpAll: d["fp_all"]!.string!, tamper: tamper)
    }

    func intentFromVector(_ d: JSON, tamper: JSON?) -> JSON {
        let offer = Offer(offerId: d["offer_id"]!.string!, deviceId: d["device_id"]!.string!, initiativeId: d["initiative_id"]!.string!,
                          seasonId: d["season_id"]!.string!, n: d["n"]!.string!, intentURL: "", title: "", expiresAt: 0)
        return Frames.intentDoc(offer: offer, ts: d["ts"]!.int!, approve: d["approve"]!.bool!, fpAll: d["fp_all"]!.string!,
                                appVersion: d["app_version"]!.string!, tamper: tamper)
    }

    func tamperFromVector(_ t: JSON?) -> JSON? {
        guard let t else { return nil }
        let tr = TamperReport(binSHA256: t["bin_sha256"]!.string!, codeSig: t["code_sig"]!.string!, signer: t["signer"]?.string,
                              flags: Set(arr(t["flags"]).compactMap { $0.string }), mods: Set(arr(t["mods"]).compactMap { $0.string }))
        return tr.json(extendedFlags: false)
    }

    /// V07: heartbeat va vote_intent xabarlari ilova quruvchisidan (vektor hujjatidan emas) qurilib, `message_hex` bilan solishtiriladi.
    func testSignaturesBuiltByAppBuilders() throws {
        let v = try Vectors.load("signatures.json")
        var seen = Set<String>()
        for c in arr(v["cases"]) where ["heartbeat", "vote_intent"].contains(c["name"]!.string!) {
            let name = c["name"]!.string!, d = c["doc"]!
            let built = name == "heartbeat" ? hbFromVector(d, tamper: nil) : intentFromVector(d, tamper: nil)
            let label = name == "heartbeat" ? Labels.hb : Labels.vote
            XCTAssertEqual(label, c["label"]!.string!, name)
            XCTAssertEqual(try built.canonical(), c["canonical"]?.string, name)
            XCTAssertEqual(Hex.encode(try domainMessage(label, built)), c["message_hex"]?.string, name)
            seen.insert(name)
        }
        XCTAssertEqual(seen, ["heartbeat", "vote_intent"])
    }

    /// V12: tamper.signed — 4 holatning hammasi ilova quruvchilari (hbDoc/intentDoc + TamperReport) bilan bayt-bayt.
    func testTamperSignedBuiltByAppBuilders() throws {
        let v = try Vectors.load("tamper.json")
        let cases = arr(v["signed"])
        XCTAssertEqual(cases.count, 4)
        for c in cases {
            let name = c["name"]!.string!, d = c["doc"]!, label = c["label"]!.string!
            let t = tamperFromVector(d["tamper"])
            let built = label == Labels.hb ? hbFromVector(d, tamper: t) : intentFromVector(d, tamper: t)
            let want = try c["canonical"]?.string ?? d.canonical()
            XCTAssertEqual(try built.canonical(), want, name)
            XCTAssertEqual(Hex.encode(try domainMessage(label, built)), c["message_hex"]?.string, name)
        }
    }

    /// V12 negative: BARCHA holatlar (avval faqat bad_schema). `tamper_field_changed_after_signing`: imzodan keyin o'zgargan tamper = boshqa xabar,
    /// eski imzo yaroqsiz (ilova ES256 imzolovchisi bilan haqiqiy tekshiruv).
    func testTamperNegativeAll() throws {
        let v = try Vectors.load("tamper.json")
        let neg = arr(v["negative"])
        XCTAssertEqual(neg.count, 4)
        for c in neg {
            let name = c["name"]!.string!
            let ref = arr(v["signed"]).first { $0["name"] == c["frame_ref"] }!
            var t = ref["doc"]!["tamper"]!
            for (k, x) in c["mutate"]!.object! { t = t.setting(k, x) }
            switch c["expect"]!.string! {
            case "bad_schema":
                XCTAssertFalse(TamperReport.schemaOK(t), name)
            case "bad_signature":
                XCTAssertEqual(c["keep_sig"]?.bool, true, name)
                let label = ref["label"]!.string!
                let signer = SoftwareSigner()
                let original = try domainMessage(label, ref["doc"]!)
                let sig = try signer.sign(original)
                let mutated = try domainMessage(label, ref["doc"]!.setting("tamper", t))
                XCTAssertNotEqual(Hex.encode(mutated), ref["message_hex"]?.string, name)
                XCTAssertTrue(ES256.verify(spkiDER: signer.publicKeySPKI, message: original, signature: sig), name)
                XCTAssertFalse(ES256.verify(spkiDER: signer.publicKeySPKI, message: mutated, signature: sig), name)
            default:
                XCTFail("noma'lum expect: \(name)")
            }
        }
    }

    /// V07 negative (RS256/TPM DSK): ES256 analogi — buzilgan maydon, noto'g'ri yorliq, boshqa kalit (AK o'rniga DSK) rad etiladi.
    func testSignatureNegativeES256Analog() throws {
        let v = try Vectors.load("signatures.json")
        let neg = arr(v["negative"])
        XCTAssertEqual(Set(neg.compactMap { $0["name"]?.string }), ["tampered_field", "wrong_label", "signed_by_ak_not_dsk"])
        let hello = arr(v["cases"]).first { $0["name"] == "ws_hello" }!
        let doc = hello["doc"]!
        let dsk = SoftwareSigner(), other = SoftwareSigner()
        let m = try domainMessage(Labels.hello, doc)
        let sig = try dsk.sign(m)
        XCTAssertTrue(ES256.verify(spkiDER: dsk.publicKeySPKI, message: m, signature: sig))
        for c in neg {
            let name = c["name"]!.string!
            XCTAssertEqual(c["expect"]?.string, "bad_signature", name)
            switch name {
            case "tampered_field":
                // vektordagi buzilgan freym (imzosiz qismi) asl hujjatdan farq qiladi -> boshqa xabar
                let f = c["frame"]!.removing("sig")
                XCTAssertNotEqual(try f.canonical(), try doc.canonical(), name)
                XCTAssertFalse(ES256.verify(spkiDER: dsk.publicKeySPKI, message: try domainMessage(c["label"]!.string!, f), signature: sig), name)
            case "wrong_label":
                XCTAssertNotEqual(c["label"]!.string!, Labels.hello)
                XCTAssertFalse(ES256.verify(spkiDER: dsk.publicKeySPKI, message: try domainMessage(c["label"]!.string!, doc), signature: sig), name)
            case "signed_by_ak_not_dsk":
                let wrong = try other.sign(m)
                XCTAssertFalse(ES256.verify(spkiDER: dsk.publicKeySPKI, message: m, signature: wrong), name)
            default:
                XCTFail(name)
            }
        }
    }

    /// V03: `default_signal` = hard/soft ro'yxatida bo'lmagan komponentlar; drift tasnifida `signal`.
    func testFingerprintDefaultSignal() throws {
        let v = try Vectors.load("fingerprint.json")
        let want = arr(v["default_signal"]).compactMap { $0.string }
        let derived = Inventory.componentNames.filter { !Inventory.defaultHard.contains($0) && !Inventory.defaultSoft.contains($0) }
        XCTAssertEqual(derived, want)
        for n in want {
            let d = Inventory.classifyDrift(old: [n: "a"], new: [n: "b"], policy: Inventory.DriftPolicy())
            XCTAssertEqual(d.signal, [n], n)
            XCTAssertEqual(d.verdict, "note", n)
        }
    }

    /// apple.json cbor `depth_8_ok`: 7 ta ichma-ich massiv + skalyar (chuqurlik 8) — tuzilma ham tekshiriladi.
    func testAppleCBORDepth8Structure() throws {
        let v = try Vectors.load("apple.json")
        let c = arr(v["cbor"]!["cases"]).first { $0["name"] == "depth_8_ok" }!
        var node = try CBORDecoder.decode(Hex.decode(c["hex"]!.string!)!)
        var depth = 1
        while case .array(let a) = node {
            XCTAssertEqual(a.count, 1)
            node = a[0]
            depth += 1
        }
        XCTAssertEqual(node, .int(0))
        XCTAssertEqual(depth, CBORDecoder.maxDepth)
    }
}
