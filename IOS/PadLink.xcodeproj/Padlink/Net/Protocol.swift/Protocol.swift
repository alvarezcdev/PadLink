import Foundation
import CryptoKit

enum PadlinkProtocol {
    static let magic: [UInt8] = [0x47, 0x50] // "GP"
    static let version: UInt8 = 1
    static let headerLen = 12
    static let tagLen = 8
    static let inputLen = 40
    static let inputBodyLen = inputLen - tagLen
    static let welcomeLen = 48
    static let discoverMinLen = 64
    static let maxNameLen = 32

    enum Msg: UInt8 {
        case discover = 0x01
        case announce = 0x02
        case hello    = 0x10
        case welcome  = 0x11
        case ready    = 0x12
        case reject   = 0x13
        case input    = 0x20
        case bye      = 0x4F
    }

    enum Btn {
        static let CROSS: UInt32    = 1 << 0
        static let CIRCLE: UInt32   = 1 << 1
        static let SQUARE: UInt32   = 1 << 2
        static let TRIANGLE: UInt32 = 1 << 3
        static let L1: UInt32       = 1 << 4
        static let R1: UInt32       = 1 << 5
        static let L2: UInt32       = 1 << 6
        static let R2: UInt32       = 1 << 7
        static let SELECT: UInt32   = 1 << 8
        static let START: UInt32    = 1 << 9
        static let L3: UInt32       = 1 << 10
        static let R3: UInt32       = 1 << 11
        static let UP: UInt32       = 1 << 12
        static let DOWN: UInt32     = 1 << 13
        static let LEFT: UInt32     = 1 << 14
        static let RIGHT: UInt32    = 1 << 15
        static let GUIDE: UInt32    = 1 << 16
        static let MISC: UInt32     = 1 << 17
        static let ALL: UInt32      = (1 << 18) - 1
    }

    // ---------- utilidades little-endian ----------

    static func le16(_ v: Int) -> [UInt8] {
        [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF)]
    }
    static func le32(_ v: Int) -> [UInt8] {
        [UInt8(v & 0xFF), UInt8((v >> 8) & 0xFF),
         UInt8((v >> 16) & 0xFF), UInt8((v >> 24) & 0xFF)]
    }
    static func readLe16(_ b: [UInt8], _ o: Int) -> Int {
        Int(b[o]) | (Int(b[o + 1]) << 8)
    }
    static func readLe32(_ b: [UInt8], _ o: Int) -> Int {
        Int(b[o]) | (Int(b[o + 1]) << 8) | (Int(b[o + 2]) << 16) | (Int(b[o + 3]) << 24)
    }

    struct Header {
        let version: UInt8
        let kind: UInt8
        let sessionId: Int32
        let seq: Int32
    }

    static func writeHeader(kind: Msg, sessionId: Int32, seq: Int32) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: headerLen)
        out[0] = magic[0]; out[1] = magic[1]
        out[2] = version; out[3] = kind.rawValue
        let sid = le32(Int(sessionId))
        let s = le32(Int(seq))
        out.replaceSubrange(4..<8, with: sid)
        out.replaceSubrange(8..<12, with: s)
        return out
    }

    static func parseHeader(_ b: [UInt8]) -> Header? {
        guard b.count >= headerLen, b[0] == magic[0], b[1] == magic[1] else { return nil }
        return Header(
            version: b[2],
            kind: b[3],
            sessionId: Int32(readLe32(b, 4)),
            seq: Int32(readLe32(b, 8))
        )
    }

    // ---------- HMAC / tag ----------

    static func tag(key: Data, _ parts: [Data]) -> Data {
        var mac = HMAC<SHA256>(key: SymmetricKey(data: key))
        for p in parts { mac.update(data: p) }
        let full = Data(mac.finalize())
        return full.prefix(tagLen)
    }

    static func verifyTag(key: Data, expected: Data, _ parts: [Data]) -> Bool {
        guard expected.count == tagLen else { return false }
        let actual = tag(key: key, parts)
        return constantTimeEqual(actual, expected)
    }

    static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<a.count { diff |= a[i] ^ b[i] }
        return diff == 0
    }

    // ---------- HELLO ----------

    struct Hello {
        var clientNonce: Data
        var clientId: Data
        var verMin: UInt8
        var verMax: UInt8
        var caps: UInt16
        var transport: UInt8
        var name: String
    }

    static func buildHello(token: Data, hello h: Hello) -> (packet: Data, tag: Data) {
        let nameBytes = Array(h.name.utf8).prefix(maxNameLen)
        var out = writeHeader(kind: .hello, sessionId: 0, seq: 0)
        out.append(contentsOf: h.clientNonce)
        out.append(contentsOf: h.clientId)
        out.append(h.verMin)
        out.append(h.verMax)
        out.append(contentsOf: le16(Int(h.caps)))
        out.append(h.transport)
        out.append(UInt8(nameBytes.count))
        out.append(contentsOf: nameBytes)

        let body = Data(out)
        let t = tag(key: token, [Data("hello".utf8), body])
        var packet = body
        packet.append(t)
        return (packet, t)
    }

    // ---------- WELCOME ----------

    struct Welcome {
        var serverNonce: Data
        var chosenVer: UInt8
        var padSlot: UInt8
        var caps: UInt16
        var tickHz: UInt16
        var keepaliveMs: UInt16
        var bootId: UInt32
    }

    static func parseWelcome(_ buf: [UInt8], token: Data, helloTag: Data) -> (Header, Welcome)? {
        guard buf.count == welcomeLen,
              let hdr = parseHeader(buf),
              hdr.kind == Msg.welcome.rawValue else { return nil }
        let body = Data(buf[0..<welcomeLen - tagLen])
        let expected = Data(buf[welcomeLen - tagLen..<welcomeLen])
        guard verifyTag(key: token, expected: expected, [Data("welcome".utf8), helloTag, body]) else {
            return nil
        }
        let nonce = Data(buf[12..<28])
        let w = Welcome(
            serverNonce: nonce,
            chosenVer: buf[28],
            padSlot: buf[29],
            caps: UInt16(readLe16(buf, 30)),
            tickHz: UInt16(readLe16(buf, 32)),
            keepaliveMs: UInt16(readLe16(buf, 34)),
            bootId: UInt32(readLe32(buf, 36))
        )
        return (hdr, w)
    }

    // ---------- READY / BYE ----------

    static func buildReady(c2sKey: Data, sessionId: Int32, seq: Int32) -> Data {
        let hdr = writeHeader(kind: .ready, sessionId: sessionId, seq: seq)
        let t = tag(key: c2sKey, [Data(hdr)])
        return Data(hdr) + t
    }

    static func buildBye(c2sKey: Data, sessionId: Int32, seq: Int32) -> Data {
        let hdr = writeHeader(kind: .bye, sessionId: sessionId, seq: seq)
        let t = tag(key: c2sKey, [Data(hdr)])
        return Data(hdr) + t
    }

    // ---------- INPUT ----------

    struct InputFrame {
        var tsUs: UInt32 = 0
        var buttons: UInt32 = 0
        var lx: Int16 = 0
        var ly: Int16 = 0
        var rx: Int16 = 0
        var ry: Int16 = 0
        var lt: UInt8 = 0
        var rt: UInt8 = 0
        var flags: UInt8 = 0

        static let neutral = InputFrame()
    }

    static func buildInput(c2sKey: Data, sessionId: Int32, seq: Int32, frame f: InputFrame) -> Data {
        var out = writeHeader(kind: .input, sessionId: sessionId, seq: seq)
        out.append(contentsOf: le32(Int(f.tsUs)))
        out.append(contentsOf: le32(Int(f.buttons)))
        out.append(contentsOf: le16(Int(f.lx)))
        out.append(contentsOf: le16(Int(f.ly)))
        out.append(contentsOf: le16(Int(f.rx)))
        out.append(contentsOf: le16(Int(f.ry)))
        out.append(f.lt)
        out.append(f.rt)
        out.append(f.flags)
        out.append(0) // reservado

        let body = Data(out)
        let t = tag(key: c2sKey, [body])
        var packet = body
        packet.append(t)
        return packet
    }

    // ---------- Claves de sesión ----------

    struct SessionKeys {
        let c2s: Data
        let s2c: Data
    }

    static func deriveKeys(token: Data, nonceC: Data, nonceS: Data) -> SessionKeys {
        let salt = nonceC + nonceS
        return SessionKeys(
            c2s: Hkdf.derive(ikm: token, salt: salt, info: Data("padlink c2s v1".utf8), length: 32),
            s2c: Hkdf.derive(ikm: token, salt: salt, info: Data("padlink s2c v1".utf8), length: 32)
        )
    }

    static func fillRandom(_ count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        _ = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        return Data(bytes)
    }
}