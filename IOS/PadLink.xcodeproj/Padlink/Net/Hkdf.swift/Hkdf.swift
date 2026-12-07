import Foundation
import CryptoKit

enum Hkdf {
    /// HKDF-SHA256 (RFC 5869), extract + expand.
    static func derive(ikm: Data, salt: Data, info: Data, length: Int) -> Data {
        let mac = HMAC<SHA256>.self

        // Extract
        let saltKey = SymmetricKey(data: salt.isEmpty ? Data(repeating: 0, count: 32) : salt)
        let prk = mac.authenticationCode(for: ikm, using: saltKey)
        let prkData = Data(prk)

        // Expand
        var output = Data()
        var t = Data()
        var counter: UInt8 = 1
        while output.count < length {
            var input = Data()
            input.append(t)
            input.append(info)
            input.append(counter)
            let block = mac.authenticationCode(for: input, using: SymmetricKey(data: prkData))
            t = Data(block)
            output.append(t)
            counter &+= 1
        }
        return output.prefix(length)
    }
}