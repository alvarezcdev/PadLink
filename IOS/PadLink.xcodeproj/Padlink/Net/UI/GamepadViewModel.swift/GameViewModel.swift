import Foundation
import Combine

final class GamepadViewModel: ObservableObject {
    @Published var status: String = "desconectado"
    @Published var host: String = UserDefaults.standard.string(forKey: "host") ?? "192.168.1.100"
    @Published var port: String = UserDefaults.standard.string(forKey: "port") ?? "38400"
    @Published var tokenHex: String = UserDefaults.standard.string(forKey: "token") ?? ""

    private var client: UdpClient?
    private var currentFrame = PadlinkProtocol.InputFrame.neutral

    func connect() {
        guard let p = UInt16(port) else { status = "puerto inválido"; return }
        guard let token = hexToData(tokenHex), token.count == 16 else {
            status = "token debe ser 32 hex"; return
        }
        UserDefaults.standard.set(host, forKey: "host")
        UserDefaults.standard.set(port, forKey: "port")
        UserDefaults.standard.set(tokenHex, forKey: "token")

        client?.stop()
        let c = UdpClient(host: host, port: p, token: token)
        c.onStatus = { [weak self] s in DispatchQueue.main.async { self?.status = s } }
        c.start()
        client = c
    }

    func disconnect() {
        client?.stop()
        client = nil
        status = "desconectado"
    }

    func press(_ bit: UInt32, _ down: Bool) {
        if down { currentFrame.buttons |= bit } else { currentFrame.buttons &= ~bit }
        client?.update(currentFrame)
    }

    func setStick(left: Bool, x: Float, y: Float) {
        // x, y en -1..1; y ya con arriba = +1 (lo garantiza AnalogStickView)
        let xi = Int16((x.clamped(to: -1...1) * 32767).rounded())
        let yi = Int16((y.clamped(to: -1...1) * 32767).rounded())
        if left { currentFrame.lx = xi; currentFrame.ly = yi }
        else { currentFrame.rx = xi; currentFrame.ry = yi }
        client?.update(currentFrame)
    }

    func setTrigger(left: Bool, value: Float) {
        let v = UInt8((value.clamped(to: 0...1) * 255).rounded())
        if left { currentFrame.lt = v } else { currentFrame.rt = v }
        client?.update(currentFrame)
    }

    private func hexToData(_ hex: String) -> Data? {
        guard hex.count % 2 == 0 else { return nil }
        var data = Data()
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            guard let byte = UInt8(hex[idx..<next], radix: 16) else { return nil }
            data.append(byte)
            idx = next
        }
        return data
    }
}

extension Comparable {
    func clamped(to r: ClosedRange<Self>) -> Self { min(max(self, r.lowerBound), r.upperBound) }
}