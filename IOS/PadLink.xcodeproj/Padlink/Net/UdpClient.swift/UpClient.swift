import Foundation
import Network

final class UdpClient {
    private let host: String
    private let port: UInt16
    private let token: Data

    private var connection: NWConnection?
    private let queue = DispatchQueue(label: "padlink.udp")

    private var sessionId: Int32 = 0
    private var seq: Int32 = 1
    private var keys: PadlinkProtocol.SessionKeys?
    private var timer: DispatchSourceTimer?

    private let latest = UnsafeMutablePointer<PadlinkProtocol.InputFrame>.allocate(capacity: 1)
    private let lock = NSLock()

    var onStatus: ((String) -> Void)?

    init(host: String, port: UInt16, token: Data) {
        self.host = host
        self.port = port
        self.token = token
        latest.initialize(to: .neutral)
    }

    deinit {
        latest.deinitialize(count: 1)
        latest.deallocate()
    }

    func start() {
        let params = NWParameters.udp
        params.allowLocalEndpointReuse = true
        params.requiredInterfaceType = .wifi // opcional; permite también .wiredEthernet
        let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!)

        let conn = NWConnection(to: endpoint, using: params)
        self.connection = conn
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                self?.onStatus?("conectado")
                self?.doHandshake()
            case .failed(let err):
                self?.onStatus?("error: \(err)")
            case .waiting(let err):
                self?.onStatus?("esperando: \(err)")
            default: break
            }
        }
        conn.start(queue: queue)
    }

    private func doHandshake() {
        guard let conn = connection else { return }
        let clientNonce = PadlinkProtocol.fillRandom(16)
        let clientId = PadlinkProtocol.fillRandom(16)
        let hello = PadlinkProtocol.Hello(
            clientNonce: clientNonce,
            clientId: clientId,
            verMin: PadlinkProtocol.version,
            verMax: PadlinkProtocol.version,
            caps: 0,
            transport: 0,
            name: "ios-padlink"
        )
        let (packet, helloTag) = PadlinkProtocol.buildHello(token: token, hello: hello)
        conn.send(content: packet, completion: .contentProcessed { [weak self] err in
            if let err = err { self?.onStatus?("envío HELLO falló: \(err)") }
        })

        // Escuchar WELCOME
        conn.receiveMessage { [weak self] data, _, _, err in
            guard let self = self, let data = data, err == nil else { return }
            let bytes = [UInt8](data)
            if bytes.count >= 13 && bytes[3] == PadlinkProtocol.Msg.reject.rawValue {
                self.onStatus?("servidor rechazó (motivo \(bytes[12]))")
                return
            }
            guard let (hdr, welcome) = PadlinkProtocol.parseWelcome(bytes, token: self.token, helloTag: helloTag) else {
                self.onStatus?("WELCOME inválido")
                return
            }
            self.sessionId = hdr.sessionId
            self.keys = PadlinkProtocol.deriveKeys(token: self.token, nonceC: clientNonce, nonceS: welcome.serverNonce)

            // READY
            let ready = PadlinkProtocol.buildReady(c2sKey: self.keys!.c2s, sessionId: self.sessionId, seq: self.seq)
            self.seq += 1
            conn.send(content: ready, completion: .contentProcessed { _ in })
            self.startInputLoop()
        }
    }

    private func startInputLoop() {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now(), repeating: .milliseconds(8), leeway: .microseconds(500))
        t.setEventHandler { [weak self] in
            guard let self = self, let keys = self.keys else { return }
            self.lock.lock()
            var frame = self.latest.pointee
            self.lock.unlock()
            frame.tsUs = UInt32(truncatingIfNeeded: DispatchTime.now().uptimeNanoseconds / 1000)
            let packet = PadlinkProtocol.buildInput(
                c2sKey: keys.c2s, sessionId: self.sessionId, seq: self.seq, frame: frame
            )
            self.seq &+= 1
            self.connection?.send(content: packet, completion: .contentProcessed { _ in })
        }
        t.resume()
        self.timer = t
    }

    func update(_ frame: PadlinkProtocol.InputFrame) {
        lock.lock()
        latest.pointee = frame
        lock.unlock()
    }

    func stop() {
        timer?.cancel(); timer = nil
        if let keys = keys {
            let bye = PadlinkProtocol.buildBye(c2sKey: keys.c2s, sessionId: sessionId, seq: seq)
            connection?.send(content: bye, completion: .contentProcessed { _ in })
        }
        connection?.cancel()
        connection = nil
    }
}