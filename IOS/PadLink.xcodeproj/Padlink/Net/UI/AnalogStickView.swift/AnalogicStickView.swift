import SwiftUI

struct AnalogStickView: UIViewRepresentable {
    var onChange: (Float, Float) -> Void // x, y en -1..1 con ARRIBA = +1

    func makeUIView(context: Context) -> StickUIView {
        let v = StickUIView()
        v.onChange = onChange
        return v
    }
    func updateUIView(_ uiView: StickUIView, context: Context) {
        uiView.onChange = onChange
    }
}

final class StickUIView: UIView {
    var onChange: ((Float, Float) -> Void)?
    private let base = UIView()
    private let knob = UIView()
    private var activeTouch: UITouch?
    private let knobRadius: CGFloat = 30

    override init(frame: CGRect) {
        super.init(frame: frame)
        isMultipleTouchEnabled = true
        base.backgroundColor = UIColor.white.withAlphaComponent(0.1)
        base.layer.cornerRadius = 70
        knob.backgroundColor = UIColor.systemGreen
        knob.layer.cornerRadius = knobRadius
        addSubview(base)
        addSubview(knob)
    }
    required init?(coder: NSCoder) { fatalError() }

    override func layoutSubviews() {
        super.layoutSubviews()
        let d = min(bounds.width, bounds.height)
        base.frame = CGRect(x: (bounds.width - d)/2, y: (bounds.height - d)/2, width: d, height: d)
        base.layer.cornerRadius = d/2
        knob.frame = CGRect(x: bounds.midX - knobRadius, y: bounds.midY - knobRadius,
                            width: knobRadius*2, height: knobRadius*2)
        knob.layer.cornerRadius = knobRadius
    }

    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent?) {
        if activeTouch == nil, let t = touches.first {
            activeTouch = t
            updateStick(t)
        }
    }
    override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent?) {
        if let t = activeTouch, touches.contains(t) { updateStick(t) }
    }
    override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent?) {
        if let t = activeTouch, touches.contains(t) { reset() }
    }
    override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent?) {
        if let t = activeTouch, touches.contains(t) { reset() }
    }

    private func updateStick(_ t: UITouch) {
        let p = t.location(in: self)
        let center = CGPoint(x: bounds.midX, y: bounds.midY)
        let dx = p.x - center.x
        let dy = p.y - center.y
        let maxR = base.bounds.width/2
        let len = sqrt(dx*dx + dy*dy)
        let clamped = min(len, maxR)
        let ux = len > 0 ? dx/len : 0
        let uy = len > 0 ? dy/len : 0
        let kx = center.x + ux * clamped - knobRadius
        let ky = center.y + uy * clamped - knobRadius
        knob.frame.origin = CGPoint(x: kx, y: ky)
        // Normalizar -1..1; invertir Y porque en pantalla abajo = positivo
        let nx = Float(clamped / maxR) * (dx >= 0 ? 1 : -1)
        let ny = -Float(clamped / maxR) * (dy >= 0 ? 1 : -1)
        onChange?(nx, ny)
    }

    private func reset() {
        activeTouch = nil
        let center = CGPoint(x: bounds.midX, y: bounds.midY)
        knob.frame.origin = CGPoint(x: center.x - knobRadius, y: center.y - knobRadius)
        onChange?(0, 0)
    }
}