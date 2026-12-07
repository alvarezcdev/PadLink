import SwiftUI

struct GamepadButtonView: UIViewRepresentable {
    let label: String
    let onPress: (Bool) -> Void

    func makeUIView(context: Context) -> ButtonUIView {
        let v = ButtonUIView()
        v.label = label
        v.onPress = onPress
        return v
    }
    func updateUIView(_ uiView: ButtonUIView, context: Context) {
        uiView.onPress = onPress
    }
}

final class ButtonUIView: UIView {
    var label: String = "" { didSet { labelView.text = label } }
    var onPress: ((Bool) -> Void)?
    private let labelView = UILabel()
    private var touch: UITouch?

    override init(frame: CGRect) {
        super.init(frame: frame)
        isMultipleTouchEnabled = true
        backgroundColor = UIColor.white.withAlphaComponent(0.15)
        layer.cornerRadius = 28
        labelView.textAlignment = .center
        labelView.textColor = .white
        labelView.font = .boldSystemFont(ofSize: 16)
        addSubview(labelView)
    }
    required init?(coder: NSCoder) { fatalError() }
    override func layoutSubviews() {
        super.layoutSubviews()
        labelView.frame = bounds
        layer.cornerRadius = min(bounds.width, bounds.height)/2
    }
    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent?) {
        if touch == nil, let t = touches.first {
            touch = t
            backgroundColor = UIColor.systemGreen.withAlphaComponent(0.6)
            onPress?(true)
        }
    }
    override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent?) {
        if let t = touch, touches.contains(t) {
            touch = nil
            backgroundColor = UIColor.white.withAlphaComponent(0.15)
            onPress?(false)
        }
    }
    override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent?) {
        if let t = touch, touches.contains(t) {
            touch = nil
            backgroundColor = UIColor.white.withAlphaComponent(0.15)
            onPress?(false)
        }
    }
}