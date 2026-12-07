import SwiftUI

struct GamepadView: View {
    @ObservedObject var vm: GamepadViewModel

    var body: some View {
        GeometryReader { geo in
            ZStack {
                Color.black.ignoresSafeArea()
                // D-pad (izquierda arriba)
                VStack(spacing: 4) {
                    GamepadButtonView(label: "↑") { vm.press(PadlinkProtocol.Btn.UP, $0) }.frame(width: 56, height: 56)
                    HStack(spacing: 4) {
                        GamepadButtonView(label: "←") { vm.press(PadlinkProtocol.Btn.LEFT, $0) }.frame(width: 56, height: 56)
                        Color.clear.frame(width: 56, height: 56)
                        GamepadButtonView(label: "→") { vm.press(PadlinkProtocol.Btn.RIGHT, $0) }.frame(width: 56, height: 56)
                    }
                    GamepadButtonView(label: "↓") { vm.press(PadlinkProtocol.Btn.DOWN, $0) }.frame(width: 56, height: 56)
                }
                .position(x: 100, y: 120)

                // Botones de acción (derecha arriba)
                VStack(spacing: 4) {
                    GamepadButtonView(label: "△") { vm.press(PadlinkProtocol.Btn.TRIANGLE, $0) }.frame(width: 56, height: 56)
                    HStack(spacing: 4) {
                        GamepadButtonView(label: "□") { vm.press(PadlinkProtocol.Btn.SQUARE, $0) }.frame(width: 56, height: 56)
                        Color.clear.frame(width: 56, height: 56)
                        GamepadButtonView(label: "○") { vm.press(PadlinkProtocol.Btn.CIRCLE, $0) }.frame(width: 56, height: 56)
                    }
                    GamepadButtonView(label: "✕") { vm.press(PadlinkProtocol.Btn.CROSS, $0) }.frame(width: 56, height: 56)
                }
                .position(x: geo.size.width - 100, y: 120)

                // L1/L2 (arriba izquierda) y R1/R2 (arriba derecha)
                HStack {
                    VStack(spacing: 4) {
                        GamepadButtonView(label: "L1") { vm.press(PadlinkProtocol.Btn.L1, $0) }.frame(width: 64, height: 40)
                        GamepadButtonView(label: "L2") { down in
                            vm.press(PadlinkProtocol.Btn.L2, down)
                            vm.setTrigger(left: true, value: down ? 1 : 0)
                        }.frame(width: 64, height: 40)
                    }
                    Spacer()
                    VStack(spacing: