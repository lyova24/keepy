import SwiftUI
import AppKit

struct WindowSurface: ViewModifier {
    var enabled: Bool
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    func body(content: Content) -> some View {
        content.modifier(WindowSurfaceAppearance(enabled: enabled, reduceTransparency: reduceTransparency))
    }
}
struct WindowSurfaceAppearance: ViewModifier {
    var enabled: Bool
    var reduceTransparency: Bool
    @ViewBuilder func body(content: Content) -> some View {
        if #available(macOS 26, *) {
            let glass = enabled && !reduceTransparency
            content.containerBackground(for: .window) {
                if glass {
                    WindowBackdrop()
                } else {
                    Color(nsColor: .windowBackgroundColor)
                }
            }
            .toolbarBackgroundVisibility(glass ? .hidden : .automatic, for: .windowToolbar)
            .background(WindowSurfaceConfiguration(transparent: glass).frame(width: 0, height: 0))
        } else {
            content
        }
    }
}

struct WindowSurfaceConfiguration: NSViewRepresentable {
    var transparent: Bool
    func makeNSView(context: Context) -> WindowSurfaceView { WindowSurfaceView() }
    func updateNSView(_ view: WindowSurfaceView, context: Context) {
        view.transparent = transparent
        view.applyAppearance()
    }
    static func dismantleNSView(_ view: WindowSurfaceView, coordinator: ()) { view.detach() }
}

struct WindowBackdrop: NSViewRepresentable {
    func makeNSView(context: Context) -> WindowBackdropView {
        // SwiftUI places the backdrop behind its rendered window content.
        let view = WindowBackdropView()
        view.blendingMode = .behindWindow
        view.material = .underWindowBackground
        view.state = .followsWindowActiveState
        return view
    }
    func updateNSView(_ view: WindowBackdropView, context: Context) {}
}

final class WindowBackdropView: NSVisualEffectView {
    override func hitTest(_ point: NSPoint) -> NSView? { nil }
}

final class WindowSurfaceView: NSView {
    var transparent = false
    private weak var configuredWindow: NSWindow?
    private var originalFullSizeContent = false
    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        applyAppearance()
    }
    func applyAppearance() {
        guard let window else { return }
        if configuredWindow !== window {
            detach()
            configuredWindow = window
            originalFullSizeContent = window.styleMask.contains(.fullSizeContentView)
        }
        window.isOpaque = !transparent
        window.backgroundColor = transparent ? .clear : .windowBackgroundColor
        window.titlebarAppearsTransparent = transparent
        window.titlebarSeparatorStyle = transparent ? .none : .automatic
        if transparent {
            window.styleMask.insert(.fullSizeContentView)
        } else if !originalFullSizeContent {
            window.styleMask.remove(.fullSizeContentView)
        }
    }
    func detach() {
        if let window = configuredWindow {
            window.isOpaque = true
            window.backgroundColor = .windowBackgroundColor
            window.titlebarAppearsTransparent = false
            window.titlebarSeparatorStyle = .automatic
            if !originalFullSizeContent { window.styleMask.remove(.fullSizeContentView) }
        }
        configuredWindow = nil
    }
}
