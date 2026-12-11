import AppKit
import SwiftUI

@MainActor private final class SurfaceSettings: ObservableObject {
    @Published var glass = true
    @Published var reduceTransparency = false
    @Published var attached = true
}
private struct SurfaceProbe: View {
    @ObservedObject var settings: SurfaceSettings
    @ViewBuilder var body: some View {
        if settings.attached {
            form.modifier(WindowSurfaceAppearance(enabled: settings.glass, reduceTransparency: settings.reduceTransparency))
        } else {
            form
        }
    }
    private var form: some View {
        VStack {
            Text("Synthetic unlock form")
            SecureField("Synthetic password", text: .constant("")).frame(width: 280)
        }.frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
@MainActor enum NativeWindowSurface {
    static func run() async throws {
        guard #available(macOS 26, *) else { return }
        _ = NSApplication.shared
        let settings = SurfaceSettings()
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 560, height: 620), styleMask: [.titled, .resizable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let originalFullSizeContent = window.styleMask.contains(.fullSizeContentView)
        let host = NSHostingView(rootView: SurfaceProbe(settings: settings))
        window.contentView = host
        defer { window.close() }
        func surface(in view: NSView) -> WindowSurfaceView? {
            if let surface = view as? WindowSurfaceView { return surface }
            return view.subviews.lazy.compactMap { surface(in: $0) }.first
        }
        func waitFor(_ predicate: () -> Bool) async throws {
            for _ in 0..<100 {
                host.layoutSubtreeIfNeeded()
                if predicate() { return }
                try await Task.sleep(for: .milliseconds(20))
            }
            preconditionFailure("Window surface did not update")
        }
        func verifyGlass() {
            precondition(!window.isOpaque && window.backgroundColor.alphaComponent == 0 && window.titlebarAppearsTransparent)
            precondition(window.styleMask.contains(.fullSizeContentView))
            precondition(window.contentView === host)
            precondition(!host.subviews.contains { $0 is NSVisualEffectView && $0.frame == host.bounds },
                         "A full-size AppKit backdrop must not cover the SwiftUI host")
        }
        func verifyOpaque() {
            precondition(window.isOpaque && window.backgroundColor.alphaComponent == 1 && !window.titlebarAppearsTransparent)
            precondition(window.styleMask.contains(.fullSizeContentView) == originalFullSizeContent)
        }

        try await waitFor { surface(in: host) != nil && !window.isOpaque }
        verifyGlass()
        window.setContentSize(NSSize(width: 720, height: 700))
        host.layoutSubtreeIfNeeded()
        verifyGlass()
        settings.reduceTransparency = true
        try await waitFor { window.isOpaque }
        verifyOpaque()
        settings.reduceTransparency = false
        try await waitFor { !window.isOpaque }
        verifyGlass()
        settings.glass = false
        try await waitFor { window.isOpaque }
        verifyOpaque()
        settings.glass = true
        try await waitFor { !window.isOpaque }
        verifyGlass()
        settings.attached = false
        try await waitFor { surface(in: host) == nil && window.isOpaque }
        verifyOpaque()
        print("Native window surface passed: visible host hierarchy, resize, opaque settings, Reduce Transparency and teardown.")
    }
}
