import AppKit
import Foundation

// The PTY acceptance test uses a unique named pasteboard, never the user's clipboard.
let name = CommandLine.arguments[1]
precondition(name.hasPrefix("keepy-pty-"))
print(NSPasteboard(name: .init(name)).string(forType: .string) ?? "", terminator: "")
