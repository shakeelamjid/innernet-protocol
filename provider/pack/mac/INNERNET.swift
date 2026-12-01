// INNERNET for macOS: the app's own window (WKWebView, Safari's engine) around the INNERNET program.
//
// The program (Contents/MacOS/innernet-app) serves the INNERNET app on 127.0.0.1; this shell starts it,
// shows its page in a native window with a native menu, handles choosing and saving files, offers to
// move itself to Applications, and stops the program when the app quits. The background service that
// keeps a machine serving is separate and keeps running.
//
// Built on macOS by pack/build-mac.sh: swiftc -O for arm64 and x86_64, joined with lipo.

import Cocoa
import WebKit

final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate {
    var window: NSWindow!
    var web: WKWebView!
    var program: Process?
    var buffer = Data()
    var opened = false
    var origin: URL?

    func applicationDidFinishLaunching(_ notification: Notification) {
        buildMenu()
        if offerToMove() { return }
        makeWindow()
        startProgram()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationWillTerminate(_ notification: Notification) {
        if let p = program, p.isRunning { p.terminate() }
    }

    // MARK: Applications folder

    /// Opened from anywhere but Applications (Downloads, the disk image): offer to move, like other Mac apps.
    func offerToMove() -> Bool {
        let here = Bundle.main.bundleURL
        if here.path.hasPrefix("/Applications/") || ProcessInfo.processInfo.environment["INNERNET_NO_MOVE"] == "1" { return false }
        let alert = NSAlert()
        alert.messageText = "Move INNERNET to Applications?"
        alert.informativeText = "INNERNET is running from \(here.deletingLastPathComponent().path). In Applications it stays in one place and updates itself."
        alert.addButton(withTitle: "Move to Applications")
        alert.addButton(withTitle: "Not now")
        NSApp.activate(ignoringOtherApps: true)
        if alert.runModal() != .alertFirstButtonReturn { return false }
        let dest = URL(fileURLWithPath: "/Applications/INNERNET.app")
        let fm = FileManager.default
        do {
            if fm.fileExists(atPath: dest.path) {
                try fm.trashItem(at: dest, resultingItemURL: nil)
            }
            try fm.copyItem(at: here, to: dest)
        } catch {
            let a = NSAlert()
            a.messageText = "INNERNET could not be moved"
            a.informativeText = "\(error.localizedDescription)\n\nDrag INNERNET into Applications in Finder instead."
            a.runModal()
            return false
        }
        // A copy we made ourselves needs no quarantine check again; remove the old copy if it was in Downloads.
        let x = Process()
        x.executableURL = URL(fileURLWithPath: "/usr/bin/xattr")
        x.arguments = ["-dr", "com.apple.quarantine", dest.path]
        try? x.run(); x.waitUntilExit()
        if here.path.contains("/Downloads/") { try? fm.trashItem(at: here, resultingItemURL: nil) }
        let cfg = NSWorkspace.OpenConfiguration()
        cfg.createsNewApplicationInstance = true
        NSWorkspace.shared.openApplication(at: dest, configuration: cfg) { _, _ in
            DispatchQueue.main.async { NSApp.terminate(nil) }
        }
        return true
    }

    // MARK: The program

    func startProgram() {
        guard let exe = Bundle.main.url(forAuxiliaryExecutable: "innernet-app") else {
            fail("The INNERNET program is missing from the app. Download INNERNET again.")
            return
        }
        let p = Process()
        p.executableURL = exe
        p.arguments = ["app", "--no-window"]
        var env = ProcessInfo.processInfo.environment
        env["INNERNET_SHELL"] = "1"
        p.environment = env
        let out = Pipe()
        p.standardOutput = out
        p.standardError = FileHandle.nullDevice
        out.fileHandleForReading.readabilityHandler = { [weak self] h in
            let d = h.availableData                      // read everything, always: a full pipe would stop the program
            guard let self = self, !d.isEmpty else { return }
            DispatchQueue.main.async { self.got(d) }
        }
        p.terminationHandler = { [weak self] proc in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if self.opened { NSApp.terminate(nil); return }     // it stopped (an update reopens the app)
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { // its last output may still be on the way
                    if self.opened { NSApp.terminate(nil); return }
                    self.fail("INNERNET could not start (code \(proc.terminationStatus)). Open it again.")
                }
            }
        }
        do { try p.run() } catch { fail("INNERNET could not start: \(error.localizedDescription)"); return }
        program = p
    }

    func got(_ d: Data) {
        if opened { return }
        buffer.append(d)
        guard let s = String(data: buffer, encoding: .utf8), let nl = s.firstIndex(of: "\n") else { return }
        let line = s[..<nl].trimmingCharacters(in: .whitespaces)
        guard let url = URL(string: line), url.scheme == "http" else { return }
        opened = true
        var o = URLComponents(); o.scheme = url.scheme; o.host = url.host; o.port = url.port
        origin = o.url
        web.load(URLRequest(url: url))
    }

    func fail(_ text: String) {
        let a = NSAlert()
        a.messageText = "INNERNET"
        a.informativeText = text
        a.runModal()
        NSApp.terminate(nil)
    }

    // MARK: Window and menu

    func makeWindow() {
        let cfg = WKWebViewConfiguration()
        cfg.websiteDataStore = .default()
        cfg.preferences.javaScriptCanOpenWindowsAutomatically = false
        web = WKWebView(frame: .zero, configuration: cfg)
        web.navigationDelegate = self
        web.uiDelegate = self
        web.allowsBackForwardNavigationGestures = true
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1180, height: 820),
                          styleMask: [.titled, .closable, .miniaturizable, .resizable],
                          backing: .buffered, defer: false)
        window.title = "INNERNET"
        window.minSize = NSSize(width: 720, height: 520)
        window.contentView = web
        window.delegate = self
        window.center()
        window.setFrameAutosaveName("INNERNET main window")
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func buildMenu() {
        let main = NSMenu()
        let appItem = NSMenuItem(); main.addItem(appItem)
        let app = NSMenu()
        app.addItem(withTitle: "About INNERNET", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        app.addItem(.separator())
        app.addItem(withTitle: "Hide INNERNET", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        app.addItem(withTitle: "Quit INNERNET", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = app

        let editItem = NSMenuItem(); main.addItem(editItem)
        let edit = NSMenu(title: "Edit")
        edit.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
        edit.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "Z")
        edit.addItem(.separator())
        edit.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = edit

        let viewItem = NSMenuItem(); main.addItem(viewItem)
        let view = NSMenu(title: "View")
        view.addItem(withTitle: "Reload", action: #selector(reload), keyEquivalent: "r")
        view.addItem(withTitle: "Back", action: #selector(back), keyEquivalent: "[")
        view.addItem(withTitle: "Forward", action: #selector(forward), keyEquivalent: "]")
        viewItem.submenu = view

        let winItem = NSMenuItem(); main.addItem(winItem)
        let win = NSMenu(title: "Window")
        win.addItem(withTitle: "Minimize", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        win.addItem(withTitle: "Close", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        winItem.submenu = win
        NSApp.windowsMenu = win
        NSApp.mainMenu = main
    }

    @objc func reload() { web?.reload() }
    @objc func back() { web?.goBack() }
    @objc func forward() { web?.goForward() }

    // MARK: Links: INNERNET pages stay here, everything else opens in the browser

    func isOurs(_ url: URL?) -> Bool {
        guard let u = url, let o = origin else { return true }
        if u.scheme == "blob" || u.scheme == "data" || u.scheme == "about" { return true }
        return u.host == o.host && u.port == o.port
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        if action.shouldPerformDownload { decisionHandler(.download); return }
        if !isOurs(action.request.url), let u = action.request.url, action.targetFrame?.isMainFrame ?? true {
            NSWorkspace.shared.open(u)
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, decidePolicyFor response: WKNavigationResponse, decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
        if let r = response.response as? HTTPURLResponse,
           let cd = r.value(forHTTPHeaderField: "Content-Disposition"), cd.lowercased().hasPrefix("attachment") {
            decisionHandler(.download); return
        }
        decisionHandler(response.canShowMIMEType ? .allow : .download)
    }

    func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) { download.delegate = self }
    func webView(_ webView: WKWebView, navigationResponse: WKNavigationResponse, didBecome download: WKDownload) { download.delegate = self }

    // A new window (target=_blank, window.open): another site opens in the browser; ours loads here.
    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration, for action: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        if let u = action.request.url {
            if isOurs(u) { webView.load(action.request) } else { NSWorkspace.shared.open(u) }
        }
        return nil
    }

    // MARK: Files: choose (send) and save (receive)

    func webView(_ webView: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping ([URL]?) -> Void) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = parameters.allowsMultipleSelection
        panel.canChooseDirectories = parameters.allowsDirectories
        panel.canChooseFiles = true
        panel.beginSheetModal(for: window) { r in completionHandler(r == .OK ? panel.urls : nil) }
    }

    func download(_ download: WKDownload, decideDestinationUsing response: URLResponse, suggestedFilename: String, completionHandler: @escaping (URL?) -> Void) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = suggestedFilename
        panel.directoryURL = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first
        panel.beginSheetModal(for: window) { r in
            guard r == .OK, let u = panel.url else { completionHandler(nil); return }
            try? FileManager.default.removeItem(at: u)          // the panel already asked about replacing it
            completionHandler(u)
        }
    }

    func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {
        let a = NSAlert(); a.messageText = "The download stopped"; a.informativeText = error.localizedDescription
        a.beginSheetModal(for: window)
    }

    // MARK: Page dialogs

    func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
        let a = NSAlert(); a.messageText = "INNERNET"; a.informativeText = message
        a.beginSheetModal(for: window) { _ in completionHandler() }
    }

    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
        let a = NSAlert(); a.messageText = "INNERNET"; a.informativeText = message
        a.addButton(withTitle: "OK"); a.addButton(withTitle: "Cancel")
        a.beginSheetModal(for: window) { r in completionHandler(r == .alertFirstButtonReturn) }
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) { webView.reload() }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
