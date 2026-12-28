//
//  laramgr.swift
//  lara
//
//  Created by ruter on 23.03.26.
//

import Combine
import Foundation
import Darwin
import notify
import UIKit
import WebKit

private func loadMutablePropertyListDictionary(from url: URL) throws -> NSMutableDictionary {
    let data = try Data(contentsOf: url)
    var format = PropertyListSerialization.PropertyListFormat.binary
    let plist = try PropertyListSerialization.propertyList(
        from: data,
        options: [.mutableContainersAndLeaves],
        format: &format
    )
    guard let dict = plist as? NSMutableDictionary else {
        throw "Property list root is not a dictionary."
    }
    return dict
}

private func clearImmutableForOverwriteIfNeeded(path: String) -> String? {
    let majorVersion = ProcessInfo.processInfo.operatingSystemVersion.majorVersion
    guard majorVersion == 16 else { return nil }

    let fm = FileManager.default
    guard let attributes = try? fm.attributesOfItem(atPath: path) else { return nil }

    var updates: [FileAttributeKey: Any] = [:]
    if (attributes[.immutable] as? NSNumber)?.boolValue == true {
        updates[.immutable] = false
    }
    if (attributes[.appendOnly] as? NSNumber)?.boolValue == true {
        updates[.appendOnly] = false
    }
    guard !updates.isEmpty else { return nil }

    do {
        try fm.setAttributes(updates, ofItemAtPath: path)
        return nil
    } catch {
        return "clear immutable failed: \(error.localizedDescription)"
    }
}

final class laramgr: ObservableObject {
    @Published var log: String = ""
    @Published var hasOffsets: Bool = false
    @Published var dsrunning: Bool = false
    @Published var dsready: Bool = false
    @Published var dsattempted: Bool = false
    @Published var dsfailed: Bool = false
    @Published var dsprogress: Double = 0.0
    @Published var dsstatus: String = ""
    @Published var kernbase: UInt64 = 0
    @Published var kernslide: UInt64 = 0
    
    @Published var kaccessready: Bool = false
    @Published var kaccesserror: String?
    @Published var fileopinprogress: Bool = false
    @Published var testresult: String?
    #if !DISABLE_REMOTECALL
    @Published var rcrunning: Bool = false
    @Published var eligibilitystate: Bool?
    @Published var eu1progress: Double = 0.0
    @Published var eu1running: Bool = false
    @Published var eu2progress: Double = 0.0
    @Published var eu2running: Bool = false
    @Published var rcLastError: String?
    #endif
    
    @Published var vfsready: Bool = false
    @Published var vfsinitlog: String = ""
    @Published var vfsattempted: Bool = false
    @Published var vfsfailed: Bool = false
    @Published var vfsrunning: Bool = false
    @Published var vfsprogress: Double = 0.0
    @Published var sbxready: Bool = false
    @Published var sbxattempted: Bool = false
    @Published var sbxfailed: Bool = false
    @Published var sbxrunning: Bool = false
    @Published var rcready: Bool = false
    @Published var rcfailed: Bool = false
    @Published var showrespring: Bool = false
    
    @Published var showLogs: Bool = false
    @Published var appInBackground: Bool = false
    @Published var profileReady: Bool = false
    var uatLabDone: Bool = false
    
    var sbProc: RemoteCall?
    var ytProc: RemoteCall?
    private let cleanupQueue = DispatchQueue(label: "com.roooot.lara.cleanup")
    var lifecycleGeneration: UInt64 = 0
    var lifecycleTeardownInFlight = false
    var sceneIsActive = false
    var wasDsReadyBeforeLifecycle = false
    var wasRcReadyBeforeLifecycle = false
    var pendingTeardownReason: String?
    var pendingTeardownCompletion: (() -> Void)?
    var pendingTeardownReinitAfter: Bool = true
    var pendingTeardownWaitSeconds: Double = 3.0
    var respringInProgress: Bool = false
    var backgroundSuspendInFlight = false
    
    static let shared = laramgr()
    static let fontpath = "/System/Library/Fonts/Core/SFUI.ttf"
    static let italicfontpath = "/System/Library/Fonts/Core/SFUIItalic.ttf"
    static let monofontpath = "/System/Library/Fonts/Core/SFUIMono.ttf"
    init() {}

    struct AppInfo {
        let executable: String
        let displayName: String
        let bundleName: String
        let dataFolder: String
        let bundleFolder: String
    }
    
    func run(completion: ((Bool) -> Void)? = nil) {
        guard !dsrunning, !lifecycleTeardownInFlight else {
            let why = dsrunning ? "exploit already running" : "lifecycle teardown in progress"
            print("[run] blocked: \(why)")
            fflush(stdout)
            dsstatus = dsrunning ? L("Exploit already running") : L("Lifecycle teardown in progress — tap Run again")
            completion?(false)
            return
        }
        // Revalidate the signed profile on every run.  This closes the
        // fail-closed gap where a stale profile-ready flag let run() start
        // ds_run() and hit PROFILE_INCOMPLETE on an unsupported build (#106).
        let profileOK = lara_profile_init(nil, nil)
        profileReady = profileOK
        guard profileOK else {
            let machine = String(cString: lara_profile_current_machine())
            let build = String(cString: lara_profile_current_build())
            dsattempted = true
            dsfailed = true
            dsstatus = LF("Unsupported device or iOS build (%@ / %@): no signed profile available.", machine, build)
            print("[run] blocked: no signed profile for \(machine)/\(build)")
            fflush(stdout)
            logmsg("(offs) no signed profile for \(machine)/\(build); exploit disabled gracefully. Supported: iOS 27.0–27.2.1.")
            completion?(false)
            return
        }
        dsrunning = true
        dsready = false
        dsfailed = false
        dsattempted = true
        dsprogress = 0.0
        dsstatus = L("Starting exploit")
        log = ""
        print("[run] starting exploit")
        fflush(stdout)
        
        ds_set_log_callback { messageCStr in
            guard let messageCStr else { return }
            let message = String(cString: messageCStr)
            if gAutorunMode {
                print("(ds) \(message)")
                fflush(stdout)
            }
            DispatchQueue.main.async {
                laramgr.shared.logmsg("(ds) \(message)")
            }
        }
        ds_set_progress_callback { progress in
            DispatchQueue.main.async {
                laramgr.shared.dsprogress = progress
            }
        }
        ds_set_status_callback { statusCStr in
            guard let statusCStr else { return }
            let status = String(cString: statusCStr)
            DispatchQueue.main.async {
                laramgr.shared.dsstatus = localizedStatus(status)
            }
        }
        
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let result = ds_run()
            
            DispatchQueue.main.async {
                guard let self else { return }
                self.dsrunning = false
                let success = result == 0 && ds_is_ready()
                if success {
                    self.dsready = true
                    self.dsfailed = false
                    self.hasOffsets = true
                    self.kernbase = ds_get_kernel_base()
                    self.kernslide = ds_get_kernel_slide()
                    self.logmsg("\n(ds) exploit success!")
                    self.logmsg(String(format: "(ds) kernel_base:  0x%llx", self.kernbase))
                    self.logmsg(String(format: "(ds) kernel_slide: 0x%llx\n", self.kernslide))
                    globallogger.log("(ds) exploit success!")
                    globallogger.log(String(format: "(ds) kernel_base:  0x%llx", self.kernbase))
                    globallogger.log(String(format: "(ds) kernel_slide: 0x%llx", self.kernslide))
                    globallogger.divider()
                    self.startUATLabIfNeeded()
                } else {
                    self.dsfailed = true
                    if self.dsstatus.isEmpty {
                        self.dsstatus = LF("Exploit failed (code %d)", result)
                    }
                    print("[run] exploit failed result=\(result) status=\(self.dsstatus)")
                    fflush(stdout)
                    self.logmsg("\nexploit failed.\n")
                    globallogger.log("exploit failed.")
                    globallogger.divider()
                }
                self.dsprogress = 1.0
                completion?(success)
                if let reason = self.pendingTeardownReason {
                    let pendingCompletion = self.pendingTeardownCompletion
                    let pendingReinit = self.pendingTeardownReinitAfter
                    let pendingWait = self.pendingTeardownWaitSeconds
                    self.pendingTeardownReason = nil
                    self.pendingTeardownCompletion = nil
                    self.pendingTeardownReinitAfter = true
                    self.pendingTeardownWaitSeconds = 3.0
                    self.performLifecycleTeardown(reason: reason, completion: pendingCompletion,
                                                  reinitAfter: pendingReinit,
                                                  waitSeconds: pendingWait)
                }
            }
        }
    }
    
    private func uatSysctl(_ name: String) -> String {
        var len = 0
        guard sysctlbyname(name, nil, &len, nil, 0) == 0, len > 0 else { return "?" }
        var buf = [CChar](repeating: 0, count: len + 1)
        guard sysctlbyname(name, &buf, &len, nil, 0) == 0 else { return "?" }
        return String(cString: buf)
    }

    private func startUATLabIfNeeded() {
        guard !uatLabDone else { return }
        uatLabDone = true
        let machine = uatSysctl("hw.machine")
        let build = uatSysctl("kern.osversion")
        guard machine == "iPhone17,4" && build == "24A437" else {
            logmsg("(lab) skipped on \(machine) / \(build)")
            return
        }
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            if !kaenabled { toggleka() }
            let startServer = {
                let rr = RootShell.shared.becomeRoot()
                let ok = HttpFS.shared.start()
                self.logmsg("(fs) http file server 127.0.0.1:8888 start=\(ok) ka=\(kaenabled) root=\(rr) uid=\(getuid()) \(RootShell.shared.lastRootError)")
            }
            if self.sbxready && self.vfsready {
                startServer()
            } else {
                self.vfsinit { _ in
                    self.sbxescape { _ in
                        startServer()
                    }
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + 10) {
                    startServer()
                }
            }
        }
    }

    func runUATLabNow() {
        guard dsready else { return }
        guard let docs = NSSearchPathForDirectoriesInDomains(.documentDirectory, .userDomainMask, true).first else { return }
        let slide = kernslide
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.runUATLab(docs: docs, slide: slide)
        }
    }

    private func runUATLab(docs: String, slide: UInt64) {
        let logAddr: UInt64 = 0xfffffff00b837778 &+ slide
        let modeAddr: UInt64 = 0xfffffff00b837770 &+ slide
        let hPtrAddr: UInt64 = 0xfffffff00b7942d0 &+ slide
        let reportPath = (docs as NSString).appendingPathComponent("uat-lab-report.txt")
        var rep = ""
        func emit(_ s: String) { rep += s + "\n" }

        let old = ds_kread8(logAddr)
        let mode = ds_kread64(modeAddr)
        ds_kwrite8(logAddr, old | 3)
        let nowByte = ds_kread8(logAddr)
        emit("UAT_LAB_V2 START \(Date())")
        emit(String(format: "SLIDE 0x%llx LOG_BYTE 0x%llx old=0x%02x new=0x%02x mode=0x%llx", slide, logAddr, UInt32(old), UInt32(nowByte), mode))

        let hp = ds_kread64(hPtrAddr)
        let hvalid = hp >= 0xffffffe000000000
        emit(String(format: "H_PTR_GLOBAL 0x%llx -> 0x%llx valid=%ld", hPtrAddr, hp, hvalid ? 1 : 0))

        func dumpH(_ tag: String) {
            guard hvalid else { return }
            let h0 = ds_kread64(hp)
            let h8 = ds_kread64(hp + 8)
            let h10 = ds_kread64(hp + 0x10)
            let c18 = ds_kread32(hp + 0x18)
            let c1c = ds_kread32(hp + 0x1c)
            let b638 = ds_kread8(hp + 0x638)
            let b639 = ds_kread8(hp + 0x639)
            let b63a = ds_kread8(hp + 0x63a)
            let b648 = ds_kread8(hp + 0x648)
            emit(String(format: "H_DUMP %@ magic0=0x%016llx magic8=0x%016llx dek10=0x%016llx ctx18=0x%08x f1c=0x%08x b638=0x%02x b639=0x%02x b63a=0x%02x b648=0x%02x", tag, h0, h8, h10, c18, c1c, UInt32(b638), UInt32(b639), UInt32(b63a), UInt32(b648)))
        }
        let pageLen = 0x4000
        let pageWords = pageLen / 8
        var pageStart = [UInt64](repeating: 0, count: pageWords)
        var pageEnd = [UInt64](repeating: 0, count: pageWords)
        func readPage(_ dst: inout [UInt64]) {
            guard hvalid else { return }
            for i in 0..<pageWords { dst[i] = ds_kread64(hp + UInt64(i * 8)) }
        }
        func fnvPage(_ words: [UInt64]) -> UInt64 {
            var h: UInt64 = 0xcbf29ce484222325
            for w in words {
                var x = w
                for _ in 0..<8 {
                    h = (h ^ (x & 0xff)) &* 0x100000001b3
                    x >>= 8
                }
            }
            return h
        }
        func nzList(_ words: [UInt64], _ limit: Int = 48) -> String {
            var n = 0
            var parts: [String] = []
            for (i, w) in words.enumerated() where w != 0 {
                n += 1
                if parts.count < limit { parts.append(String(format: "0x%llx=0x%016llx", i * 8, w)) }
            }
            return "nz=\(n) " + parts.joined(separator: " ")
        }

        dumpH("start")
        readPage(&pageStart)
        emit(String(format: "H_PAGE_START len=0x%x fnv=0x%016llx ", pageLen, fnvPage(pageStart)) + (hvalid ? nzList(pageStart) : "nz=invalid"))

        var lockTok: Int32 = 0
        var dispTok: Int32 = 0
        let lockReg = notify_register_check("com.apple.springboard.lockstate", &lockTok)
        let dispReg = notify_register_check("com.apple.iokit.hid.displayStatus", &dispTok)
        emit("LOCK_NOTIFY lockReg=\(lockReg) dispReg=\(dispReg)")
        func notifyState(_ tok: Int32, _ reg: UInt32) -> Int64 {
            guard reg == 0 else { return -1 }
            var s: UInt64 = 0
            if notify_get_state(tok, &s) != 0 { return -1 }
            return Int64(s)
        }

        let shared = UATLabSharedBox()
        let doneSem = DispatchSemaphore(value: 0)
        let t0 = Date()

        let nc = NotificationCenter.default
        let obsResign = nc.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: .main) { _ in
            shared.lock.lock()
            shared.fg = 0
            shared.lock.unlock()
        }
        let obsActive = nc.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { _ in
            shared.lock.lock()
            if shared.fg == 0 { shared.activeCount += 1 }
            shared.fg = 1
            shared.lock.unlock()
        }

        if hvalid {
            DispatchQueue.global(qos: .userInitiated).async {
                var lastSig = ""
                var lastEmit = Date.distantPast
                var lines: [String] = []
                var samples = 0
                var transitions = 0
                var scans = 0
                var lastSlotDigest: UInt64 = 0
                var haveSlotDigest = false
                while true {
                    shared.lock.lock()
                    let stop = shared.stop
                    let phase = shared.phase
                    let fg = shared.fg
                    shared.lock.unlock()
                    if stop { break }
                    let w0 = ds_kread64(hp)
                    let w8 = ds_kread64(hp + 8)
                    let w10 = ds_kread64(hp + 0x10)
                    let d18 = ds_kread32(hp + 0x18)
                    let d1c = ds_kread32(hp + 0x1c)
                    let w20 = ds_kread64(hp + 0x20)
                    let w28 = ds_kread64(hp + 0x28)
                    let w630 = ds_kread64(hp + 0x630)
                    let w638 = ds_kread64(hp + 0x638)
                    let d640 = ds_kread32(hp + 0x640)
                    let w648 = ds_kread64(hp + 0x648)
                    let s9 = ds_kread32(hp + 0x20 + 24 * 9)
                    let s10 = ds_kread32(hp + 0x20 + 24 * 10)
                    let s11 = ds_kread32(hp + 0x20 + 24 * 11)
                    let s64 = ds_kread32(hp + 0x20 + 24 * 64)
                    let lk = notifyState(lockTok, lockReg)
                    let dsp = notifyState(dispTok, dispReg)
                    let now = Date()
                    let sig = String(format: "%016llx|%016llx|%016llx|%08x|%08x|%016llx|%016llx|%016llx|%016llx|%08x|%016llx|%08x|%08x|%08x|%08x", w0, w8, w10, d18, d1c, w20, w28, w630, w638, d640, w648, s9, s10, s11, s64) + "|\(phase)|\(fg)|\(lk)|\(dsp)"
                    samples += 1
                    if sig != lastSig || now.timeIntervalSince(lastEmit) >= 0.5 {
                        let t = Int(now.timeIntervalSince(t0) * 1000.0)
                        lines.append(String(format: "H_SAMPLE t=%ldms ph=%@ fg=%ld lk=%ld ds=%ld w0=%016llx w8=%016llx dek10=%016llx ctx18=%08x f1c=%08x w20=%016llx w28=%016llx w630=%016llx w638=%016llx d640=%08x w648=%016llx s9=%08x s10=%08x s11=%08x s64=%08x", t, phase, fg, lk, dsp, w0, w8, w10, d18, d1c, w20, w28, w630, w638, d640, w648, s9, s10, s11, s64))
                        if sig != lastSig && !lastSig.isEmpty { transitions += 1 }
                        lastSig = sig
                        lastEmit = now
                    }
                    if samples % 48 == 0 {
                        var dig: UInt64 = 0xcbf29ce484222325
                        var nz = 0
                        var nzParts: [String] = []
                        for i in 0..<65 {
                            let st = ds_kread32(hp + 0x20 + UInt64(24 * i))
                            if st != 0 {
                                nz += 1
                                if nzParts.count < 8 { nzParts.append(String(format: "%ld=%08x", i, st)) }
                            }
                            dig = (dig ^ UInt64(st)) &* 0x100000001b3
                        }
                        scans += 1
                        if !haveSlotDigest || dig != lastSlotDigest || nz > 0 {
                            let t = Int(Date().timeIntervalSince(t0) * 1000.0)
                            lines.append(String(format: "H_SLOTSCAN t=%ldms ph=%@ digest=0x%016llx nz=%ld %@", t, phase, dig, nz, nzParts.joined(separator: " ")))
                        }
                        lastSlotDigest = dig
                        haveSlotDigest = true
                    }
                    usleep(8000)
                }
                shared.lock.lock()
                shared.lines = lines
                shared.samples = samples
                shared.transitions = transitions
                shared.scans = scans
                shared.lock.unlock()
                doneSem.signal()
            }
        }

        shared.lock.lock()
        shared.phase = "storm"
        shared.lock.unlock()
        let rc = UATRunTriggerHarness(docs)
        emit(String(format: "STORM_DONE rc=%d t=%ldms", rc, Int(Date().timeIntervalSince(t0) * 1000.0)))
        dumpH("after_storm")

        var kaStarted = false
        if !kaenabled {
            DispatchQueue.main.sync {
                if !kaenabled { toggleka() }
            }
            kaStarted = kaenabled
        }
        emit("KEEPALIVE kaenabled=\(kaenabled) started=\(kaStarted)")

        shared.lock.lock()
        shared.phase = "lock_wait"
        shared.activeCount = 0
        shared.fg = 1
        shared.lock.unlock()
        DispatchQueue.main.async { [weak self] in
            self?.dsstatus = "LAB: lock the phone now (~20-30 s), then unlock"
            self?.logmsg("(lab) KEEPALIVE \(kaenabled): lock the phone now (~20-30 s), then unlock and return to lara")
        }
        let tLockStart = Date()
        var leftForeground = false
        var returned = false
        while Date().timeIntervalSince(tLockStart) < 150 {
            shared.lock.lock()
            let fg = shared.fg
            let ac = shared.activeCount
            shared.lock.unlock()
            if fg == 0 { leftForeground = true }
            if ac > 0 && fg == 1 { returned = true; break }
            usleep(100_000)
        }
        emit(String(format: "LOCK_PHASE left=%d returned=%d elapsed=%.1fs", leftForeground ? 1 : 0, returned ? 1 : 0, Date().timeIntervalSince(tLockStart)))
        dumpH("after_lockphase")
        if returned { usleep(4_000_000) }

        shared.lock.lock()
        shared.phase = "end"
        shared.stop = true
        shared.lock.unlock()
        if hvalid { doneSem.wait() }
        nc.removeObserver(obsResign)
        nc.removeObserver(obsActive)

        readPage(&pageEnd)
        dumpH("end")
        emit(String(format: "H_PAGE_END len=0x%x fnv=0x%016llx ", pageLen, fnvPage(pageEnd)) + (hvalid ? nzList(pageEnd) : "nz=invalid"))
        if hvalid {
            var changed = 0
            var parts: [String] = []
            for i in 0..<pageWords where pageStart[i] != pageEnd[i] {
                changed += 1
                if parts.count < 48 { parts.append(String(format: "0x%llx:0x%016llx->0x%016llx", i * 8, pageStart[i], pageEnd[i])) }
            }
            emit("H_PAGE_DIFF changed=\(changed) " + parts.joined(separator: " "))
        }
        let finalByte = ds_kread8(logAddr)
        if old == 0 { ds_kwrite8(logAddr, old) }
        let restored = ds_kread8(logAddr)
        emit(String(format: "LOG_BYTE_END before=0x%02x restored=0x%02x", UInt32(finalByte), UInt32(restored)))
        if kaStarted {
            DispatchQueue.main.sync { if kaenabled { toggleka() } }
        }
        if lockReg == 0 { notify_cancel(lockTok) }
        if dispReg == 0 { notify_cancel(dispTok) }

        shared.lock.lock()
        let lines = shared.lines
        let samples = shared.samples
        let transitions = shared.transitions
        let scans = shared.scans
        shared.lock.unlock()
        emit(String(format: "TRIGGER_RC %d", rc))
        emit("SAMPLER samples=\(samples) transitions=\(transitions) scans=\(scans) lines=\(lines.count)")
        let full = rep + "H_SAMPLES_BEGIN\n" + lines.joined(separator: "\n") + "\nH_SAMPLES_END\n"
        try? full.write(toFile: reportPath, atomically: true, encoding: .utf8)
        let head = rep.components(separatedBy: "\n").filter { !$0.isEmpty }.prefix(12).joined(separator: " | ")
        DispatchQueue.main.async { [weak self] in
            self?.dsstatus = "LAB v2 done: uat-lab-report.txt"
            self?.logmsg("(lab) report written: Documents/uat-lab-report.txt (\(full.utf8.count) bytes)")
            self?.logmsg("(lab) " + head)
        }
    }

    func cancelRun() {
        guard dsrunning else { return }
        ds_request_cancel()
        dsstatus = L("Cancelling...")
        print("[run] cancel requested")
        fflush(stdout)
        logmsg("(ds) cancel requested")
    }

    func logmsg(_ message: String) {
        DispatchQueue.main.async {
            self.log += message + "\n"
            globallogger.log(message)
        }
    }
    
    func kread64(address: UInt64) -> UInt64 {
        guard dsready else { return 0 }
        return ds_kread64(address)
    }
    
    func kwrite64(address: UInt64, value: UInt64) {
        guard dsready else { return }
        ds_kwrite64(address, value)
    }
    
    func kread32(address: UInt64) -> UInt32 {
        guard dsready else { return 0 }
        return ds_kread32(address)
    }
    
    func kwrite32(address: UInt64, value: UInt32) {
        guard dsready else { return }
        ds_kwrite32(address, value)
    }
    
    func panic() {
        guard dsready else { return }
        // libkrw port: writing kernel_base would hit read-only/SPTM memory and panic.
        globallogger.log("panic disabled in data-only libkrw port (RO write not supported)")
    }

    func respring() {
        guard !showrespring, !respringInProgress else { return }
        if lifecycleTeardownInFlight {
            logmsg("(respring) waiting for lifecycle teardown to finish...")
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { [weak self] in
                self?.respring()
            }
            return
        }
        respringInProgress = true
        logmsg("(respring) preparing: tearing down RemoteCall and carrier first")
        // Never trigger the respring overlay until cleanupQueue has finished
        // destroying RemoteCall and the socket carrier.  If an exploit run is
        // active, teardown is deferred until the cancelled run exits, then the
        // completion below shows the overlay.  Do not auto-reinit after a
        // respring.
        teardownForLifecycle(reason: "respring", completion: { [weak self] in
            guard let self else { return }
            self.respringInProgress = false
            guard !self.lifecycleTeardownInFlight else { return }
            self.logmsg("(respring) teardown complete; triggering respring overlay")
            self.showrespring = true
            DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                guard let self else { return }
                if self.showrespring {
                    self.showrespring = false
                    self.logmsg("(respring) overlay cleared")
                }
            }
        }, reinitAfter: false, waitSeconds: 10.0)
    }

    // MARK: - App lifecycle teardown / foreground re-init

    func teardownForLifecycle(reason: String, completion: (() -> Void)? = nil,
                              reinitAfter: Bool = true, waitSeconds: Double = 3.0) {
        print("[lifecycle] teardownForLifecycle reason=\(reason) inFlight=\(lifecycleTeardownInFlight) dsrunning=\(dsrunning) dsready=\(dsready) rcready=\(rcready) reinit=\(reinitAfter)")
        fflush(stdout)
        if lifecycleTeardownInFlight {
            logmsg("lifecycle teardown already in flight (\(reason))")
            completion?()
            return
        }
        if dsrunning {
            pendingTeardownReason = reason
            pendingTeardownCompletion = completion
            pendingTeardownReinitAfter = reinitAfter
            pendingTeardownWaitSeconds = waitSeconds
            ds_request_cancel()
            logmsg("lifecycle teardown deferred until exploit init exits (\(reason))")
            return
        }
        performLifecycleTeardown(reason: reason, completion: completion,
                                 reinitAfter: reinitAfter, waitSeconds: waitSeconds)
    }

    private func performLifecycleTeardown(reason: String, completion: (() -> Void)? = nil,
                                          reinitAfter: Bool = true, waitSeconds: Double = 3.0) {
        guard !lifecycleTeardownInFlight else {
            completion?()
            return
        }
        lifecycleTeardownInFlight = true
        lifecycleGeneration &+= 1
        let hadDs = dsready || ds_is_ready()
        let hadRc = rcready || rcrunning || sbProc != nil || ytProc != nil
        if reinitAfter {
            if hadDs { wasDsReadyBeforeLifecycle = true }
            if hadRc { wasRcReadyBeforeLifecycle = true }
        } else {
            wasDsReadyBeforeLifecycle = false
            wasRcReadyBeforeLifecycle = false
        }
        let proc = sbProc
        let yt = ytProc
        sbProc = nil
        ytProc = nil
        rcready = false
        rcrunning = false
        rcLastError = nil
        dsready = false
        dsrunning = false
        dsattempted = false
        dsfailed = false
        vfsready = false
        vfsrunning = false
        sbxready = false
        sbxrunning = false
        logmsg("lifecycle teardown (\(reason)): hadDs=\(hadDs) hadRc=\(hadRc)")
        print("[lifecycle] perform teardown begin reason=\(reason) hadDs=\(hadDs) hadRc=\(hadRc) proc=\(proc != nil) yt=\(yt != nil)")
        fflush(stdout)
        let sem = DispatchSemaphore(value: 0)
        cleanupQueue.async {
            print("[lifecycle] cleanupQueue: destroy remote call begin")
            fflush(stdout)
            cy_clear_external_proc()
            proc?.destroy()
            print("[lifecycle] cleanupQueue: destroy remote call done; yt begin")
            fflush(stdout)
            yt?.destroy()
            print("[lifecycle] cleanupQueue: ds_fini begin")
            fflush(stdout)
            ds_fini()
            print("[lifecycle] cleanupQueue: ds_fini done")
            fflush(stdout)
            sem.signal()
        }
        let waitResult = sem.wait(timeout: .now() + waitSeconds)
        let done = (waitResult == .success)
        print("[lifecycle] perform teardown wait=\(done ? "done" : "TIMEOUT") reason=\(reason)")
        fflush(stdout)
        if !done {
            // Cleanup is still running on cleanupQueue; keep the teardown flag
            // set and do not trigger respring/reinit over live kernel state.
            self.logmsg("lifecycle teardown timed out (\(reason)); not reinitializing")
            cleanupQueue.async { [weak self] in
                DispatchQueue.main.async {
                    guard let self else { return }
                    self.lifecycleTeardownInFlight = false
                    self.logmsg("lifecycle teardown finished late (\(reason))")
                    completion?()
                    if reinitAfter && self.sceneIsActive {
                        self.maybeReinitAfterLifecycle()
                    }
                }
            }
            return
        }
        lifecycleTeardownInFlight = false
        self.logmsg("lifecycle teardown done (\(reason))")
        completion?()
        if reinitAfter && self.sceneIsActive {
            self.maybeReinitAfterLifecycle()
        }
    }

    func terminateForLifecycle() {
        lifecycleGeneration &+= 1
        ds_request_cancel()
        let proc = sbProc
        let yt = ytProc
        sbProc = nil
        ytProc = nil
        rcready = false
        rcrunning = false
        dsready = false
        dsrunning = false
        // Synchronous last-chance cleanup on terminate: restore carrier/socket
        // and drop any target exception port before the process exits.
        cy_clear_external_proc()
        proc?.destroy()
        yt?.destroy()
        ds_fini()
        lifecycleTeardownInFlight = false
    }

    // Backgrounding keeps the kernel exploit/KRW/socket carrier alive but tears
    // down the SpringBoard RemoteCall session and its status overlays.  Keeping
    // a synthetic SpringBoard worker alive while the app is suspended allowed
    // an app-switcher kill to leave SpringBoard with a dead exception port /
    // parked thread (immediate reboot, #94 v1.0.30 log).  Foreground only
    // reinitializes RemoteCall; ds_run() is never rerun.
    func suspendForBackground(completion: @escaping () -> Void) {
        if backgroundSuspendInFlight || lifecycleTeardownInFlight {
            completion()
            return
        }
        if appInBackground {
            completion()
            return
        }
        backgroundSuspendInFlight = true
        sceneIsActive = false
        appInBackground = true
        lifecycleGeneration &+= 1
        let hadRc = rcready || sbProc != nil || ytProc != nil
        wasRcReadyBeforeLifecycle = hadRc
        let proc = sbProc
        let yt = ytProc
        sbProc = nil
        ytProc = nil
        rcready = false
        rcrunning = false
        rcLastError = nil
        print("[lifecycle] suspendForBackground begin hadRc=\(hadRc) proc=\(proc != nil) yt=\(yt != nil)")
        fflush(stdout)
        logmsg("lifecycle background: suspending RemoteCall/carrier (hadRc=\(hadRc)); exploit context preserved")
        cleanupQueue.async { [weak self] in
            cy_stop_all_status_overlays()
            cy_quiesce_external_proc()
            cy_clear_external_proc()
            proc?.destroy()
            yt?.destroy()
            // Restore the kernel socket queue and close the carrier fds so an
            // app-switcher SIGKILL cannot tear down a socket pointing at our
            // user-page fake mbuf (#94).
            ds_suspend_carrier()
            print("[lifecycle] suspendForBackground cleanup done (carrier suspended)")
            fflush(stdout)
            DispatchQueue.main.async {
                guard let self else { return }
                self.backgroundSuspendInFlight = false
                completion()
                if self.sceneIsActive && self.dsready {
                    self.resumeAfterBackground()
                }
            }
        }
    }

    func resumeAfterBackground() {
        guard dsready else {
            maybeReinitAfterLifecycle()
            return
        }
        wasDsReadyBeforeLifecycle = false
        let carrierRc = ds_resume_carrier()
        print("[lifecycle] resumeAfterBackground carrier=\(carrierRc) hadRc=\(wasRcReadyBeforeLifecycle)")
        fflush(stdout)
        if wasRcReadyBeforeLifecycle {
            wasRcReadyBeforeLifecycle = false
            logmsg("lifecycle foreground: carrier resumed (\(carrierRc)); reinitializing RemoteCall only")
            rcinit(process: "SpringBoard", migbypass: false)
        } else {
            logmsg("lifecycle foreground: carrier resumed (\(carrierRc)); exploit context preserved")
        }
    }

    func handleSceneBecameActive() {
        print("[lifecycle] handleSceneBecameActive dsready=\(dsready) rcready=\(rcready) wasDs=\(wasDsReadyBeforeLifecycle) wasRc=\(wasRcReadyBeforeLifecycle) inFlight=\(lifecycleTeardownInFlight) suspend=\(backgroundSuspendInFlight)")
        fflush(stdout)
        sceneIsActive = true
        appInBackground = false
        cy_resume_external_proc()
        if showrespring {
            showrespring = false
            logmsg("(respring) overlay cleared on foreground")
        }
        if backgroundSuspendInFlight {
            logmsg("lifecycle foreground: suspend still in flight; will resume when cleanup completes")
            return
        }
        // Never rerun ds_run() on foreground: only reopen the socket carrier
        // and reinitialize RemoteCall if it was active before suspension.
        if dsready {
            if let proc = sbProc, rcready {
                let pid = proc.pid
                if pid > 0 && kill(pid, 0) != 0 && errno == ESRCH {
                    logmsg("lifecycle foreground: SpringBoard pid \(pid) gone; reinitializing RemoteCall")
                    rcready = false
                    sbProc = nil
                    cleanupQueue.async { [weak self] in
                        cy_clear_external_proc()
                        proc.destroy()
                        DispatchQueue.main.async {
                            guard let self, self.dsready, self.sceneIsActive else { return }
                            self.rcinit(process: "SpringBoard", migbypass: false)
                        }
                    }
                } else {
                    logmsg("lifecycle foreground: preserving exploit and RemoteCall")
                }
            } else {
                resumeAfterBackground()
            }
            return
        }
        maybeReinitAfterLifecycle()
    }

    func handleSceneResignedActive(reason: String) {
        sceneIsActive = false
        teardownForLifecycle(reason: reason)
    }

    func maybeReinitAfterLifecycle() {
        print("[lifecycle] maybeReinit active=\(sceneIsActive) inFlight=\(lifecycleTeardownInFlight) dsrunning=\(dsrunning) dsready=\(dsready) wasDs=\(wasDsReadyBeforeLifecycle) wasRc=\(wasRcReadyBeforeLifecycle)")
        fflush(stdout)
        guard sceneIsActive, !lifecycleTeardownInFlight, !dsrunning, !dsready else { return }
        guard wasDsReadyBeforeLifecycle else { return }
        wasDsReadyBeforeLifecycle = false
        let reinitRc = wasRcReadyBeforeLifecycle
        wasRcReadyBeforeLifecycle = false
        logmsg("lifecycle foreground reinit (rc=\(reinitRc))")
        run { [weak self] success in
            guard let self else { return }
            if success && reinitRc {
                self.rcinit(process: "SpringBoard", migbypass: false)
            }
        }
    }
    
    func vfsinit(completion: ((Bool) -> Void)? = nil) {
        guard dsready, hasOffsets, !vfsrunning else { return }
        vfs_setlogcallback(laramgr.vfslogcallback)
        vfs_setprogresscallback { progress in
            DispatchQueue.main.async {
                laramgr.shared.vfsprogress = progress
            }
        }
        vfsattempted = true
        vfsfailed = false
        vfsrunning = true
        vfsprogress = 0.0

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let r = vfs_init()
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.vfsready = (r == 0 && vfs_isready())
                if self.vfsready {
                    self.vfsfailed = false
                    self.logmsg("\nvfs ready!\n")
                } else {
                    self.vfsfailed = true
                    self.logmsg("\nvfs init failed.\n")
                }
                self.vfsrunning = false
                self.vfsprogress = 1.0
                completion?(self.vfsready)
            }
        }
    }

    func sbxescape(completion: ((Bool) -> Void)? = nil) {
        guard dsready, hasOffsets, !sbxrunning else { return }
        sbxattempted = true
        sbxfailed = false
        sbxrunning = true

        sbx_setlogcallback(laramgr.sbxlogcallback)

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let r = sbx_escape(ds_get_our_proc())
            DispatchQueue.main.async {
                guard let self else { return }
                self.sbxready = (r == 0)
                if self.sbxready {
                    self.sbxfailed = false
                    self.logmsg("\nsandbox escape ready!\n")
                } else {
                    self.sbxfailed = true
                    self.logmsg("\nsandbox escape failed.\n")
                }
                self.sbxrunning = false
                completion?(self.sbxready)
            }
        }
    }

    private static let sbxlogcallback: @convention(c) (UnsafePointer<CChar>?) -> Void = { msg in
        guard let msg = msg else { return }
        let s = String(cString: msg)
        DispatchQueue.main.async {
            laramgr.shared.logmsg("(sbx) " + s)
        }
    }
    
    private static let vfslogcallback: @convention(c) (UnsafePointer<CChar>?) -> Void = { msg in
        guard let msg = msg else { return }
        let s = String(cString: msg)
        DispatchQueue.main.async {
            laramgr.shared.vfsinitlog += "(vfs) " + s + "\n"
            laramgr.shared.logmsg("(vfs) " + s)
        }
    }
    
    func vfslistdir(path: String) -> [(name: String, isDir: Bool)]? {
        guard vfsready else {
            logmsg(" listdir: not ready (\(path))")
            return nil
        }
        var ptr: UnsafeMutablePointer<vfs_entry_t>?
        var count: Int32 = 0
        let r = vfs_listdir(path, &ptr, &count)
        guard r == 0, let entries = ptr else {
            logmsg(" listdir failed (\(path)) r=\(r)")
            return nil
        }
        defer { vfs_freelisting(entries) }
        
        var items: [(String, Bool)] = []
        for i in 0..<Int(count) {
            let e = entries[i]
            let name = withUnsafePointer(to: e.name) { p in
                p.withMemoryRebound(to: CChar.self, capacity: 256) { String(cString: $0) }
            }
            items.append((name, e.d_type == 4))
        }
        logmsg(" listdir \(path) -> \(items.count)")
        return items.sorted { $0.0.lowercased() < $1.0.lowercased() }
    }
    
    func vfsread(path: String, maxSize: Int = 512 * 1024) -> Data? {
        guard vfsready else { return nil }
        let fsz = vfs_filesize(path)
        if fsz <= 0 { return nil }
        let toRead = min(Int(fsz), maxSize)
        var buf = [UInt8](repeating: 0, count: toRead)
        let n = vfs_read(path, &buf, toRead, 0)
        if n <= 0 { return nil }
        return Data(buf.prefix(Int(n)))
    }
    
    func vfswrite(path: String, data: Data) -> Bool {
        guard vfsready else { return false }
        return data.withUnsafeBytes { ptr in
            let n = vfs_write(path, ptr.baseAddress, data.count, 0)
            return n > 0
        }
    }
    
    func vfssize(path: String) -> Int64 {
        guard vfsready else { return -1 }
        return vfs_filesize(path)
    }
    
    func vfsoverwritefromlocalpath(target: String, source: String) -> Bool {
        print("(vfs) target \(source) -> \(target)")
        
        guard vfsready else {
            print("(vfs) not ready")
            return false
        }
        
        guard FileManager.default.fileExists(atPath: source) else {
            print("(vfs) source file not found: \(source)")
            return false
        }
        
        let r = vfs_overwritefile(target, source)
        
        print("(vfs) vfs_overwritefile returned: \(r)")
        
        if r == 0 {
            print("(vfs) file overwritten")
        } else {
            print("(vfs) failed to overwrite file")
        }
        
        return r == 0
    }
    
    func vfsoverwritewithdata(target: String, data: Data) -> Bool {
        guard vfsready else { return false }
        let tmp = NSTemporaryDirectory() + "vfs_src_\(arc4random()).bin"
        do { try data.write(to: URL(fileURLWithPath: tmp)) } catch { return false }
        let ok = vfsoverwritefromlocalpath(target: target, source: tmp)
        try? FileManager.default.removeItem(atPath: tmp)
        return ok
    }
    
    private func sbxoverwrite(path: String, data: Data) -> (ok: Bool, message: String) {
        let immutableMessage = clearImmutableForOverwriteIfNeeded(path: path)
        let fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0o644)
        if fd == -1 {
            let prefix = immutableMessage.map { "\($0), " } ?? ""
            return (false, "\(prefix)sbx open failed: errno=\(errno) \(String(cString: strerror(errno)))")
        }
        defer { close(fd) }
        
        var total = 0
        let wroteAll = data.withUnsafeBytes { ptr -> Bool in
            guard let base = ptr.baseAddress else { return ptr.count == 0 }
            while total < ptr.count {
                let n = write(fd, base.advanced(by: total), ptr.count - total)
                if n <= 0 { return false }
                total += n
            }
            return true
        }
        
        if !wroteAll {
            return (false, "sbx write failed: errno=\(errno) \(String(cString: strerror(errno)))")
        }

        if ftruncate(fd, off_t(total)) != 0 {
            return (false, "sbx truncate failed: errno=\(errno) \(String(cString: strerror(errno)))")
        }
        
        return (true, "ok (\(total) bytes)")
    }
    
    @discardableResult
    func lara_overwritefile(target: String, source: String, fallback_vfs: Bool = true) -> (ok: Bool, message: String) {
        guard FileManager.default.fileExists(atPath: source) else {
            return (false, "source file not found: \(source)")
        }
        
        let result: (ok: Bool, message: String)
        if sbxready {
            do {
                let data = try Data(contentsOf: URL(fileURLWithPath: source))
                result = sbxoverwrite(path: target, data: data)
            } catch {
                result = (false, "sbx read source failed: \(error.localizedDescription)")
            }
        } else {
            result = (false, "sbx not ready")
        }
        
        if result.ok {
            return result
        }

        guard fallback_vfs else {
            return result
        }
        
        guard vfsready else {
            return (false, result.message + " | vfs not ready")
        }
        
        let ok = vfsoverwritefromlocalpath(target: target, source: source)
        return ok ? (true, "ok (vfs overwrite)") : (false, result.message + " | vfs overwrite failed")
    }
    
    @discardableResult
    func lara_overwritefile(target: String, data: Data, fallback_vfs: Bool = true) -> (ok: Bool, message: String) {
        let result = sbxready ? sbxoverwrite(path: target, data: data) : (false, "sbx not ready")
        if result.0 {
            return result
        }

        guard fallback_vfs else {
            return result
        }
        
        guard vfsready else {
            return (false, result.1 + ", vfs not ready")
        }
        
        let ok = vfsoverwritewithdata(target: target, data: data)
        return ok ? (true, "vfs overwrite ok") : (false, result.1 + ", vfs overwrite failed")
    }
    
    func vfszeropage(at path: String, dumb: Bool) -> Bool {
        if dumb {
            guard vfsready else {
                self.logmsg("(vfs) zerofile failed (vfs not ready)")
                return false
            }
    
            let ok = path.withCString { vfs_zerofile($0) } == 0

            if !ok {
                self.logmsg("(vfs) zerofile failed")
                return false
            }
            
            self.logmsg("(vfs) zeroed \(path)")
            return true
        } else {
            let result = path.withCString { cpath in
                vfs_zeropage(cpath, 0)
            }

            if result != 0 {
                self.logmsg("(vfs) zeropage failed")
                return false
            }
    
            self.logmsg("(vfs) zeroed first page of \(path)")
            return true
        }
    }
    
    func sbxgettoken(pid: Int32) -> UInt64? {
        let addr = sbx_gettoken(pid)

        guard addr != 0 else {
            return nil
        }

        return addr
    }

    func sbxgettokenstring(pid: Int32) -> String? {
        guard let cstr = sbx_copytoken(pid) else {
            return nil
        }
        defer { sbx_freestr(cstr) }
        return String(cString: cstr)
    }

    func sbxissuetoken(extClass: String, path: String) -> String? {
        guard let cstr = sbx_issue_token(extClass, path) else {
            return nil
        }
        defer { sbx_freestr(cstr) }
        return String(cString: cstr)
    }
    
    func sbxelevate() {
        DispatchQueue.main.async {
            sbx_elevate();
        }
    }
    
    func isapfs(_ path: String) -> Bool {
        var s = statfs()
        guard path.withCString({ statfs($0, &s) }) == 0 else {
            return false
        }
        
        let fstypename = s.f_fstypename
        return withUnsafePointer(to: fstypename) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: MemoryLayout.size(ofValue: fstypename)) {
                String(cString: $0) == "apfs"
            }
        }
    }

    // inspired by nugget from leminlimez
    func PPHelper() -> Bool {
        do {
            let fm = FileManager.default
            let dataFolder = "/private/var/mobile/Containers/Data/Application"
            let bundleFolder = "/private/var/containers/Bundle/Application"
            var bundleIDs = ["com.apple.PosterBoard"]
            if UIDevice.current.userInterfaceIdiom == .phone {
                bundleIDs.append("com.apple.CarPlayWallpaper")
            }
            guard let appList = getAppList() else { return false}
            var hashes: [String:String] = [:]
            for bundleID in bundleIDs {
                if let appInfo = appList[bundleID] {
                    hashes[bundleID] = appInfo.dataFolder
                } else {
                    // this shouldn't happen
                    logmsg("Could not find app with bundle ID \(bundleID).")
                    return false
                }
            }
            var PPbundleID = "com.leemin.Pocket-Poster"
            for (bundleID, info) in appList {
                if info.executable == "Pocket Poster" {
                    PPbundleID = bundleID
                    break
                } else if info.executable == "LiveContainer" {
                    PPbundleID = bundleID
                }
            }
            if let PPHash = appList[PPbundleID]?.dataFolder {
                for bundleID in hashes.keys {
                    let fileName = "Nugget" + bundleID.replacingOccurrences(of: "com.apple.", with: "") + "Hash"
                    let content = hashes[bundleID]!
                    let filePath = dataFolder + "/" + PPHash + "/Documents/" + fileName
                    try content.write(to: URL(fileURLWithPath: filePath), atomically: true, encoding: .utf8)
                    logmsg("Wrote hash \(content) to \(filePath)")
                }
                return true
            } else {
                logmsg("Please install Pocket Poster before using Pocket Poster Helper. If you do have Pocket Poster installed, make sure you did not modify the bundle ID. If you installed Pocket Poster inside of LiveContainer, make sure you also did not modify the bundle ID of LiveContainer.")
                return false
            }
        } catch {
            logmsg("Error with Pocket Poster Helper: \(error.localizedDescription)")
            return false
        }
    }

    func getAppList() -> [String:AppInfo]? {
        let fm = FileManager.default
        let dataFolder = "/private/var/mobile/Containers/Data/Application"
        let bundleFolder = "/private/var/containers/Bundle/Application"
        var appList: [String:AppInfo] = [:]
        do {
            let appData = try fm.contentsOfDirectory(atPath: dataFolder)
            for app in appData {
                if let plist = NSDictionary(contentsOf: URL(fileURLWithPath: dataFolder + "/" + app + "/.com.apple.mobile_container_manager.metadata.plist")),
                    let bundleID = plist["MCMMetadataIdentifier"] as? String {
                    appList[bundleID] = AppInfo(executable: "", displayName: "", bundleName: "", dataFolder: app, bundleFolder: "")
                }
            }

            let appBundles = try fm.contentsOfDirectory(atPath: bundleFolder)
            for app in appBundles {
                let appPath = bundleFolder + "/" + app
                let contents = try fm.contentsOfDirectory(atPath: appPath)
                for item in contents {
                    if item.hasSuffix(".app") {
                        if let plist = NSDictionary(contentsOf: URL(fileURLWithPath: appPath + "/" + item + "/Info.plist")),
                            let bundleID = plist["CFBundleIdentifier"] as? String {
                            let executable = plist["CFBundleExecutable"] as? String ?? ""
                            let displayName = plist["CFBundleDisplayName"] as? String ?? ""
                            let bundleName = plist["CFBundleName"] as? String ?? ""
                            let dataFolderID = appList[bundleID]?.dataFolder ?? ""
                            let appInfo = AppInfo(executable: executable, displayName: displayName, bundleName: bundleName, dataFolder: dataFolderID, bundleFolder: app)
                            appList[bundleID] = appInfo
                        }
                        break
                    }
                }

            }
        } catch {
            logmsg("Error getting app list: \(error.localizedDescription)")
            return nil
        }
        return appList
    }
    
    func setplistvalue(path: String, key: (key: String, value: Any?), force: Bool = false) -> (ok: Bool, message: String) {
        do {
            let fm = FileManager.default
            var dict = NSMutableDictionary()
            if !fm.fileExists(atPath: path) {
                if !force { return (false, "file at \(path) does not exist or couldn't be found") }
            } else {
                dict = try loadMutablePropertyListDictionary(from: URL(fileURLWithPath: path))
            }
            if let value = key.value {
                dict[key.key] = value
            } else {
                dict.removeObject(forKey: key.key)
            }
            let data = try PropertyListSerialization.data(
                fromPropertyList: dict,
                format: .binary,
                options: 0
            )
            let result = self.lara_overwritefile(
                target: path,
                data: data
            )
            if result.ok {
                return (true, "overwrote plist at path \(path)")
            } else {
                return(false, "overwrite failed: \(result.message)")
            }
        } catch {
            return (false, "an error occurred: \(error)")
        }
    }

    func getplistvalue(path: String, key: String) -> (ok: Bool, message: String, value: Any?) {
        do {
            let fm = FileManager.default
            if fm.fileExists(atPath: path) {
                let dict = try loadMutablePropertyListDictionary(from: URL(fileURLWithPath: path))
                if let value = dict[key] {
                    return (true, "success", value)
                } else {
                    return (false, "key \(key) not found", nil)
                }
            } else {
                return (false, "file at \(path) does not exist or couldn't be found", nil)
            }
        } catch {
            return (false, "an error occurred: \(error)", nil)
        }
    }

    @discardableResult
    func apfsown(path: String, uid: UInt32, gid: UInt32) -> Bool {
        if !isapfs(path) {
            print("\(path) is apfs!")
        }
        
        let result = path.withCString { cPath in
            apfs_own(cPath, uid_t(uid), gid_t(gid))
        }
        
        if result != 0 {
            print("failed to chown \(path)")
            return false
        }
        
        print("changed owner of \(path) to \(uid):\(gid)!")
        return true
    }
    
    #if !DISABLE_REMOTECALL
    func rcinit(process: String, migbypass: Bool = false, completion: ((Bool) -> Void)? = nil) {
        guard dsready, !rcready, !lifecycleTeardownInFlight, !rcrunning else {
            completion?(false)
            return
        }
        
        rcrunning = true
        rcLastError = nil
        let generation = lifecycleGeneration
        logmsg("initializing remote call on \(process)...")
        
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let proc = RemoteCall(process: process, useMigFilterBypass: migbypass)
            DispatchQueue.main.async {
                guard let self = self else { return }
                if self.lifecycleGeneration != generation || self.lifecycleTeardownInFlight {
                    self.logmsg("remote call init finished after lifecycle teardown; discarding")
                    self.rcrunning = false
                    if let proc {
                        self.cleanupQueue.async {
                            cy_clear_external_proc()
                            proc.destroy()
                        }
                    }
                    completion?(false)
                    return
                }
                self.sbProc = proc
                let success = proc != nil
                if success {
                    self.logmsg("remote call initialized on \(process)")
                    self.rcLastError = nil
                    self.rcrunning = false
                    self.rcready = true
                } else {
                    self.logmsg("remote call init failed on \(process)")
                    let error = RemoteCall.lastInitError()
                    self.rcLastError = error
                    if let error, !error.isEmpty {
                        self.logmsg("remote call init failed on \(process): \(error)")
                    } else {
                        self.logmsg("remote call init failed on \(process)")
                    }
                    self.rcrunning = false
                }
                completion?(success)
            }
        }
    }
    
    func rcinitDaemon(serviceName: String, framework: String? = nil, process: String, migbypass: Bool = false, completion: ((RemoteCall?) -> Void)? = nil) {
        guard dsready, let sbProc else {
            completion?(nil)
            return
        }
        
        rcrunning = true
        logmsg("initializing remote call on \(process)...")
        
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            if process.withCString({ proc_find_by_name($0) == 0 }) {
                wake_up_daemon(sbProc, serviceName, framework)
                sleep(1) // give the daemon some time to start up
            }
            
            let proc = RemoteCall(process: process, useMigFilterBypass: migbypass)
            completion?(proc)
            
            DispatchQueue.main.async {
                guard let self = self else { return }
                let success = proc != nil
                if success {
                    self.logmsg("remote call initialized on \(process)")
                    self.rcrunning = false
                } else {
                    let error = RemoteCall.lastInitError()
                    if let error, !error.isEmpty {
                        self.logmsg("remote call init failed on \(process): \(error)")
                    } else {
                        self.logmsg("remote call init failed on \(process)")
                    }
                    self.rcrunning = false
                }
            }
        }
    }
    
    func rcdestroy(completion: (() -> Void)? = nil) {
        guard rcready || sbProc != nil || ytProc != nil else {
            completion?()
            return
        }
        logmsg("destroying remote call session...")
        rcready = false
        let proc = sbProc
        let yt = ytProc
        sbProc = nil
        ytProc = nil
        cleanupQueue.async { [weak self] in
            cy_clear_external_proc()
            proc?.destroy()
            yt?.destroy()
            DispatchQueue.main.async {
                self?.logmsg("remote call session destroyed")
                completion?()
            }
        }
    }

    func stashKRWToLaunchd(completion: ((Bool) -> Void)? = nil) {
        guard dsready, !rcrunning else {
            completion?(false)
            return
        }
        // libkrw port: requires RemoteCall to launchd (disabled).
        rcLastError = L("stash KRW disabled in data-only libkrw port (RemoteCall unsupported)")
        logmsg("(libkrw) stash KRW disabled (RemoteCall unsupported)")
        completion?(false)
    }

    //  params:
    //  - name: function to call
    //  - args: up to 8 args in registers (x0-x7) and extra args passed to stack pointer
    //  - timeout: timeout in ms
    //  ret: return value from rc
    func rccall(name: String, args: [UInt64] = [], timeout: Int32 = 100) -> UInt64 {
        guard rcready else { return 0 }
        let RTLD_DEFAULT = UnsafeMutableRawPointer(bitPattern: -2)
        let ptr = dlsym(RTLD_DEFAULT, name)
        var argsCopy = args
        return name.withCString { (cName: UnsafePointer<CChar>) -> UInt64 in
            UInt64(argsCopy.withUnsafeMutableBufferPointer { buffer in
                sbProc?.doStable(
                    withTimeout: timeout,
                    functionName: UnsafeMutablePointer(mutating: cName),
                    functionPointer: ptr,
                    args: buffer.baseAddress,
                    argCount: UInt(args.count)
                ) ?? 0
            })
        }
    }
    #endif
}

final class UATLabSharedBox {
    let lock = NSLock()
    var stop = false
    var phase = "prep"
    var fg = 1
    var activeCount = 0
    var lines: [String] = []
    var samples = 0
    var transitions = 0
    var scans = 0
}
