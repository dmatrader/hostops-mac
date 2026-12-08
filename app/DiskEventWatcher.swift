import Foundation
import DiskArbitration
import AppKit

// Passive observations only. Approval callback always returns nil (allow).
let target = CommandLine.arguments[1].uppercased()
var known = Set<String>()
func emit(_ kind: String, _ disk: DADisk? = nil) {
    var row: [String: Any] = ["kind": kind, "at": ISO8601DateFormatter().string(from: Date())]
    if let disk = disk {
        let bsd = DADiskGetBSDName(disk).map { String(cString: $0) } ?? ""
        let desc = DADiskCopyDescription(disk) as? [String: Any] ?? [:]
        var uuid = ""
        if let value = desc[kDADiskDescriptionVolumeUUIDKey as String] {
            let ref = value as CFTypeRef
            if CFGetTypeID(ref) == CFUUIDGetTypeID() {
                uuid = CFUUIDCreateString(nil, (ref as! CFUUID)) as String
            }
        }
        guard uuid.uppercased() == target || (uuid.isEmpty && known.contains(bsd)) else { return }
        known.insert(bsd)
        row["bsd"] = bsd
        row["uuid"] = target
        row["mounted"] = desc[kDADiskDescriptionVolumePathKey as String] != nil
        if kind == "disappeared" { known.remove(bsd) }
    }
    if let data = try? JSONSerialization.data(withJSONObject: row), let str = String(data: data, encoding: .utf8) {
        print(str)
        fflush(stdout)
    }
}
let session = DASessionCreate(nil)!
DARegisterDiskAppearedCallback(session, nil, { d, _ in emit("appeared", d) }, nil)
DARegisterDiskDisappearedCallback(session, nil, { d, _ in emit("disappeared", d) }, nil)
let mountKeys = [kDADiskDescriptionVolumePathKey] as CFArray
DARegisterDiskDescriptionChangedCallback(session, nil, mountKeys, { d, _, _ in emit("description_changed", d) }, nil)
DARegisterDiskUnmountApprovalCallback(session, nil, { d, _ in emit("unmount_requested", d); return nil }, nil)
DASessionScheduleWithRunLoop(session, CFRunLoopGetMain(), CFRunLoopMode.defaultMode.rawValue)
let nc = NSWorkspace.shared.notificationCenter
let sleepObserver = nc.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { _ in emit("sleep") }
let wakeObserver = nc.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { _ in emit("wake") }
emit("watcher_ready")
let parentPID = getppid()
let parentTimer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { _ in
    if getppid() != parentPID || getppid() == 1 { exit(0) }
}
RunLoop.main.run()
