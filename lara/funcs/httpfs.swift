import Foundation
import Darwin

final class HttpFS {
    static let shared = HttpFS()

    private let lock = NSLock()
    private var started = false
    private var listenFd: Int32 = -1

    private struct Entry {
        let name: String
        let isDir: Bool
        let isLink: Bool
        let size: Int64
        let mode: UInt16
    }

    private struct Request {
        let method: String
        let route: String
        let params: [String: String]
        let headers: [String: String]
        let prefix: Data
        let fd: Int32
    }

    func start(port p: UInt16 = 8888) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if started { return true }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = p.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let br = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard br == 0 else { close(fd); return false }
        guard listen(fd, 32) == 0 else { close(fd); return false }
        listenFd = fd
        started = true
        Thread.detachNewThread { [weak self] in self?.acceptLoop() }
        return true
    }

    private func acceptLoop() {
        while true {
            var caddr = sockaddr()
            var clen = socklen_t(MemoryLayout<sockaddr>.size)
            let cfd = accept(listenFd, &caddr, &clen)
            if cfd < 0 {
                if errno == EINTR { continue }
                usleep(50_000)
                continue
            }
            var one: Int32 = 1
            setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            var tv = timeval(tv_sec: 30, tv_usec: 0)
            setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            Thread.detachNewThread { [weak self] in
                self?.handle(cfd)
                close(cfd)
            }
        }
    }

    private func readRequest(_ fd: Int32) -> Request? {
        var buf = Data()
        let term = Data([13, 10, 13, 10])
        var headerEnd: Range<Data.Index>?
        var tmp = [UInt8](repeating: 0, count: 8192)
        while buf.count < 65536 {
            let n = read(fd, &tmp, tmp.count)
            if n <= 0 { break }
            buf.append(tmp, count: n)
            if let r = buf.range(of: term) { headerEnd = r; break }
        }
        guard let hr = headerEnd else { return nil }
        let headData = buf.subdata(in: buf.startIndex..<hr.lowerBound)
        let leftover = buf.subdata(in: hr.upperBound..<buf.endIndex)
        let headStr = String(decoding: headData, as: UTF8.self)
        let lines = headStr.components(separatedBy: "\r\n")
        guard let first = lines.first else { return nil }
        let parts = first.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true).map(String.init)
        guard parts.count >= 2 else { return nil }
        let method = parts[0].uppercased()
        let target = parts[1]
        var headers: [String: String] = [:]
        for l in lines.dropFirst() {
            if let c = l.firstIndex(of: ":") {
                let k = l[..<c].trimmingCharacters(in: .whitespaces).lowercased()
                let v = l[l.index(after: c)...].trimmingCharacters(in: .whitespaces)
                headers[k] = v
            }
        }
        var route = target
        var query = ""
        if let qi = target.firstIndex(of: "?") {
            route = String(target[..<qi])
            query = String(target[target.index(after: qi)...])
        }
        var params: [String: String] = [:]
        for kv in query.split(separator: "&") {
            let p = kv.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            let k = (p.first ?? "").removingPercentEncoding ?? ""
            let v = p.count > 1 ? (p[1].removingPercentEncoding ?? "") : ""
            if !k.isEmpty { params[k] = v }
        }
        return Request(method: method, route: route, params: params, headers: headers, prefix: leftover, fd: fd)
    }

    private func readBody(_ req: Request, maxBytes: Int) -> Data? {
        let cl = Int(req.headers["content-length"] ?? "0") ?? 0
        if cl < 0 || cl > maxBytes { return nil }
        var data = Data(req.prefix.prefix(cl))
        if data.count >= cl { return data }
        var tmp = [UInt8](repeating: 0, count: 65536)
        while data.count < cl {
            let want = min(tmp.count, cl - data.count)
            let n = read(req.fd, &tmp, want)
            if n < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if n == 0 { break }
            data.append(tmp, count: n)
        }
        return data.count == cl ? data : nil
    }

    private func handle(_ fd: Int32) {
        guard let req = readRequest(fd) else {
            sendSimple(fd, status: "400 Bad Request", body: "bad request")
            return
        }
        let method = req.method
        guard method == "GET" || method == "HEAD" || method == "POST" || method == "PUT" else {
            sendSimple(fd, status: "405 Method Not Allowed", body: "allowed: GET/HEAD/POST/PUT")
            return
        }
        let headOnly = method == "HEAD"
        let params = req.params

        switch req.route {
        case "/", "/ls":
            sendListing(fd, path: normalizePath(params["p"] ?? "/"), headOnly: headOnly)
        case "/api/ls":
            sendJSONListing(fd, path: normalizePath(params["p"] ?? "/"), headOnly: headOnly)
        case "/api/stat":
            sendStat(fd, path: normalizePath(params["p"] ?? "/"), headOnly: headOnly)
        case "/api/health":
            let body = "{\"ok\":true,\"pid\":\(getpid()),\"uid\":\(getuid()),\"port\":8888,\"time\":\(Int(Date().timeIntervalSince1970))}"
            send(fd, status: "200 OK", contentType: "application/json", body: Data(body.utf8), headOnly: headOnly)
        case "/dl", "/raw":
            sendFile(fd, path: normalizePath(params["p"] ?? "/"), headOnly: headOnly)
        case "/lab/start":
            DispatchQueue.main.async { laramgr.shared.runUATLabNow() }
            sendJSON(fd, ["ok": true, "note": "UAT lab v2 started; watch Documents/uat-lab-report.txt"], headOnly: headOnly)
        case "/term":
            send(fd, status: "200 OK", contentType: "text/html; charset=utf-8", body: Data(termHTML().utf8), headOnly: headOnly)

        case "/whoami", "/api/cred":
            sendJSON(fd, RootShell.shared.rootDiag(), headOnly: headOnly)
        case "/root":
            if params["apply"] == "1" {
                let on = (params["on"] ?? "1") != "0"
                if on { _ = RootShell.shared.becomeRoot() } else { _ = RootShell.shared.unroot() }
            }
            sendJSON(fd, RootShell.shared.rootDiag(), headOnly: headOnly)
        case "/sysinfo":
            var uts = utsname()
            uname(&uts)
            var info: [String: Any] = [
                "sysname": tupleString(uts.sysname),
                "nodename": tupleString(uts.nodename),
                "release": tupleString(uts.release),
                "version": tupleString(uts.version),
                "machine": tupleString(uts.machine),
                "uptime": Int(ProcessInfo.processInfo.systemUptime),
                "pid": Int(getpid()),
                "uid": Int(getuid()),
            ]
            info["cred"] = RootShell.shared.credInfo()
            sendJSON(fd, info, headOnly: headOnly)

        case "/sh":
            let rootFlag = (params["root"] ?? "1") != "0"
            var cmd = params["c"] ?? ""
            if cmd.isEmpty && (method == "POST" || method == "PUT") {
                cmd = String(decoding: readBody(req, maxBytes: 1 << 20) ?? Data(), as: UTF8.self)
            }
            if cmd.isEmpty {
                sendJSON(fd, ["ok": false, "error": "missing cmd (use c=... or POST body)"], headOnly: headOnly)
                return
            }
            let t = max(1.0, min(600.0, Double(params["t"] ?? "30") ?? 30.0))
            let cwd = params["d"] ?? "/"
            let res = RootShell.shared.runStateless(cmd, timeout: t, cwd: cwd, root: rootFlag)
            if params["raw"] == "1" {
                let ok = (res["ok"] as? Bool) ?? false
                let txt = (res["out"] as? String) ?? (res["error"] as? String) ?? ""
                send(fd, status: ok ? "200 OK" : "500 Internal Server Error", contentType: "text/plain; charset=utf-8", body: Data(txt.utf8), headOnly: headOnly)
            } else {
                sendJSON(fd, res, headOnly: headOnly)
            }
        case "/sh/new":
            let cwd = params["d"] ?? "/"
            sendJSON(fd, RootShell.shared.newSession(cwd: cwd), headOnly: headOnly)
        case "/sh/run":
            let sid = params["sid"] ?? ""
            var cmd = params["c"] ?? ""
            if cmd.isEmpty && (method == "POST" || method == "PUT") {
                cmd = String(decoding: readBody(req, maxBytes: 1 << 20) ?? Data(), as: UTF8.self)
            }
            guard !sid.isEmpty, !cmd.isEmpty else {
                sendJSON(fd, ["ok": false, "error": "need sid and cmd"], headOnly: headOnly)
                return
            }
            let t = max(1.0, min(600.0, Double(params["t"] ?? "30") ?? 30.0))
            sendJSON(fd, RootShell.shared.sessionRun(sid: sid, cmd: cmd, timeout: t), headOnly: headOnly)
        case "/sh/close":
            sendJSON(fd, RootShell.shared.closeSession(sid: params["sid"] ?? ""), headOnly: headOnly)
        case "/sh/sessions":
            sendJSON(fd, ["ok": true, "sessions": RootShell.shared.listSessions()], headOnly: headOnly)
        case "/rev":
            let host = params["h"] ?? ""
            let port = UInt16(params["p"] ?? "") ?? 0
            guard !host.isEmpty, port > 0 else {
                sendJSON(fd, ["ok": false, "error": "need h=host&p=port"], headOnly: headOnly)
                return
            }
            sendJSON(fd, RootShell.shared.reverseShell(host: host, port: port), headOnly: headOnly)

        case "/put":
            guard method == "POST" || method == "PUT" else {
                sendSimple(fd, status: "405 Method Not Allowed", body: "use POST or PUT with raw body")
                return
            }
            let p = normalizePath(params["p"] ?? "")
            guard p != "/" else {
                sendJSON(fd, ["ok": false, "error": "need file path p=..."], headOnly: false)
                return
            }
            guard let body = readBody(req, maxBytes: 512 << 20) else {
                sendJSON(fd, ["ok": false, "error": "body missing/too large/bad content-length"], headOnly: false)
                return
            }
            let mode = parseMode(params["m"] ?? "644")
            if (params["root"] ?? "1") != "0" && getuid() != 0 { _ = RootShell.shared.becomeRoot() }
            let res = putFile(p, body, mode: mode, makeDirs: params["mkdir"] == "1")
            sendJSON(fd, res, headOnly: false)
        case "/mkdir":
            let p = normalizePath(params["p"] ?? "")
            let mode = parseMode(params["m"] ?? "755")
            guard p != "/" else {
                sendJSON(fd, ["ok": true, "path": "/"], headOnly: headOnly)
                return
            }
            if (params["root"] ?? "1") != "0" && getuid() != 0 { _ = RootShell.shared.becomeRoot() }
            var st = stat()
            if mkdirP(p, mode: mode) == 0 || (stat(p, &st) == 0 && (st.st_mode & S_IFMT) == S_IFDIR) {
                sendJSON(fd, ["ok": true, "path": p, "mode": String(mode, radix: 8)], headOnly: headOnly)
            } else {
                sendJSON(fd, ["ok": false, "path": p, "error": String(cString: strerror(errno)), "errno": Int(errno)], headOnly: headOnly)
            }
        case "/rm":
            let p = normalizePath(params["p"] ?? "")
            guard p != "/" else {
                sendJSON(fd, ["ok": false, "error": "refusing to remove /"], headOnly: headOnly)
                return
            }
            if (params["root"] ?? "1") != "0" && getuid() != 0 { _ = RootShell.shared.becomeRoot() }
            let recursive = params["r"] == "1"
            var st = stat()
            guard lstat(p, &st) == 0 else {
                sendJSON(fd, ["ok": false, "path": p, "error": String(cString: strerror(errno)), "errno": Int(errno)], headOnly: headOnly)
                return
            }
            let isDir = (st.st_mode & S_IFMT) == S_IFDIR
            var err: Int32 = 0
            if isDir {
                if recursive {
                    err = removeTree(p)
                } else if rmdir(p) != 0 {
                    err = errno
                }
            } else if unlink(p) != 0 {
                err = errno
            }
            if err == 0 {
                sendJSON(fd, ["ok": true, "path": p, "removed": recursive && isDir ? "tree" : (isDir ? "dir" : "file")], headOnly: headOnly)
            } else {
                sendJSON(fd, ["ok": false, "path": p, "error": String(cString: strerror(err)), "errno": Int(err)], headOnly: headOnly)
            }
        default:
            sendSimple(fd, status: "404 Not Found", body: "not found (try /ls, /term, /dl, /put, /rm, /sh, /whoami)")
        }
    }

    private func tupleString<T>(_ value: T) -> String {
        var v = value
        return withUnsafePointer(to: &v) { p in
            p.withMemoryRebound(to: CChar.self, capacity: MemoryLayout<T>.size) { String(cString: $0) }
        }
    }

    private func parseMode(_ s: String) -> mode_t {
        if let v = UInt32(s, radix: 8) { return mode_t(v & 0o7777) }
        return 0o644
    }

    private func normalizePath(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { return "/" }
        if !s.hasPrefix("/") { s = "/" + s }
        while s.contains("//") { s = s.replacingOccurrences(of: "//", with: "/") }
        var out: [String] = []
        for c in s.split(separator: "/").map(String.init) {
            if c == "." { continue }
            if c == ".." {
                if !out.isEmpty { out.removeLast() }
                continue
            }
            out.append(c)
        }
        return "/" + out.joined(separator: "/")
    }

    private func join(_ dir: String, _ name: String) -> String {
        return dir == "/" ? "/" + name : dir + "/" + name
    }

    private func parentOf(_ path: String) -> String {
        let p = (path as NSString).deletingLastPathComponent
        return p.isEmpty ? "/" : p
    }

    private func mkdirP(_ path: String, mode: mode_t) -> Int32 {
        var st = stat()
        if stat(path, &st) == 0 { return (st.st_mode & S_IFMT) == S_IFDIR ? 0 : -1 }
        let parent = parentOf(path)
        if parent != path && parent != "/" {
            let r = mkdirP(parent, mode: mode)
            if r != 0 && errno != EEXIST { return r }
        }
        if mkdir(path, mode) != 0 && errno != EEXIST { return -1 }
        return 0
    }

    private func removeTree(_ p: String) -> Int32 {
        var st = stat()
        guard lstat(p, &st) == 0 else { return errno }
        if (st.st_mode & S_IFMT) == S_IFDIR {
            if let d = opendir(p) {
                var names: [String] = []
                while let dent = readdir(d) {
                    var name = ""
                    withUnsafePointer(to: &dent.pointee.d_name) { ptr in
                        ptr.withMemoryRebound(to: CChar.self, capacity: 1024) { c in
                            name = String(cString: c)
                        }
                    }
                    if name.isEmpty || name == "." || name == ".." { continue }
                    names.append(name)
                }
                closedir(d)
                for n in names {
                    let r = removeTree(join(p, n))
                    if r != 0 { return r }
                }
            }
            return rmdir(p) == 0 ? 0 : errno
        }
        return unlink(p) == 0 ? 0 : errno
    }

    private func putFile(_ path: String, _ body: Data, mode: mode_t, makeDirs: Bool) -> [String: Any] {
        if makeDirs {
            let parent = parentOf(path)
            if parent != "/" {
                let r = mkdirP(parent, mode: 0o755)
                if r != 0 {
                    return ["ok": false, "path": path, "error": String(cString: strerror(errno)), "errno": Int(errno)]
                }
            }
        }
        let fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode)
        guard fd >= 0 else {
            return ["ok": false, "path": path, "error": String(cString: strerror(errno)), "errno": Int(errno)]
        }
        defer { close(fd) }
        let ok = writeAll(fd, body)
        if !ok {
            return ["ok": false, "path": path, "written": 0, "error": String(cString: strerror(errno)), "errno": Int(errno)]
        }
        _ = chmod(path, mode)
        return ["ok": true, "path": path, "written": body.count, "mode": String(mode, radix: 8), "uid": Int(getuid())]
    }

    private func listDir(_ path: String) -> (entries: [Entry], err: Int32, vfsFallback: Bool) {
        var entries: [Entry] = []
        guard let d = opendir(path) else {
            let e = errno
            if let items = laramgr.shared.vfslistdir(path: path) {
                for it in items {
                    let full = join(path, it.name)
                    let sz = vfs_filesize(full)
                    entries.append(Entry(name: it.name, isDir: it.isDir, isLink: false, size: Int64(sz), mode: 0))
                }
                return (entries, 0, true)
            }
            return ([], e, false)
        }
        defer { closedir(d) }
        while let dent = readdir(d) {
            var name = ""
            withUnsafePointer(to: &dent.pointee.d_name) { p in
                p.withMemoryRebound(to: CChar.self, capacity: 1024) { cname in
                    name = String(cString: cname)
                }
            }
            if name.isEmpty || name == "." || name == ".." { continue }
            let full = join(path, name)
            var st = stat()
            var isLink = false
            var isDir = false
            var size: Int64 = -1
            var mode: UInt16 = 0
            if lstat(full, &st) == 0 {
                let ft = st.st_mode & S_IFMT
                isLink = ft == S_IFLNK
                isDir = ft == S_IFDIR
                size = Int64(st.st_size)
                mode = st.st_mode
            }
            entries.append(Entry(name: name, isDir: isDir, isLink: isLink, size: size, mode: mode))
        }
        return (entries, 0, false)
    }

    private func doStat(_ path: String) -> (ok: Bool, kind: String, size: Int64, mode: UInt16, uid: UInt32, gid: UInt32, mtime: Int) {
        var st = stat()
        guard lstat(path, &st) == 0 else { return (false, "missing", -1, 0, 0, 0, 0) }
        let ft = st.st_mode & S_IFMT
        let kind = ft == S_IFDIR ? "dir" : (ft == S_IFLNK ? "link" : (ft == S_IFREG ? "file" : "other"))
        return (true, kind, Int64(st.st_size), st.st_mode, st.st_uid, st.st_gid, Int(st.st_mtimespec.tv_sec))
    }

    private func sendListing(_ fd: Int32, path: String, headOnly: Bool) {
        let res = listDir(path)
        let es = res.entries.sorted { a, b in
            if a.isDir != b.isDir { return a.isDir }
            return a.name.lowercased() < b.name.lowercased()
        }
        var html = "<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>\(htmlEscape(path))</title>"
        html += "<style>body{font-family:-apple-system,Menlo,monospace;background:#111;color:#ddd;margin:16px;font-size:14px}a{color:#6cf;text-decoration:none}a:hover{text-decoration:underline}table{border-collapse:collapse;width:100%}td,th{padding:4px 10px;border-bottom:1px solid #222;text-align:left;white-space:nowrap}th{color:#888;font-weight:600}.sz{text-align:right;color:#aaa}.meta{color:#888;margin:8px 0}.err{color:#f66}.permbits{color:#8a8;margin-left:6px}</style></head><body>"
        html += "<div class=meta>lara httpfs · pid \(getpid()) · uid \(getuid()) · <a href='/term'>root shell</a> · <a href='/whoami'>whoami</a> · <a href='/sysinfo'>sysinfo</a></div>"
        html += "<h2>\(htmlEscape(path))</h2><div class=meta><a href='/ls?p=/'>/</a>"
        if path != "/" {
            var acc = ""
            for c in path.split(separator: "/").map(String.init) {
                acc += "/" + c
                html += " / <a href='/ls?p=\(urlQ(acc))'>\(htmlEscape(c))</a>"
            }
        }
        html += " · <a href='/api/ls?p=\(urlQ(path))'>json</a></div>"
        if res.err != 0 {
            html += "<p class=err>opendir failed: \(htmlEscape(String(cString: strerror(res.err)))) (errno \(res.err))</p>"
        } else {
            if res.vfsFallback {
                html += "<p class=err>POSIX opendir blocked; VFS namecache fallback in use (may be incomplete)</p>"
            }
            html += "<table><tr><th>name</th><th>type</th><th>mode</th><th class=sz>size</th></tr>"
            if path != "/" {
                let parent = parentOf(path)
                html += "<tr><td><a href='/ls?p=\(urlQ(parent))'>..</a></td><td>dir</td><td></td><td class=sz>-</td></tr>"
            }
            for e in es {
                let full = join(path, e.name)
                let kind = e.isDir ? "dir" : (e.isLink ? "link" : "file")
                let sizeStr = (e.isDir || e.size < 0) ? "-" : ByteCountFormatter.string(fromByteCount: e.size, countStyle: .file)
                let link = e.isDir ? "/ls?p=\(urlQ(full))" : "/dl?p=\(urlQ(full))"
                let perm = String(format: "%03o", Int(e.mode) & 0o777)
                let be = e.isDir ? "/" : ""
                html += "<tr><td><a href='\(link)'>\(htmlEscape(e.name))\(be)</a></td><td>\(kind)</td><td class=permbits>\(perm)</td><td class=sz title='\(e.size) bytes'>\(sizeStr)</td></tr>"
            }
            html += "</table><div class=meta>\(es.count) entries</div>"
        }
        html += "</body></html>"
        send(fd, status: "200 OK", contentType: "text/html; charset=utf-8", body: Data(html.utf8), headOnly: headOnly)
    }

    private func sendJSONListing(_ fd: Int32, path: String, headOnly: Bool) {
        let res = listDir(path)
        let es = res.entries.sorted { a, b in
            if a.isDir != b.isDir { return a.isDir }
            return a.name.lowercased() < b.name.lowercased()
        }
        var parts: [String] = []
        for e in es {
            let full = join(path, e.name)
            let kind = e.isDir ? "dir" : (e.isLink ? "link" : "file")
            let item = "{\"name\":\"\(jsonEscape(e.name))\",\"path\":\"\(jsonEscape(full))\",\"type\":\"\(kind)\",\"dir\":\(e.isDir ? "true" : "false"),\"link\":\(e.isLink ? "true" : "false"),\"size\":\(e.size),\"mode\":\(e.mode)}"
            parts.append(item)
        }
        let body = "{\"path\":\"\(jsonEscape(path))\",\"err\":\(res.err),\"errstr\":\"\(jsonEscape(res.err != 0 ? String(cString: strerror(res.err)) : ""))\",\"vfsFallback\":\(res.vfsFallback ? "true" : "false"),\"entries\":[\(parts.joined(separator: ","))]}"
        send(fd, status: "200 OK", contentType: "application/json", body: Data(body.utf8), headOnly: headOnly)
    }

    private func sendStat(_ fd: Int32, path: String, headOnly: Bool) {
        let st = doStat(path)
        let body = "{\"path\":\"\(jsonEscape(path))\",\"ok\":\(st.ok ? "true" : "false"),\"type\":\"\(st.kind)\",\"size\":\(st.size),\"mode\":\(st.mode),\"uid\":\(st.uid),\"gid\":\(st.gid),\"mtime\":\(st.mtime)}"
        send(fd, status: "200 OK", contentType: "application/json", body: Data(body.utf8), headOnly: headOnly)
    }

    private func sendFile(_ fd: Int32, path: String, headOnly: Bool) {
        var st = stat()
        guard stat(path, &st) == 0 else {
            sendSimple(fd, status: "404 Not Found", body: "stat failed: \(String(cString: strerror(errno)))")
            return
        }
        guard (st.st_mode & S_IFMT) == S_IFREG else {
            sendSimple(fd, status: "400 Bad Request", body: "not a regular file")
            return
        }
        let f = open(path, O_RDONLY)
        guard f >= 0 else {
            sendSimple(fd, status: "403 Forbidden", body: "open failed: \(String(cString: strerror(errno)))")
            return
        }
        defer { close(f) }
        let size = Int64(st.st_size)
        let name = (path as NSString).lastPathComponent
        let safeName = name.replacingOccurrences(of: "\"", with: "_")
        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: \(size)\r\nContent-Disposition: attachment; filename=\"\(safeName)\"\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        if !writeAll(fd, Data(hdr.utf8)) { return }
        if headOnly { return }
        var remaining = size
        let chunk = 256 * 1024
        var buf = [UInt8](repeating: 0, count: chunk)
        while remaining > 0 {
            let want = Int(min(Int64(chunk), remaining))
            let n = read(f, &buf, want)
            if n < 0 {
                if errno == EINTR { continue }
                break
            }
            if n == 0 { break }
            if !writeAll(fd, Data(buf[0..<n])) { break }
            remaining -= Int64(n)
        }
    }

    private func sendSimple(_ fd: Int32, status: String, body: String) {
        send(fd, status: status, contentType: "text/plain; charset=utf-8", body: Data(body.utf8), headOnly: false)
    }

    private func sendJSON(_ fd: Int32, _ obj: Any, status: String = "200 OK", headOnly: Bool = false) {
        let data: Data
        if let d = try? JSONSerialization.data(withJSONObject: obj, options: []) {
            data = d
        } else {
            data = Data("{\"ok\":false,\"error\":\"json encode failed\"}".utf8)
        }
        send(fd, status: status, contentType: "application/json", body: data, headOnly: headOnly)
    }

    private func send(_ fd: Int32, status: String, contentType: String, body: Data, headOnly: Bool) {
        let hdr = "HTTP/1.1 \(status)\r\nContent-Type: \(contentType)\r\nContent-Length: \(body.count)\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
        var out = Data(hdr.utf8)
        if !headOnly { out.append(body) }
        writeAll(fd, out)
    }

    @discardableResult
    private func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        return data.withUnsafeBytes { raw -> Bool in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return true }
            let total = raw.count
            var off = 0
            while off < total {
                let n = write(fd, base + off, total - off)
                if n < 0 {
                    if errno == EINTR { continue }
                    return false
                }
                if n == 0 { return false }
                off += n
            }
            return true
        }
    }

    private func htmlEscape(_ s: String) -> String {
        var o = ""
        for ch in s {
            switch ch {
            case "&": o += "&amp;"
            case "<": o += "&lt;"
            case ">": o += "&gt;"
            case "\"": o += "&quot;"
            case "'": o += "&#39;"
            default: o.append(ch)
            }
        }
        return o
    }

    private func jsonEscape(_ s: String) -> String {
        var o = ""
        for u in s.unicodeScalars {
            switch u {
            case "\"": o += "\\\""
            case "\\": o += "\\\\"
            case "\n": o += "\\n"
            case "\r": o += "\\r"
            case "\t": o += "\\t"
            default:
                if u.value < 0x20 {
                    o += String(format: "\\u%04x", u.value)
                } else {
                    o.unicodeScalars.append(u)
                }
            }
        }
        return o
    }

    private func urlQ(_ s: String) -> String {
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/")
        return s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
    }

    private func termHTML() -> String {
        return #"""
<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>lara root shell</title>
<style>body{background:#0b0f14;color:#d7e3ee;font-family:Menlo,monospace;margin:0;display:flex;flex-direction:column;height:100vh}#out{flex:1;overflow:auto;padding:12px;white-space:pre-wrap;font-size:13px;line-height:1.35}#in{padding:10px;display:flex;gap:8px;border-top:1px solid #223;align-items:center}#in input{flex:1;background:#111820;border:1px solid #2a3a4a;color:#d7e3ee;padding:8px;font:inherit;outline:none}#in button{background:#1f6feb;color:#fff;border:0;padding:8px 14px;font:inherit;border-radius:4px}.c{color:#6cf;white-space:pre-wrap}.e{color:#f66;white-space:pre-wrap}.p{color:#8f8;white-space:nowrap}#top{padding:8px 12px;border-bottom:1px solid #223;color:#8aa;font-size:12px}#top a{color:#6cf}</style></head><body>
<div id=top>lara root shell · <a href='/ls?p=/'>files</a> · <a href='/whoami'>whoami</a> · <a href='/sh/sessions'>sessions</a></div>
<div id=out></div>
<form id=in><span class=p id=ps>$</span><input id=cmd autocomplete=off spellcheck=false autofocus placeholder="command (type exit-close via /sh/close)"><button>Run</button></form>
<script>
var sid=null, busy=false;
var out=document.getElementById('out'), cmd=document.getElementById('cmd'), ps=document.getElementById('ps'), form=document.getElementById('in');
function add(t,cls){var d=document.createElement('div'); if(cls)d.className=cls; d.textContent=t; out.appendChild(d); out.scrollTop=out.scrollHeight;}
async function init(){
  var r=await fetch('/sh/new',{method:'POST'});
  var j=await r.json();
  if(j.ok){sid=j.sid; ps.textContent=j.user+'@iphone:'+(j.pwd||'/')+'$ '; add('session '+sid+' pid '+j.pid+' uid '+j.uid,'c');}
  else {add('session failed: '+JSON.stringify(j),'e');}
}
form.addEventListener('submit',async function(e){
  e.preventDefault();
  var c=cmd.value; cmd.value='';
  if(!c.trim()) return;
  if(!sid){add('no session','e'); return;}
  if(busy){add('busy (previous command still running)','e'); return;}
  busy=true;
  add(ps.textContent+c,'c');
  try{
    var r=await fetch('/sh/run?sid='+encodeURIComponent(sid)+'&t=60',{method:'POST',body:c});
    var j=await r.json();
    if(j.out) add(j.out);
    if(j.error) add(j.error,'e');
    if(j.timedOut) add('[timeout: session closed]','e');
    if(j.shellExited) add('[shell exited]','e');
    if(j.pwd) ps.textContent='root@iphone:'+j.pwd+'$ ';
    if(j.exit!==0 && j.exit!==undefined) add('[exit '+j.exit+']','e');
  }catch(err){ add('fetch error: '+err,'e'); }
  busy=false; cmd.focus();
});
init();
</script></body></html>
"""#
    }
}
