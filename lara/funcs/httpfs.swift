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
            var tv = timeval(tv_sec: 15, tv_usec: 0)
            setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            Thread.detachNewThread { [weak self] in
                self?.handle(cfd)
                close(cfd)
            }
        }
    }

    private func readRequestLine(_ fd: Int32) -> String? {
        var buf = [UInt8](repeating: 0, count: 4096)
        var data = Data()
        let term = Data([13, 10, 13, 10])
        while data.count < 32768 {
            let n = read(fd, &buf, buf.count)
            if n <= 0 { break }
            data.append(buf, count: n)
            if data.range(of: term) != nil { break }
        }
        guard !data.isEmpty else { return nil }
        let s = String(data: data, encoding: .utf8) ?? String(decoding: data, as: UTF8.self)
        return s.components(separatedBy: CharacterSet.newlines).first
    }

    private func handle(_ fd: Int32) {
        guard let line = readRequestLine(fd) else {
            sendSimple(fd, status: "400 Bad Request", body: "bad request")
            return
        }
        let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true).map(String.init)
        guard parts.count >= 2 else {
            sendSimple(fd, status: "400 Bad Request", body: "bad request")
            return
        }
        let method = parts[0].uppercased()
        guard method == "GET" || method == "HEAD" else {
            sendSimple(fd, status: "405 Method Not Allowed", body: "read-only server")
            return
        }
        let headOnly = method == "HEAD"
        let target = parts[1]
        let route: String
        let query: String
        if let qi = target.firstIndex(of: "?") {
            route = String(target[..<qi])
            query = String(target[target.index(after: qi)...])
        } else {
            route = target
            query = ""
        }
        var params: [String: String] = [:]
        for kv in query.split(separator: "&") {
            let p = kv.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            let k = p.first?.removingPercentEncoding ?? ""
            let v = p.count > 1 ? (p[1].removingPercentEncoding ?? "") : ""
            params[k] = v
        }
        let path = normalizePath(params["p"] ?? "/")

        switch route {
        case "/", "/ls":
            sendListing(fd, path: path, headOnly: headOnly)
        case "/api/ls":
            sendJSONListing(fd, path: path, headOnly: headOnly)
        case "/api/stat":
            sendStat(fd, path: path, headOnly: headOnly)
        case "/api/health":
            let body = "{\"ok\":true,\"pid\":\(getpid()),\"port\":8888,\"time\":\(Int(Date().timeIntervalSince1970))}"
            send(fd, status: "200 OK", contentType: "application/json", body: Data(body.utf8), headOnly: headOnly)
        case "/dl", "/raw":
            sendFile(fd, path: path, headOnly: headOnly)
        case "/lab/start":
            DispatchQueue.main.async { laramgr.shared.runUATLabNow() }
            send(fd, status: "200 OK", contentType: "application/json", body: Data("{\"ok\":true,\"note\":\"UAT lab v2 started; watch Documents/uat-lab-report.txt\"}".utf8), headOnly: headOnly)
        default:
            sendSimple(fd, status: "404 Not Found", body: "not found")
        }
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

    private func join(_ dir: String, _ name: String) -> String {
        return dir == "/" ? "/" + name : dir + "/" + name
    }

    private func sendListing(_ fd: Int32, path: String, headOnly: Bool) {
        let res = listDir(path)
        let es = res.entries.sorted { a, b in
            if a.isDir != b.isDir { return a.isDir }
            return a.name.lowercased() < b.name.lowercased()
        }
        var html = "<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>\(htmlEscape(path))</title>"
        html += "<style>body{font-family:-apple-system,Menlo,monospace;background:#111;color:#ddd;margin:16px;font-size:14px}a{color:#6cf;text-decoration:none}a:hover{text-decoration:underline}table{border-collapse:collapse;width:100%}td,th{padding:4px 10px;border-bottom:1px solid #222;text-align:left;white-space:nowrap}th{color:#888;font-weight:600}.sz{text-align:right;color:#aaa}.meta{color:#888;margin:8px 0}.err{color:#f66}</style></head><body>"
        html += "<div class=meta>lara httpfs · pid \(getpid()) · read-only · only 127.0.0.1</div>"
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
            html += "<table><tr><th>name</th><th>type</th><th class=sz>size</th></tr>"
            if path != "/" {
                let parent = (path as NSString).deletingLastPathComponent
                html += "<tr><td><a href='/ls?p=\(urlQ(parent.isEmpty ? "/" : parent))'>..</a></td><td>dir</td><td class=sz>-</td></tr>"
            }
            for e in es {
                let full = join(path, e.name)
                let kind = e.isDir ? "dir" : (e.isLink ? "link" : "file")
                let sizeStr = (e.isDir || e.size < 0) ? "-" : ByteCountFormatter.string(fromByteCount: e.size, countStyle: .file)
                let link = e.isDir ? "/ls?p=\(urlQ(full))" : "/dl?p=\(urlQ(full))"
                html += "<tr><td><a href='\(link)'>\(htmlEscape(e.name))\(e.isDir ? "/" : "")</a></td><td>\(kind)</td><td class=sz title='\(e.size) bytes'>\(sizeStr)</td></tr>"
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
}
