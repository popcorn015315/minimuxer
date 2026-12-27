//
//  LockdownDirectProxy.swift
//  Minimuxer — directLockdown mode (no loopback VPN)
//
//  Technique credit: zhosix/ldprobe (AGPL-3.0) — a sandboxed app on
//  iOS 26.4+/27 can reach its own lockdownd (TCP 62078) without a
//  loopback VPN by combining an IPv4-mapped IPv6 destination on a
//  dual-stack socket with IPV6_BOUND_IF = lo0, sourced from a local
//  non-loopback, non-point-to-point IPv4 interface (en0 Wi-Fi, or
//  bridge100 when Personal Hotspot is on). This file is an original
//  relay implementation of that technique for minimuxer; the whole
//  fork remains AGPL-3.0 like SideStore/minimuxer/ldprobe.
//
//  Status: written 2026-12-26, applied to minimuxer source with
//  anh Vu's confirmation; NOT tested on a real device yet.
//

import Foundation
import Darwin

/// Local TCP proxy: listens on 127.0.0.1:<ephemeral> and relays each
/// accepted connection to lockdownd:62078 through an ldprobe-style
/// socket, so existing idevice/libimobiledevice TCP code can keep
/// dialing a plain IPv4 endpoint (127.0.0.1 + proxy port).
final class LockdownDirectProxy: @unchecked Sendable {
    let targetPort: UInt16
    init(targetPort: UInt16 = 62078) { self.targetPort = targetPort }
    private(set) var port: UInt16 = 0
    private var listenFD: Int32 = -1
    private var stopped = false
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "minimuxer.lockdownDirectProxy", attributes: .concurrent)

    /// Candidate source interfaces, in preference order.
    /// en0 = Wi-Fi; bridge100 = Personal Hotspot (cellular, no Wi-Fi).
    private static let preferredInterfaces = ["en0", "bridge100"]

    // MARK: - Interface discovery

    /// Returns the IPv4 address of the first usable source interface:
    /// up, running, not loopback, not point-to-point, not a tunnel.
    static func sourceIPv4() -> (name: String, ip: String)? {
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return nil }
        defer { freeifaddrs(ifap) }

        var found: [String: String] = [:]
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            guard let addr = entry.pointee.ifa_addr,
                  Int32(addr.pointee.sa_family) == AF_INET else { continue }
            let name = String(cString: entry.pointee.ifa_name)
            let flags = entry.pointee.ifa_flags
            let usable = flags & UInt32(IFF_UP) != 0
                && flags & UInt32(IFF_RUNNING) != 0
                && flags & UInt32(IFF_LOOPBACK) == 0
                && flags & UInt32(IFF_POINTOPOINT) == 0
                && !name.hasPrefix("utun") && !name.hasPrefix("ipsec")
                && !name.hasPrefix("pdp")
            guard usable else { continue }
            var sin = sockaddr_in()
            memcpy(&sin, addr, min(Int(addr.pointee.sa_len), MemoryLayout<sockaddr_in>.size))
            var raw = sin.sin_addr
            var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &raw, &text, socklen_t(text.count)) != nil else { continue }
            let ip = String(cString: text)
            if !ip.hasPrefix("127.") { found[name] = ip }
        }
        for name in preferredInterfaces {
            if let ip = found[name] { return (name, ip) }
        }
        return found.sorted { $0.key < $1.key }.first.map { ($0.key, $0.value) }
    }

    // MARK: - ldprobe-style upstream socket

    /// Opens a connected socket to lockdownd:62078 using the ldprobe
    /// recipe: AF_INET6 dual-stack, IPV6_V6ONLY=0, IPV6_BOUND_IF=lo0,
    /// source bound to ::ffff:<interface IPv4>, destination
    /// ::ffff:0.0.0.0:62078. Returns -1 on failure.
    static func connectLockdownd(targetPort: UInt16 = 62078, timeoutMs: Int32 = 1500) -> Int32 {
        guard let source = sourceIPv4() else { return -1 }
        let fd = socket(AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else { return -1 }

        var noSigPipe: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        var v6only: Int32 = 0
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, socklen_t(MemoryLayout<Int32>.size))

        var lo0 = if_nametoindex("lo0")
        if lo0 != 0 {
            setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &lo0, socklen_t(MemoryLayout<UInt32>.size))
        }

        var src = sockaddr_in6()
        src.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        src.sin6_family = sa_family_t(AF_INET6)
        guard "::ffff:\(source.ip)".withCString({ inet_pton(AF_INET6, $0, &src.sin6_addr) }) == 1 else {
            close(fd); return -1
        }
        let bound = withUnsafePointer(to: &src) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        guard bound == 0 else { close(fd); return -1 }

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        var dst = sockaddr_in6()
        dst.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        dst.sin6_family = sa_family_t(AF_INET6)
        dst.sin6_port = targetPort.bigEndian
        _ = "::ffff:0.0.0.0".withCString { inet_pton(AF_INET6, $0, &dst.sin6_addr) }
        let rc = withUnsafePointer(to: &dst) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        if rc != 0 {
            guard errno == EINPROGRESS || errno == EWOULDBLOCK else { close(fd); return -1 }
            var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
            guard poll(&pfd, 1, timeoutMs) > 0 else { close(fd); return -1 }
            var err: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            _ = getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len)
            guard err == 0 else { close(fd); return -1 }
        }
        _ = fcntl(fd, F_SETFL, flags) // back to blocking for relay
        return fd
    }

    /// Unauthenticated reachability probe: lockdownd QueryType must
    /// answer "com.apple.mobile.lockdown". Pairing is still required
    /// for every privileged service afterwards.
    static func probe() -> Bool {
        let fd = connectLockdownd(timeoutMs: 600)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
            + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
            + "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
            + "<plist version=\"1.0\"><dict><key>Request</key>"
            + "<string>QueryType</string></dict></plist>"
        let body = Data(xml.utf8)
        var length = UInt32(body.count).bigEndian
        var frame = Data(bytes: &length, count: 4)
        frame.append(body)
        let sent = frame.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress else { return -1 }
            return Darwin.send(fd, base, frame.count, 0)
        }
        guard sent == frame.count else { return false }
        var timeout = timeval(tv_sec: 0, tv_usec: 900_000)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var buf = [UInt8](repeating: 0, count: 4096)
        let n = recv(fd, &buf, buf.count, 0)
        guard n > 0 else { return false }
        return Data(buf[0..<n]).range(of: Data("com.apple.mobile.lockdown".utf8)) != nil
    }

    // MARK: - Proxy lifecycle

    @discardableResult
    func start() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if listenFD >= 0 { return true }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        var reuse: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let rc = withUnsafePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0, listen(fd, 32) == 0 else { close(fd); return false }
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
        }
        port = UInt16(bigEndian: bound.sin_port)
        listenFD = fd
        stopped = false
        queue.async { [weak self] in self?.acceptLoop(fd) }
        return true
    }

    func stop() {
        lock.lock()
        stopped = true
        let fd = listenFD
        listenFD = -1
        port = 0
        lock.unlock()
        if fd >= 0 { shutdown(fd, SHUT_RDWR); close(fd) }
    }

    private func isStopped() -> Bool {
        lock.lock(); defer { lock.unlock() }
        return stopped
    }

    private func acceptLoop(_ fd: Int32) {
        while !isStopped() {
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            if poll(&pfd, 1, 200) <= 0 { continue }
            let client = accept(fd, nil, nil)
            if client < 0 { continue }
            queue.async { [weak self] in self?.relay(client) }
        }
    }

    private func relay(_ client: Int32) {
        var noSigPipe: Int32 = 1
        setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        let upstream = Self.connectLockdownd(targetPort: targetPort)
        guard upstream >= 0 else { close(client); return }
        let group = DispatchGroup()
        group.enter()
        queue.async { Self.pump(client, upstream); group.leave() }
        Self.pump(upstream, client)
        shutdown(client, SHUT_RDWR)
        shutdown(upstream, SHUT_RDWR)
        group.wait()
        close(client)
        close(upstream)
    }

    private static func pump(_ from: Int32, _ to: Int32) {
        var buf = [UInt8](repeating: 0, count: 65_536)
        while true {
            let n = recv(from, &buf, buf.count, 0)
            if n <= 0 { break }
            var offset = 0
            var ok = true
            while offset < n {
                let w = Darwin.send(to, &buf[offset], n - offset, 0)
                if w <= 0 { ok = false; break }
                offset += w
            }
            if !ok { break }
        }
        shutdown(to, SHUT_WR)
    }
}
