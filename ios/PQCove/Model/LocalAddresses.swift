import Darwin
import Foundation

struct LocalAddress: Identifiable, Hashable {
    let interface: String
    let address: String
    let isIPv6: Bool

    var id: String { "\(interface)/\(address)" }

    /// Text another peer can type to reach this device.
    func endpoint(port: Int) -> String {
        isIPv6 ? "[\(address)]:\(port)" : "\(address):\(port)"
    }
}

enum LocalAddresses {
    /// Addresses of the active network interfaces, IPv4 first. Loopback and
    /// link-local IPv6 addresses are left out: a peer cannot dial them.
    static func current() -> [LocalAddress] {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0, let first else { return [] }
        defer { freeifaddrs(first) }

        var addresses: [LocalAddress] = []
        for pointer in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let entry = pointer.pointee
            let flags = Int32(entry.ifa_flags)
            guard flags & IFF_UP != 0, flags & IFF_RUNNING != 0, flags & IFF_LOOPBACK == 0,
                  let socketAddress = entry.ifa_addr
            else { continue }
            let family = Int32(socketAddress.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }
            let name = String(cString: entry.ifa_name)
            // Wi-Fi/Ethernet ("en"), personal hotspot ("bridge"), peer-to-peer excluded.
            guard name.hasPrefix("en") || name.hasPrefix("bridge") else { continue }

            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let length = socklen_t(family == AF_INET ? MemoryLayout<sockaddr_in>.size : MemoryLayout<sockaddr_in6>.size)
            guard getnameinfo(socketAddress, length, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0
            else { continue }
            let text = String(decoding: host.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            if family == AF_INET6, text.lowercased().hasPrefix("fe80") { continue }
            addresses.append(LocalAddress(interface: name, address: text, isIPv6: family == AF_INET6))
        }
        return addresses.sorted { ($0.isIPv6 ? 1 : 0, $0.interface, $0.address) < ($1.isIPv6 ? 1 : 0, $1.interface, $1.address) }
    }
}

enum EndpointParser {
    /// Accepts `host`, `host:port`, `[v6]`, `[v6]:port` and a bare IPv6 address.
    static func parse(_ text: String, defaultPort: Int) -> (host: String, port: Int)? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains(where: \.isWhitespace) else { return nil }

        func valid(_ port: Int?) -> Int? {
            guard let port, (1...65535).contains(port) else { return nil }
            return port
        }

        if trimmed.hasPrefix("[") {
            guard let close = trimmed.firstIndex(of: "]") else { return nil }
            let host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<close])
            let rest = trimmed[trimmed.index(after: close)...]
            guard !host.isEmpty else { return nil }
            if rest.isEmpty { return (host, defaultPort) }
            guard rest.hasPrefix(":"), let port = valid(Int(rest.dropFirst())) else { return nil }
            return (host, port)
        }
        let colons = trimmed.filter { $0 == ":" }.count
        if colons == 1, let separator = trimmed.lastIndex(of: ":") {
            let host = String(trimmed[..<separator])
            guard !host.isEmpty, let port = valid(Int(trimmed[trimmed.index(after: separator)...])) else { return nil }
            return (host, port)
        }
        // No colon is a plain host; several colons are a bare IPv6 address.
        return (trimmed, defaultPort)
    }
}
