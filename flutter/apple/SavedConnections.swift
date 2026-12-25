import Foundation
import Security
#if os(macOS)
import FlutterMacOS
#else
import Flutter
#endif

// Both signed targets declare the same first keychain access group. One item
// per peer lets iCloud reconcile changes to different peers independently.
enum SavedConnections {
    private static let queue = DispatchQueue(label: "neardesk.saved-connections")
    private static let service = "com.neardesk.connections.v1"

    static func register(_ messenger: FlutterBinaryMessenger) {
        let channel = FlutterMethodChannel(name: "neardesk/saved-connections", binaryMessenger: messenger)
        channel.setMethodCallHandler { call, result in
            queue.async {
                let reply = perform(call.method, call.arguments as? [String: String] ?? [:])
                DispatchQueue.main.async { result(reply) }
            }
        }
    }

    private static func failure(_ status: OSStatus) -> FlutterError {
        let message: String
        switch status {
        case errSecItemNotFound: message = "记录已不存在，请刷新列表。"
        case errSecDuplicateItem: message = "这个编号已保存，请在已保存列表中编辑。"
        case errSecInteractionNotAllowed: message = "请解锁设备后再试。"
        case errSecMissingEntitlement: message = "当前签名无权使用共享钥匙串。"
        default: message = "无法访问 Apple 钥匙串（\(status)）。"
        }
        return FlutterError(code: String(status), message: message, details: nil)
    }

    private static func perform(_ method: String, _ args: [String: String]) -> Any? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: true
        ]
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = true
        #endif
        var value: CFTypeRef?
        if method == "list" {
            query[kSecMatchLimit as String] = kSecMatchLimitAll
            query[kSecReturnAttributes as String] = true
            let status = SecItemCopyMatching(query as CFDictionary, &value)
            if status == errSecItemNotFound { return [[String: String]]() }
            guard status == errSecSuccess else { return failure(status) }
            guard let items = value as? [[String: Any]] else { return failure(errSecDecode) }
            return items.compactMap { item -> [String: String]? in
                guard let id = item[kSecAttrAccount as String] as? String else { return nil }
                return ["id": id, "label": item[kSecAttrLabel as String] as? String ?? ""]
            }
        }
        guard let id = args["id"], !id.isEmpty else { return failure(errSecParam) }
        query[kSecAttrAccount as String] = id
        let status: OSStatus
        switch method {
        case "read":
            query[kSecReturnData as String] = true
            status = SecItemCopyMatching(query as CFDictionary, &value)
            guard status == errSecSuccess else { return failure(status) }
            guard let data = value as? Data, let secret = String(data: data, encoding: .utf8),
                  !secret.isEmpty else { return failure(errSecDecode) }
            return secret
        case "add", "update":
            var changes: [String: Any] = [kSecAttrLabel as String: args["label"] ?? ""]
            if let secret = args["secret"], !secret.isEmpty {
                changes[kSecValueData as String] = Data(secret.utf8)
            }
            if method == "add" {
                guard changes[kSecValueData as String] != nil else { return failure(errSecParam) }
                query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlocked
                query.merge(changes) { _, new in new }
                status = SecItemAdd(query as CFDictionary, nil)
            } else {
                status = SecItemUpdate(query as CFDictionary, changes as CFDictionary)
            }
        case "delete":
            status = SecItemDelete(query as CFDictionary)
        default:
            return FlutterMethodNotImplemented
        }
        if status != errSecSuccess { return failure(status) }
        return nil
    }
}
