//
//  USBDebugConfig.swift
//  lara-f2
//
//  Shared configuration, limits, process names and paths for the USB/HTTP
//  debug bridge. Keep all transport-level tuning values here so the server,
//  settings UI and script runtime agree on a single source of truth.
//

import Foundation
import Darwin

enum USBDebugDefaults {
    static let port: UInt16 = 4712
    static let confirmTTL: TimeInterval = 120

    // UserDefaults keys.
    static let enabledKey = "lara.usbdebug.enabled"
    static let tokenKey = "lara.usbdebug.token"
    static let portKey = "lara.usbdebug.port"
    static let lanKey = "lara.usbdebug.lan"
    static let mutateKey = "lara.usbdebug.mutateAllowed"

    // Wire protocol.
    static let apiVersion = "1.0"
    static let tokenHeader = "x-lara-token"
    static let confirmHeader = "x-lara-confirm-token"
    static let dangerHeader = "X-Lara-Danger"
    static let contentTypeJSON = "application/json"
    static let contentTypeText = "text/plain; charset=utf-8"
    static let contentTypeBinary = "application/octet-stream"
    static let contentTypeScript = "text/javascript; charset=utf-8"

    // Sensitive path markers used to attach an X-Lara-Danger warning to reads.
    static let sensitiveReadMarkers = [
        "disabled.plist", "EffectiveUserSettings", "ConfigurationProfiles",
        "RMAdminStore", "ManagedSettings", "ScreenTimeAgent", "CloudConfigurationDetails",
    ]

    // Listener ownership tokens.
    static let userOwner = "user"
    static let daemonOwner = "daemon"

    // Random token sizes (bytes).
    static let authTokenBytes = 24
    static let confirmTokenBytes = 16
    static let backupSuffixBytes = 4
}

enum USBDebugLimits {
    // HTTP framing / concurrency.
    static let maxHeaderBytes = 65_536
    static let maxBodyBytes = 64 * 1024 * 1024
    static let maxRPCBodyBytes = 1024 * 1024
    static let receiveChunkBytes = 65_536
    static let maxConnections = 64
    static let maxPendingConfirms = 128
    static let connectionTimeout: TimeInterval = 30
    static let maxTotalBufferedBytes = 128 * 1024 * 1024
    static let maxLogLines = 10_000
    static let defaultLogLines = 200
    static let defaultRPCLogLines = 100
    static let maxRPCBatch = 32

    // Filesystem and directory listings.
    static let fileChunkBytes = 65_536
    static let maxFileReadBytes = 64 * 1024 * 1024
    static let maxBackupFiles = 200
    static let maxBackupTotalBytes = 256 * 1024 * 1024
    static let maxDirectoryLimit = 10_000
    static let defaultDirectoryLimit = 1_000
    static let defaultTreeDepth = 2
    static let maxTreeDepth = 4
    static let defaultTreeMaxEntries = 1_000
    static let maxTreeEntries = 10_000

    // RemoteCall file / memory transfer.
    static let maxRCTargetBytes = 64 * 1024 * 1024
    static let defaultRCReadBytes = 16 * 1024 * 1024
    static let maxRCReadBytes = 64 * 1024 * 1024
    // RemoteCall.doStable takes timeout in milliseconds; 10s effective.
    static let rcCallTimeoutMillis: Int32 = 10_000
    static let rcInitTimeout: TimeInterval = 60
    static let rcResponseTimeout: TimeInterval = 14
    static let rcInitMaxAttempts = 5
    static let rcInitMaxSeconds: TimeInterval = 70
    static let rcProcessWaitPolls = 50
    static let rcProcessWaitIntervalMicros: useconds_t = 100_000
    static let rcProcessSettleMicros: useconds_t = 1_200_000
    static let rcRetryBackoffMicros: useconds_t = 150_000
    static let rcInitWakeDelay: TimeInterval = 0.7

    // Script runtime.
    static let scriptDefaultTimeout: TimeInterval = 120
    static let scriptMinTimeout: TimeInterval = 1
    static let scriptMaxTimeout: TimeInterval = 600
    static let maxKernelBufferBytes = 16 * 1024 * 1024
    static let maxHostAllocBytes = 256 * 1024 * 1024
    static let maxMemoryTransferBytes = 64 * 1024 * 1024
    static let maxScriptArgs = 8
    static let maxScriptSleepMillis: UInt64 = 60_000

    // RPC argument validation.
    static let maxTextBytes = 65_536
    static let maxClipboardBytes = 262_144
    static let maxBundleIdBytes = 256
    static let maxURLBytes = 4_096
    static let minLongPressDuration: Double = 0.15
    static let maxLongPressDuration: Double = 5.0
    static let defaultLongPressDuration: Double = 0.8
    static let minSwipeDuration: Double = 0.05
    static let maxSwipeDuration: Double = 8.0
    static let defaultSwipeDuration: Double = 0.35
}

enum USBDebugTarget {
    static let daemon = "remotemanagementd"
    static let springBoard = "SpringBoard"
    static let allowedProcesses: Set<String> = [daemon, springBoard]
    static let daemonService = "com.apple.remotemanagementd"
    static let daemonNotify = "com.apple.remotemanagement.accountsChanged"
    static let defaultServicePrefix = "com.apple."

    // Darwin open/mmap/mkdir constants used by the RemoteCall FFI.
    static let openReadOnly: UInt64 = 0
    static let openWriteCreate: UInt64 = 0x201
    static let openWriteCreateTruncate: UInt64 = 0x601
    static let fileMode: UInt64 = 0o644
    static let directoryMode: UInt64 = 0o755
    static let mmapProtReadWrite: UInt64 = 3
    static let mmapFlagsPrivateAnon: UInt64 = 0x1002
}

enum USBDebugPaths {
    static let backupDirectoryName = "USBDebugBackups"
    static let tempFilePrefix = "lara_usb_"
    static let toolkitResourceName = "USBDebugToolkit"
    static let toolkitResourceExtension = "js"

    static var documentsDirectory: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    }

    static var backupsDirectory: URL {
        documentsDirectory.appendingPathComponent(backupDirectoryName, isDirectory: true)
    }

    static var temporaryDirectory: String {
        NSTemporaryDirectory()
    }

    static func isAppWritable(_ path: String) -> Bool {
        path.hasPrefix(documentsDirectory.path + "/") || path.hasPrefix(temporaryDirectory)
    }
}

/// Process-wide lock for kernel VFS/plist mutations shared by the HTTP bridge,
/// PreferenceStore and screen-power restore code.
enum USBDebugLocks {
    static let vfs = NSRecursiveLock()
}
