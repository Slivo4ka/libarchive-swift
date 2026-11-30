
import CArchive
import Darwin
import Foundation

public final class ArchiveWriter {

    private let password: String

    public init(password: String) {
        self.password = password
    }

    public func write(
        contentsOf directoryURL: URL,
        to destinationURL: URL
    ) throws -> URL {

        let fileManager = FileManager.default

        var isDirectory: ObjCBool = false

        guard fileManager.fileExists(
            atPath: directoryURL.path,
            isDirectory: &isDirectory
        ), isDirectory.boolValue else {
            throw ArchiveError.cannotCreateDirectory(
                path: directoryURL.path,
                message: "Source directory does not exist"
            )
        }

        guard !password.isEmpty else {
            throw ArchiveError.writeFailed(
                message: "Password cannot be empty"
            )
        }

        guard let writer = archive_write_new() else {
            throw ArchiveError.cannotCreateWriter
        }

        defer {
            archive_write_free(writer)
        }

        let formatStatus = archive_write_set_format_zip(writer)

        guard formatStatus == ARCHIVE_OK else {
            throw ArchiveError.writeFailed(
                message: Self.errorMessage(from: writer)
            )
        }

        let encryptionStatus = "zipcrypt".withCString { option in
            "encryption".withCString { key in
                "zip".withCString { format in
                    archive_write_set_format_option(
                        writer,
                        format,
                        key,
                        option
                    )
                }
            }
        }

        guard encryptionStatus == ARCHIVE_OK else {
            throw ArchiveError.writeFailed(
                message: Self.errorMessage(from: writer)
            )
        }

        let passwordStatus = password.withCString { pointer in
            archive_write_set_passphrase(writer, pointer)
        }

        guard passwordStatus == ARCHIVE_OK else {
            throw ArchiveError.writeFailed(
                message: Self.errorMessage(from: writer)
            )
        }

        archive_write_set_bytes_in_last_block(writer, 1)

        try destinationURL.withUnsafeFileSystemRepresentation { path in
            guard let path else {
                throw ArchiveError.invalidEntryPath
            }

            let openStatus = archive_write_open_filename(writer, path)

            guard openStatus == ARCHIVE_OK else {
                throw ArchiveError.writeFailed(
                    message: Self.errorMessage(from: writer)
                )
            }
        }

        do {
            try Self.writeDirectoryContents(
                at: directoryURL,
                relativePath: "",
                to: writer
            )

            let closeStatus = archive_write_close(writer)

            guard closeStatus == ARCHIVE_OK else {
                throw ArchiveError.writeFailed(
                    message: Self.errorMessage(from: writer)
                )
            }

            return destinationURL

        } catch {
            try? fileManager.removeItem(at: destinationURL)
            throw error
        }
    }

    private static func writeDirectoryContents(
        at directoryURL: URL,
        relativePath: String,
        to writer: OpaquePointer
    ) throws {

        let fileManager = FileManager.default

        let contents = try fileManager.contentsOfDirectory(
            at: directoryURL,
            includingPropertiesForKeys: nil,
            options: []
        )

        let sortedContents = contents.sorted {
            $0.lastPathComponent < $1.lastPathComponent
        }

        for itemURL in sortedContents {

            let name = itemURL.lastPathComponent

            guard !name.isEmpty,
                  name != ".",
                  name != "..",
                  !name.contains("/") else {
                throw ArchiveError.unsafeEntryPath(name)
            }

            let entryPath = relativePath.isEmpty
                ? name
                : relativePath + "/" + name

            let attributes = try fileManager.attributesOfItem(
                atPath: itemURL.path
            )

            guard let fileType = attributes[.type] as? FileAttributeType else {
                throw ArchiveError.writeFailed(
                    message: "Unable to determine file type: \(entryPath)"
                )
            }

            if fileType == .typeDirectory {

                try writeEntry(
                    path: entryPath + "/",
                    size: 0,
                    isDirectory: true,
                    modificationDate: attributes[.modificationDate] as? Date,
                    permissions: attributes[.posixPermissions] as? NSNumber,
                    to: writer
                )

                try writeDirectoryContents(
                    at: itemURL,
                    relativePath: entryPath,
                    to: writer
                )

            } else if fileType == .typeRegular {

                let fileSize = (attributes[.size] as? NSNumber)?.int64Value ?? 0

                try writeEntry(
                    path: entryPath,
                    size: fileSize,
                    isDirectory: false,
                    modificationDate: attributes[.modificationDate] as? Date,
                    permissions: attributes[.posixPermissions] as? NSNumber,
                    to: writer
                )

                try writeFileData(
                    from: itemURL,
                    to: writer,
                    path: entryPath
                )

            } else {
                throw ArchiveError.unsafeEntryPath(entryPath)
            }
        }
    }

    private static func writeEntry(
        path: String,
        size: Int64,
        isDirectory: Bool,
        modificationDate: Date?,
        permissions: NSNumber?,
        to writer: OpaquePointer
    ) throws {

        guard let entry = archive_entry_new() else {
            throw ArchiveError.cannotCreateWriter
        }

        defer {
            archive_entry_free(entry)
        }

        path.withCString { pointer in
            archive_entry_set_pathname_utf8(entry, pointer)
        }

        archive_entry_set_filetype(
            entry,
            isDirectory ? UInt32(0o040000) : UInt32(0o100000)
        )

        let defaultPermissions: mode_t = isDirectory
            ? 0o755
            : 0o644

        archive_entry_set_perm(
            entry,
            permissions.map { mode_t($0.intValue) } ?? defaultPermissions
        )

        archive_entry_set_size(entry, size)

        if let modificationDate {
            archive_entry_set_mtime(
                entry,
                Int(modificationDate.timeIntervalSince1970),
                0
            )
        }

        let status = archive_write_header(writer, entry)

        guard status == ARCHIVE_OK || status == ARCHIVE_WARN else {
            throw ArchiveError.writeFailed(
                message: errorMessage(from: writer)
            )
        }
    }
    
    private static func writeFileData(
        from fileURL: URL,
        to writer: OpaquePointer,
        path: String
    ) throws {

        let handle = try FileHandle(forReadingFrom: fileURL)

        defer {
            try? handle.close()
        }

        while true {

            let data = handle.readData(ofLength: 65_536)

            guard !data.isEmpty else {
                break
            }

            try data.withUnsafeBytes { buffer in

                guard let baseAddress = buffer.baseAddress else {
                    return
                }

                var offset = 0

                while offset < buffer.count {

                    let bytesWritten = archive_write_data(
                        writer,
                        baseAddress.advanced(by: offset),
                        buffer.count - offset
                    )

                    guard bytesWritten > 0 else {
                        throw ArchiveError.writeFailed(
                            message: errorMessage(from: writer)
                        )
                    }

                    offset += Int(bytesWritten)
                }
            }
        }
    }

    private static func errorMessage(
        from archive: OpaquePointer
    ) -> String {

        guard let message = archive_error_string(archive) else {
            return "Unknown libarchive error"
        }

        return String(cString: message)
    }
}
