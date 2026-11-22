using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Data.Sqlite;
using Microsoft.Win32.SafeHandles;

namespace WinActivityTracker.Core.Data;

public sealed record DatabaseCompressionResult(bool? Enabled, bool Changed, string? Reason = null);

/// <summary>
/// Best-effort NTFS compression of the main database, before SQLite opens it.
/// Leaves the directory and WAL/SHM files alone: WAL commits remain sequential
/// uncompressed writes unless the user already enabled directory compression.
/// The logical file remains a standard SQLite database (including after VACUUM).
/// </summary>
public static class DatabaseCompression
{
    public const string EnvironmentVariable = "WTA_DB_COMPRESSION";

    public static bool IsEnabledByDefault(string? value) =>
        value?.Trim() is not "0" && !string.Equals(value?.Trim(), "false", StringComparison.OrdinalIgnoreCase);

    public static DatabaseCompressionResult TryConfigure(string connectionString, bool enabled = true)
    {
        var options = new SqliteConnectionStringBuilder(connectionString);
        var path = options.DataSource;
        // Do not turn in-memory/temporary databases or SQLite URI names into files.
        if (!OperatingSystem.IsWindows() || options.Mode is SqliteOpenMode.Memory or SqliteOpenMode.ReadOnly
            || string.IsNullOrEmpty(path) || path == ":memory:"
            || path.StartsWith("file:", StringComparison.OrdinalIgnoreCase))
            return new(null, false, "Not a writable Windows database file.");

        try
        {
            // An exclusive handle avoids converting a database another process
            // already has open. No truncation, copying, or directory attribute changes.
            using var handle = File.OpenHandle(path,
                options.Mode == SqliteOpenMode.ReadWriteCreate ? FileMode.OpenOrCreate : FileMode.Open,
                FileAccess.ReadWrite, FileShare.None);
            if (!GetCompression(handle, 0x0009003C, IntPtr.Zero, 0,
                    out ushort current, sizeof(ushort), out _, IntPtr.Zero))
                return Failure();

            if ((current != 0) == enabled)
                return new(enabled, false);

            ushort format = enabled ? (ushort)1 : (ushort)0; // DEFAULT (LZNT1) / NONE
            if (!SetCompression(handle, 0x0009C040, ref format, sizeof(ushort),
                    IntPtr.Zero, 0, out _, IntPtr.Zero))
                return Failure();

            return new(enabled, true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            // Compression is optional; ordinary SQLite startup reports any actual
            // database access error. Unsupported volumes must still work normally.
            return new(null, false, ex.Message);
        }
    }

    private static DatabaseCompressionResult Failure() =>
        new(null, false, new Win32Exception(Marshal.GetLastWin32Error()).Message);

    [DllImport("kernel32.dll", EntryPoint = "DeviceIoControl", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetCompression(SafeFileHandle handle, uint controlCode,
        IntPtr input, int inputSize, out ushort output, int outputSize,
        out uint bytesReturned, IntPtr overlapped);

    [DllImport("kernel32.dll", EntryPoint = "DeviceIoControl", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetCompression(SafeFileHandle handle, uint controlCode,
        ref ushort input, int inputSize, IntPtr output, int outputSize,
        out uint bytesReturned, IntPtr overlapped);
}
