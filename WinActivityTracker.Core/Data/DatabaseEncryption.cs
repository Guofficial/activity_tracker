using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using Microsoft.Win32;

namespace WinActivityTracker.Core.Data;

/// <summary>
/// Page-level database encryption (SQLite3MC, ChaCha20-Poly1305; the
/// SQLCipher-compatible AES-CBC mode is available by changing CipherName).
///
/// Key hierarchy:
///   K             32 random bytes, never derived, never stored in plaintext
///   sidecar       activity.db.wta-key, JSON with AES-GCM wrapped copies of K
///     machine     HKDF(machine identity)   → silent unlock on the same machine
///     password    PBKDF2(password)        → after a hardware/reinstall change
///     recovery    PBKDF2(recovery code)   → last resort
///
/// The machine identity is MachineGuid (a random 128-bit value stored outside
/// the data directory) plus the system volume's GUID (equal to the GPT
/// partition GUID). Fingerprint values themselves are never written to the
/// sidecar; only the set of components that were used at creation time is
/// recorded, so a component that was unavailable at creation is never
/// retroactively added.
/// </summary>
public static partial class DatabaseEncryption
{
    public const string SidecarSuffix = ".wta-key";
    public const string MigrationMarkerSuffix = ".wta-migrating";
    public const string PlaintextBackupSuffix = ".pre-encryption.bak";
    public const string CipherName = "chacha20";
    public const string CipherPragma = "PRAGMA cipher='chacha20';";
    public const int KeySize = 32;
    public const int PasswordIterations = 600_000;
    public const int SidecarVersion = 1;

    private static readonly byte[] MachineInfo = Encoding.UTF8.GetBytes("WinActivityTracker.DatabaseKey.Machine.v1");
    private static readonly byte[] PasswordInfo = Encoding.UTF8.GetBytes("WinActivityTracker.DatabaseKey.Password.v1");
    private static readonly byte[] RecoveryInfo = Encoding.UTF8.GetBytes("WinActivityTracker.DatabaseKey.Recovery.v1");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
    };

    public static string SidecarPath(string dbPath) => dbPath + SidecarSuffix;
    public static string MigrationMarkerPath(string dbPath) => dbPath + MigrationMarkerSuffix;
    public static string PlaintextBackupPath(string dbPath) => dbPath + PlaintextBackupSuffix;

    public static string KeyPragma(ReadOnlySpan<byte> key) =>
        $"PRAGMA key = \"x'{Convert.ToHexString(key)}'\";";

    /// <summary>
    /// First statements on every connection to an encrypted database.
    /// The cipher must be selected before the key.
    /// </summary>
    public static string ConnectionPragmas(ReadOnlySpan<byte> key) =>
        CipherPragma + " " + KeyPragma(key);

    public static byte[] NewKey() => RandomNumberGenerator.GetBytes(KeySize);

    /// <summary>
    /// A plaintext SQLite database always starts with this 16-byte header.
    /// Encrypted SQLite3MC/SQLCipher databases never do.
    /// </summary>
    public static bool IsPlaintextSqlite(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            Span<byte> header = stackalloc byte[16];
            if (fs.Read(header) != header.Length) return false;
            return header.SequenceEqual("SQLite format 3\0"u8);
        }
        catch (FileNotFoundException)
        {
            return false;
        }
    }

    // ===== machine identity =====

    [Flags]
    public enum FingerprintPart
    {
        None = 0,
        MachineGuid = 1,
        VolumeGuid = 2
    }

    public sealed record MachineIdentity(string? MachineGuid, string? VolumeGuid)
    {
        public FingerprintPart Parts =>
            (string.IsNullOrWhiteSpace(MachineGuid) ? FingerprintPart.None : FingerprintPart.MachineGuid) |
            (string.IsNullOrWhiteSpace(VolumeGuid) ? FingerprintPart.None : FingerprintPart.VolumeGuid);

        public bool HasAny => Parts != FingerprintPart.None;
    }

    public static MachineIdentity ReadMachineIdentity()
    {
        string? machineGuid = null;
        try
        {
            machineGuid = Registry.GetValue(
                @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography",
                "MachineGuid", null) as string;
        }
        catch { /* treated as unavailable */ }

        string? volumeGuid = null;
        try
        {
            var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var root = Path.GetPathRoot(windows);
            if (!string.IsNullOrEmpty(root))
            {
                var buffer = new StringBuilder(128);
                if (GetVolumeNameForVolumeMountPointW(root, buffer, buffer.Capacity))
                    volumeGuid = ExtractGuid(buffer.ToString());
            }
        }
        catch { /* treated as unavailable */ }

        return new MachineIdentity(NormalizeGuid(machineGuid), NormalizeGuid(volumeGuid));
    }

    private static string? NormalizeGuid(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        return Guid.TryParse(value, out var guid) ? guid.ToString("D") : value.Trim().ToLowerInvariant();
    }

    private static string? ExtractGuid(string volumeName)
    {
        var match = GuidPattern().Match(volumeName);
        return match.Success ? NormalizeGuid(match.Groups[1].Value) : null;
    }

    [GeneratedRegex(@"\{([0-9a-fA-F-]{36})\}")]
    private static partial Regex GuidPattern();

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode,
        SetLastError = true)]
    private static extern bool GetVolumeNameForVolumeMountPointW(
        string volumeMountPoint, StringBuilder volumeName, int bufferLength);

    private static string BuildMachineMaterial(FingerprintPart parts, string? machineGuid, string? volumeGuid)
    {
        var sb = new StringBuilder();
        if ((parts & FingerprintPart.MachineGuid) != 0)
            sb.Append("mg=").Append(machineGuid);
        if ((parts & FingerprintPart.VolumeGuid) != 0)
        {
            if (sb.Length > 0) sb.Append('|');
            sb.Append("vol=").Append(volumeGuid);
        }
        return sb.ToString();
    }

    // ===== sidecar model =====

    public sealed class KeyWrap
    {
        /// <summary>"machine", "password" or "recovery".</summary>
        public string Kind { get; set; } = "";
        /// <summary>Machine components used, e.g. "MachineGuid,VolumeGuid". Null for password/recovery.</summary>
        public string? Parts { get; set; }
        public int Iterations { get; set; }
        public string Salt { get; set; } = "";
        public string Nonce { get; set; } = "";
        public string Tag { get; set; } = "";
        public string Wrapped { get; set; } = "";
    }

    public sealed class DatabaseKeyFile
    {
        public int Version { get; set; } = SidecarVersion;
        public string Cipher { get; set; } = CipherName;
        public DateTime CreatedUtc { get; set; }
        public DateTime UpdatedUtc { get; set; }
        /// <summary>
        /// Machine components that are allowed to be used for wrapping on this
        /// database. Frozen at creation: a component that was unavailable then
        /// (for example MachineGuid) is never added later, even if it becomes
        /// readable.
        /// </summary>
        public string? AllowedParts { get; set; }
        public KeyWrap? Machine { get; set; }
        public KeyWrap? Password { get; set; }
        public KeyWrap? Recovery { get; set; }
    }

    public static DatabaseKeyFile? LoadKeyFile(string dbPath)
    {
        var path = SidecarPath(dbPath);
        if (!File.Exists(path)) return null;
        try
        {
            var file = JsonSerializer.Deserialize<DatabaseKeyFile>(File.ReadAllText(path), JsonOptions);
            if (file == null || file.Version != SidecarVersion) return null;
            if (!string.Equals(file.Cipher, CipherName, StringComparison.OrdinalIgnoreCase)) return null;
            return file;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    public static void SaveKeyFile(string dbPath, DatabaseKeyFile file)
    {
        file.UpdatedUtc = DateTime.UtcNow;
        var path = SidecarPath(dbPath);
        var tmp = path + ".tmp";
        var json = JsonSerializer.Serialize(file, JsonOptions);
        File.WriteAllText(tmp, json, new UTF8Encoding(false));
        File.Move(tmp, path, overwrite: true);
    }

    // ===== create / wrap / unwrap =====

    public static DatabaseKeyFile CreateKeyFile(byte[] key, string password, string? recoveryCode)
    {
        var file = new DatabaseKeyFile
        {
            CreatedUtc = DateTime.UtcNow,
            Password = WrapWithPassword(key, password, PasswordInfo, "password", PasswordIterations)
        };
        if (!string.IsNullOrWhiteSpace(recoveryCode))
            file.Recovery = WrapWithPassword(key, NormalizeRecoveryCode(recoveryCode), RecoveryInfo, "recovery", PasswordIterations);
        return file;
    }

    /// <summary>
    /// Adds or replaces the machine wrapper. Call after a successful password
    /// unlock (hardware change) to restore silent startup.
    /// </summary>
    public static bool TryAddMachineWrapper(DatabaseKeyFile file, byte[] key, MachineIdentity identity)
    {
        // Never widen the component set that was allowed at creation time.
        var allowed = ParseParts(file.AllowedParts)
            ?? ParseParts(file.Machine?.Parts)
            ?? identity.Parts;
        var parts = allowed & identity.Parts;
        if (parts == FingerprintPart.None) return false;

        var salt = RandomNumberGenerator.GetBytes(32);
        var kek = HKDF.DeriveKey(HashAlgorithmName.SHA256,
            Encoding.UTF8.GetBytes(BuildMachineMaterial(parts, identity.MachineGuid, identity.VolumeGuid)),
            KeySize, salt, MachineInfo);

        var (nonce, tag, wrapped) = AesGcmWrap(kek, key, MachineInfo);
        file.Machine = new KeyWrap
        {
            Kind = "machine",
            Parts = parts.ToString(),
            Salt = Convert.ToBase64String(salt),
            Nonce = Convert.ToBase64String(nonce),
            Tag = Convert.ToBase64String(tag),
            Wrapped = Convert.ToBase64String(wrapped)
        };
        return true;
    }

    public static bool TryUnlockWithMachine(DatabaseKeyFile file, MachineIdentity identity, out byte[] key)
    {
        key = [];
        var wrap = file.Machine;
        if (wrap == null || !string.Equals(wrap.Kind, "machine", StringComparison.Ordinal))
            return false;

        if (!Enum.TryParse<FingerprintPart>(wrap.Parts, ignoreCase: true, out var parts)
            || parts == FingerprintPart.None)
            return false;

        // A component that was used at creation and is unreadable now is a
        // verification failure, not a permission to fall back.
        if ((parts & FingerprintPart.MachineGuid) != 0 && string.IsNullOrWhiteSpace(identity.MachineGuid))
            return false;
        if ((parts & FingerprintPart.VolumeGuid) != 0 && string.IsNullOrWhiteSpace(identity.VolumeGuid))
            return false;

        var kek = HKDF.DeriveKey(HashAlgorithmName.SHA256,
            Encoding.UTF8.GetBytes(BuildMachineMaterial(parts, identity.MachineGuid, identity.VolumeGuid)),
            KeySize, Convert.FromBase64String(wrap.Salt), MachineInfo);

        return TryAesGcmUnwrap(kek, wrap, MachineInfo, out key);
    }

    public static bool TryUnlockWithPassword(DatabaseKeyFile file, string password, out byte[] key)
        => TryUnlockWithKdf(file.Password, password, PasswordInfo, out key);

    public static bool TryUnlockWithRecovery(DatabaseKeyFile file, string recoveryCode, out byte[] key)
        => TryUnlockWithKdf(file.Recovery, NormalizeRecoveryCode(recoveryCode), RecoveryInfo, out key);

    private static bool TryUnlockWithKdf(KeyWrap? wrap, string secret, byte[] info, out byte[] key)
    {
        key = [];
        if (wrap == null || !string.Equals(wrap.Kind, "pbkdf2-sha512", StringComparison.Ordinal))
            return false;
        if (string.IsNullOrEmpty(secret)) return false;

        try
        {
            var kek = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(secret), Convert.FromBase64String(wrap.Salt),
                wrap.Iterations <= 0 ? PasswordIterations : wrap.Iterations,
                HashAlgorithmName.SHA512, KeySize);
            return TryAesGcmUnwrap(kek, wrap, info, out key);
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static KeyWrap WrapWithPassword(byte[] key, string secret, byte[] info, string kind, int iterations)
    {
        var salt = RandomNumberGenerator.GetBytes(32);
        var kek = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(secret), salt, iterations, HashAlgorithmName.SHA512, KeySize);
        var (nonce, tag, wrapped) = AesGcmWrap(kek, key, info);
        return new KeyWrap
        {
            Kind = "pbkdf2-sha512",
            Iterations = iterations,
            Salt = Convert.ToBase64String(salt),
            Nonce = Convert.ToBase64String(nonce),
            Tag = Convert.ToBase64String(tag),
            Wrapped = Convert.ToBase64String(wrapped)
        };
    }

    private static (byte[] Nonce, byte[] Tag, byte[] Wrapped) AesGcmWrap(byte[] kek, byte[] key, byte[] info)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var wrapped = new byte[key.Length];
        using var gcm = new AesGcm(kek, 16);
        gcm.Encrypt(nonce, key, wrapped, tag, info);
        CryptographicOperations.ZeroMemory(kek);
        return (nonce, tag, wrapped);
    }

    private static bool TryAesGcmUnwrap(byte[] kek, KeyWrap wrap, byte[] info, out byte[] key)
    {
        key = [];
        try
        {
            var wrapped = Convert.FromBase64String(wrap.Wrapped);
            var plain = new byte[wrapped.Length];
            using var gcm = new AesGcm(kek, 16);
            gcm.Decrypt(Convert.FromBase64String(wrap.Nonce), wrapped,
                Convert.FromBase64String(wrap.Tag), plain, info);
            key = plain;
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (FormatException)
        {
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    // ===== recovery code =====

    // Crockford Base32: no I, L, O, U; 20 random bytes → 32 characters.
    private const string RecoveryAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    public static string NewRecoveryCode()
    {
        var bytes = RandomNumberGenerator.GetBytes(20);
        var sb = new StringBuilder(32);
        var buffer = 0;
        var bits = 0;
        foreach (var b in bytes)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                sb.Append(RecoveryAlphabet[(buffer >> bits) & 31]);
            }
        }
        if (bits > 0) sb.Append(RecoveryAlphabet[(buffer << (5 - bits)) & 31]);

        var raw = sb.ToString();
        return string.Join('-', Enumerable.Range(0, raw.Length / 4).Select(i => raw.Substring(i * 4, 4)));
    }

    public static string NormalizeRecoveryCode(string code)
    {
        if (string.IsNullOrEmpty(code)) return "";
        var chars = code.ToUpperInvariant()
            .Where(c => char.IsLetterOrDigit(c))
            .Select(c => c switch { 'O' => '0', 'I' => '1', 'L' => '1', _ => c })
            .ToArray();
        return new string(chars);
    }

    public static bool IsWellFormedRecoveryCode(string normalized) =>
        normalized.Length == 32 && normalized.All(c => RecoveryAlphabet.Contains(c));

    private static FingerprintPart? ParseParts(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        return Enum.TryParse<FingerprintPart>(value, ignoreCase: true, out var parts) ? parts : null;
    }

    // ===== in-place migration =====

    private static SqliteConnection OpenRaw(string dbPath) =>
        new($"Data Source={dbPath};Mode=ReadWrite;Pooling=False");

    private static void Execute(SqliteConnection connection, string sql)
    {
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        command.ExecuteNonQuery();
    }

    private static string? Scalar(SqliteConnection connection, string sql)
    {
        using var command = connection.CreateCommand();
        command.CommandText = sql;
        return command.ExecuteScalar()?.ToString();
    }

    /// <summary>
    /// Encrypts a plaintext database in place. Must run before any other
    /// connection is open. Keeps a plaintext backup only for the duration of
    /// the migration; the bootstrap deletes it after verification.
    /// </summary>
    public static void EncryptInPlace(string dbPath, byte[] key)
    {
        if (!File.Exists(dbPath)) return;
        if (!IsPlaintextSqlite(dbPath))
            return; // already encrypted

        var backup = PlaintextBackupPath(dbPath);
        var marker = MigrationMarkerPath(dbPath);

        // Merge the WAL into the main file first. A stale -wal cannot be
        // carried across a rekey.
        using (var connection = OpenRaw(dbPath))
        {
            connection.Open();
            Execute(connection, "PRAGMA journal_mode=DELETE;");
        }

        File.Copy(dbPath, backup, overwrite: true);
        File.WriteAllText(marker, DateTime.UtcNow.ToString("o"));

        try
        {
            using (var connection = OpenRaw(dbPath))
            {
                connection.Open();
                Execute(connection, CipherPragma);
                Execute(connection, $"PRAGMA rekey = \"x'{Convert.ToHexString(key)}'\";");
            }

            if (!VerifyIntegrity(dbPath, key))
                throw new InvalidOperationException("Encrypted database failed integrity_check.");
            if (IsPlaintextSqlite(dbPath))
                throw new InvalidOperationException("Database is still plaintext after rekey.");

            // The plaintext backup is a copy-attack hole; it may only exist
            // for the duration of the rekey.
            if (File.Exists(backup)) File.Delete(backup);
            if (File.Exists(marker)) File.Delete(marker);
        }
        catch
        {
            RestorePlaintextBackup(dbPath);
            throw;
        }
    }

    /// <summary>
    /// Decrypts an encrypted database in place (used when the feature is
    /// turned off). The caller deletes the sidecar afterwards.
    /// </summary>
    public static void DecryptInPlace(string dbPath, byte[] key)
    {
        if (!File.Exists(dbPath)) return;
        if (IsPlaintextSqlite(dbPath)) return;

        // A rekey needs to rewrite every page; a live WAL or a pooled
        // connection would keep it from taking the exclusive lock.
        SqliteConnection.ClearAllPools();
        using (var connection = OpenRaw(dbPath))
        {
            connection.Open();
            Execute(connection, ConnectionPragmas(key));
            Execute(connection, "PRAGMA journal_mode=DELETE;");
            Execute(connection, "PRAGMA rekey = '';");
        }

        if (!IsPlaintextSqlite(dbPath))
            throw new InvalidOperationException("Database is still encrypted after rekey=''.");
    }

    public static bool VerifyIntegrity(string dbPath, byte[]? key)
    {
        try
        {
            using var connection = OpenRawReadOnly(dbPath);
            connection.Open();
            if (key != null) Execute(connection, ConnectionPragmas(key));
            return string.Equals(Scalar(connection, "PRAGMA integrity_check;"), "ok",
                StringComparison.OrdinalIgnoreCase);
        }
        catch (SqliteException)
        {
            return false;
        }
    }

    private static SqliteConnection OpenRawReadOnly(string dbPath) =>
        new($"Data Source={dbPath};Mode=ReadOnly;Pooling=False");

    public static void RestorePlaintextBackup(string dbPath)
    {
        var backup = PlaintextBackupPath(dbPath);
        var marker = MigrationMarkerPath(dbPath);
        if (File.Exists(backup))
        {
            File.Copy(backup, dbPath, overwrite: true);
            File.Delete(backup);
        }
        if (File.Exists(marker)) File.Delete(marker);
    }

    /// <summary>
    /// Finishes an interrupted migration:
    ///  - encrypted + integrity ok  → the previous rekey completed; drop the backup
    ///  - plaintext + backup/marker → restore is already done by the caller; retry
    ///  - corrupt                  → restore the plaintext backup
    /// Returns true when the database is encrypted and usable.
    /// </summary>
    public static bool ReconcileInterruptedMigration(string dbPath, byte[]? key)
    {
        var marker = MigrationMarkerPath(dbPath);
        var backup = PlaintextBackupPath(dbPath);
        if (!File.Exists(marker) && !File.Exists(backup)) return !IsPlaintextSqlite(dbPath);

        if (!IsPlaintextSqlite(dbPath) && key != null && VerifyIntegrity(dbPath, key))
        {
            if (File.Exists(marker)) File.Delete(marker);
            if (File.Exists(backup)) File.Delete(backup);
            return true;
        }

        if (File.Exists(backup))
        {
            File.Copy(backup, dbPath, overwrite: true);
            File.Delete(backup);
        }
        if (File.Exists(marker)) File.Delete(marker);
        return false;
    }
}
