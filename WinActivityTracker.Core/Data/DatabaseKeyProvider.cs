using System.Security.Cryptography;

namespace WinActivityTracker.Core.Data;

/// <summary>
/// Holds the unwrapped database key for the lifetime of the process.
/// The key is never written to disk. When the app starts with an encrypted
/// database and the machine wrapper cannot be opened, this stays empty and
/// the database is locked until the Web UI supplies the password.
/// </summary>
public sealed class DatabaseKeyProvider
{
    private readonly object _gate = new();
    private byte[]? _key;

    /// <summary>True when the database file on disk is encrypted.</summary>
    public bool IsEncryptionEnabled { get; set; }

    public bool IsUnlocked
    {
        get { lock (_gate) return _key != null; }
    }

    /// <summary>True when an encrypted database exists but no key is loaded.</summary>
    public bool IsLocked => IsEncryptionEnabled && !IsUnlocked;

    /// <summary>
    /// The raw key. Do not mutate the returned array. The interceptor only
    /// reads it while opening a connection.
    /// </summary>
    public byte[]? Key
    {
        get { lock (_gate) return _key; }
    }

    public void Unlock(byte[] key)
    {
        lock (_gate)
        {
            if (_key != null) CryptographicOperations.ZeroMemory(_key);
            _key = key;
        }
    }

    public void Lock()
    {
        lock (_gate)
        {
            if (_key != null) CryptographicOperations.ZeroMemory(_key);
            _key = null;
        }
    }
}
