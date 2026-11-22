using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using WinActivityTracker.Core.Data;
using WinActivityTracker.Core.Services;

namespace WinActivityTracker.Service;

public enum DatabaseUnlockResult
{
    Success,
    IncorrectSecret,
    NotLocked,
    Misconfigured,
    Failed
}

/// <summary>
/// Owns the password/recovery unlock flow. The tracker host is deliberately
/// not started while the database is locked, so no tracker holds stale
/// in-memory state across the pause; UnlockAsync starts it after the key and
/// schema are ready.
/// </summary>
public sealed class DatabaseUnlockService
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private IServiceProvider? _services;
    private IHost? _host;
    private string _dbPath = "";
    private bool _hostStarted;
    private int _failures;

    public string DbPath => _dbPath;
    public bool HostStarted => _hostStarted;

    /// <summary>Called by Program.cs when the host was started without an unlock.</summary>
    public void MarkHostStarted() => _hostStarted = true;

    public void Attach(IServiceProvider services, IHost host, string dbPath)
    {
        _services = services;
        _host = host;
        _dbPath = dbPath;
    }

    public async Task<DatabaseUnlockResult> UnlockAsync(
        string? password, string? recoveryCode, CancellationToken cancellationToken = default)
    {
        if (_services == null || _host == null) return DatabaseUnlockResult.Misconfigured;

        await _gate.WaitAsync(cancellationToken);
        try
        {
            var keys = _services.GetRequiredService<DatabaseKeyProvider>();
            var settings = _services.GetRequiredService<SettingsService>();
            var keyFile = DatabaseEncryption.LoadKeyFile(_dbPath);
            if (keyFile == null) return DatabaseUnlockResult.Misconfigured;

            byte[] key;
            var unlocked = !string.IsNullOrEmpty(password)
                ? DatabaseEncryption.TryUnlockWithPassword(keyFile, password, out key)
                : DatabaseEncryption.TryUnlockWithRecovery(keyFile, recoveryCode ?? "", out key);

            if (!unlocked)
            {
                // A correct password is never rejected by an earlier failure;
                // only the failed attempt is slowed down. The PBKDF2 cost is
                // the real rate limit for same-user callers.
                _failures++;
                await Task.Delay(Math.Min(3000, 250 * _failures), cancellationToken);
                return DatabaseUnlockResult.IncorrectSecret;
            }

            var decryptPending = !settings.Settings.DatabaseEncryptionEnabled;
            if (decryptPending)
            {
                try
                {
                    DatabaseEncryption.DecryptInPlace(_dbPath, key);
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"Database decryption failed: {ex.Message}");
                    CryptographicOperations.ZeroMemory(key);
                    return DatabaseUnlockResult.Failed;
                }

                CryptographicOperations.ZeroMemory(key);
                var sidecar = DatabaseEncryption.SidecarPath(_dbPath);
                if (File.Exists(sidecar)) File.Delete(sidecar);
                keys.IsEncryptionEnabled = false;
                keys.Lock();
            }
            else
            {
                if (!DatabaseEncryptionBootstrap.CompleteUnlock(
                        _dbPath, keyFile, key, keys, warn: Console.WriteLine))
                {
                    CryptographicOperations.ZeroMemory(key);
                    return DatabaseUnlockResult.Failed;
                }
                // CompleteUnlock stored this array in the provider; ownership moved.
            }

            await ProgramStartup.InitializeDatabase(_services);

            if (!_hostStarted)
            {
                try
                {
                    await _host.StartAsync(cancellationToken);
                    _hostStarted = true;
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"Failed to start trackers after unlock: {ex.Message}");
                    return DatabaseUnlockResult.Failed;
                }
            }

            _failures = 0;
            return DatabaseUnlockResult.Success;
        }
        finally
        {
            _gate.Release();
        }
    }

    public static async Task<(bool Ok, string? RecoveryCode, string? Error)> EnableAsync(
        IServiceProvider services, string dbPath, string password, CancellationToken cancellationToken = default)
    {
        if (password.Length < 8)
            return (false, null, "passwordTooShort");

        var settings = services.GetRequiredService<SettingsService>();
        if (settings.Settings.DatabaseEncryptionEnabled)
            return (false, null, "alreadyEnabled");
        if (File.Exists(DatabaseEncryption.SidecarPath(dbPath)))
            return (false, null, "sidecarExists");
        if (File.Exists(dbPath) && !DatabaseEncryption.IsPlaintextSqlite(dbPath))
            return (false, null, "databaseAlreadyEncrypted");

        var key = DatabaseEncryption.NewKey();
        var recoveryCode = DatabaseEncryption.NewRecoveryCode();
        var identity = DatabaseEncryption.ReadMachineIdentity();
        var keyFile = DatabaseEncryption.CreateKeyFile(key, password, recoveryCode);
        keyFile.AllowedParts = identity.Parts.ToString();
        DatabaseEncryption.TryAddMachineWrapper(keyFile, key, identity);
        DatabaseEncryption.SaveKeyFile(dbPath, keyFile);
        CryptographicOperations.ZeroMemory(key);

        using var doc = JsonDocument.Parse("{\"databaseEncryptionEnabled\":true}");
        settings.Update(doc.RootElement);

        await Task.CompletedTask;
        return (true, recoveryCode, null);
    }

    public static (bool Ok, string? Error) Disable(IServiceProvider services, string dbPath, string password)
    {
        var settings = services.GetRequiredService<SettingsService>();
        if (!settings.Settings.DatabaseEncryptionEnabled)
            return (false, "notEnabled");

        var keyFile = DatabaseEncryption.LoadKeyFile(dbPath);
        if (keyFile == null)
        {
            // No sidecar and no encryption: just clear the flag.
            using var doc = JsonDocument.Parse("{\"databaseEncryptionEnabled\":false}");
            settings.Update(doc.RootElement);
            return (true, null);
        }

        if (!DatabaseEncryption.TryUnlockWithPassword(keyFile, password, out var key))
            return (false, "incorrectPassword");
        CryptographicOperations.ZeroMemory(key);

        // Encryption was enabled but the app has not restarted/migrated yet:
        // there is nothing to decrypt later, so drop the sidecar now.
        if (!File.Exists(dbPath) || DatabaseEncryption.IsPlaintextSqlite(dbPath))
        {
            var sidecar = DatabaseEncryption.SidecarPath(dbPath);
            if (File.Exists(sidecar)) File.Delete(sidecar);
        }

        using var disable = JsonDocument.Parse("{\"databaseEncryptionEnabled\":false}");
        settings.Update(disable.RootElement);
        return (true, null);
    }
}
