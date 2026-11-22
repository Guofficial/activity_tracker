namespace WinActivityTracker.Core.Data;

public enum DatabaseOpenState
{
    /// <summary>Encryption is off and the database is a plaintext SQLite file.</summary>
    Plaintext,
    /// <summary>Encryption is on and the key is loaded.</summary>
    Unlocked,
    /// <summary>Encryption is on, but the machine wrapper could not be opened.</summary>
    Locked,
    /// <summary>Encryption is off in settings, but the file on disk is encrypted.</summary>
    DisabledButEncrypted,
    /// <summary>Encryption is on but the sidecar is missing/unreadable.</summary>
    Error
}

/// <summary>
/// Startup preparation: decides whether the database can be opened, migrates
/// a plaintext file to encrypted, and loads the key into the provider.
/// Runs before EF Core opens its first connection.
/// </summary>
public static class DatabaseEncryptionBootstrap
{
    public static DatabaseOpenState Prepare(
        string dbPath,
        bool enabled,
        DatabaseKeyProvider provider,
        Action<string>? warn = null,
        Action<string>? error = null)
    {
        var fileExists = File.Exists(dbPath);
        var encrypted = fileExists && !DatabaseEncryption.IsPlaintextSqlite(dbPath);

        // A disabled-but-encrypted file is still locked: data endpoints must
        // stay closed until the password decrypts it.
        provider.IsEncryptionEnabled = enabled || encrypted;
        provider.Lock();

        if (!enabled)
        {
            if (encrypted)
            {
                error?.Invoke("数据库已加密，但 DatabaseEncryptionEnabled=false。请将其改回 true 后重启。");
                return DatabaseOpenState.DisabledButEncrypted;
            }
            return DatabaseOpenState.Plaintext;
        }

        var keyFile = DatabaseEncryption.LoadKeyFile(dbPath);
        if (keyFile == null)
        {
            error?.Invoke("数据库加密已启用，但找不到有效的密钥侧车文件（.wta-key）。");
            return DatabaseOpenState.Error;
        }

        var identity = DatabaseEncryption.ReadMachineIdentity();
        if (identity.HasAny)
        {
            warn?.Invoke($"机器标识可用: {identity.Parts}。");
        }
        else
        {
            warn?.Invoke("无法读取 MachineGuid 和系统卷 GUID；本次只能通过密码解锁。");
        }

        if (!DatabaseEncryption.TryUnlockWithMachine(keyFile, identity, out var key))
        {
            provider.Lock();
            return DatabaseOpenState.Locked;
        }

        // A previous run may have been killed between rekey and cleanup.
        if (!DatabaseEncryption.ReconcileInterruptedMigration(dbPath, key))
        {
            // The backup was restored to plaintext; retry the migration below.
        }

        if (File.Exists(dbPath) && DatabaseEncryption.IsPlaintextSqlite(dbPath))
        {
            try
            {
                DatabaseEncryption.EncryptInPlace(dbPath, key);
                warn?.Invoke("数据库已加密（一次性迁移完成）。");
            }
            catch (Exception ex)
            {
                error?.Invoke($"数据库加密迁移失败: {ex.Message}");
                return DatabaseOpenState.Error;
            }
        }

        // Do not run PRAGMA integrity_check on every start: it reads the whole
        // file. ReconcileInterruptedMigration and CompleteUnlock verify only
        // after a migration/unlock where a partial write is possible.
        provider.Unlock(key);
        return DatabaseOpenState.Unlocked;
    }

    /// <summary>
    /// Called after a successful password unlock. Encrypts a still-plaintext
    /// database (first enable) and restores the machine wrapper.
    /// </summary>
    public static bool CompleteUnlock(
        string dbPath,
        DatabaseEncryption.DatabaseKeyFile keyFile,
        byte[] key,
        DatabaseKeyProvider provider,
        Action<string>? warn = null)
    {
        if (File.Exists(dbPath) && DatabaseEncryption.IsPlaintextSqlite(dbPath))
        {
            try
            {
                DatabaseEncryption.EncryptInPlace(dbPath, key);
            }
            catch (Exception ex)
            {
                warn?.Invoke($"数据库加密迁移失败: {ex.Message}");
                return false;
            }
        }

        // A brand-new database has no file yet; EnsureCreated will create it
        // encrypted after this returns.
        if (File.Exists(dbPath) && !DatabaseEncryption.VerifyIntegrity(dbPath, key))
        {
            warn?.Invoke("数据库完整性检查失败，未解锁。");
            return false;
        }

        var identity = DatabaseEncryption.ReadMachineIdentity();
        DatabaseEncryption.TryAddMachineWrapper(keyFile, key, identity);
        DatabaseEncryption.SaveKeyFile(dbPath, keyFile);

        provider.IsEncryptionEnabled = true;
        provider.Unlock(key);
        return true;
    }
}
