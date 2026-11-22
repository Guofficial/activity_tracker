using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace WinActivityTracker.Core.Data;

/// <summary>
/// Applies PRAGMA cipher + PRAGMA key on every EF Core connection open.
/// Runs before any command because ConnectionOpened fires immediately after
/// the underlying SQLite connection is opened.
/// </summary>
public sealed class SqliteKeyInterceptor(DatabaseKeyProvider keys) : DbConnectionInterceptor
{
    public override void ConnectionOpened(DbConnection connection, ConnectionEndEventData eventData) =>
        Apply(connection);

    public override Task ConnectionOpenedAsync(DbConnection connection,
        ConnectionEndEventData eventData, CancellationToken cancellationToken = default)
    {
        Apply(connection);
        return Task.CompletedTask;
    }

    private void Apply(DbConnection connection)
    {
        if (!keys.IsEncryptionEnabled) return;
        var key = keys.Key;
        if (key == null) return;

        using var command = connection.CreateCommand();
        command.CommandText = DatabaseEncryption.ConnectionPragmas(key);
        command.ExecuteNonQuery();
    }
}
