using WinActivityTracker.Core.Data;
using WinActivityTracker.Core.Services;

namespace WinActivityTracker.Service.Api;

public static class EncryptionEndpoints
{
    public static void MapEncryptionEndpoints(this WebApplication app)
    {
        app.MapGet("/api/encryption/status", GetStatus);
        app.MapPost("/api/encryption/unlock", Unlock);
        app.MapPost("/api/encryption/enable", Enable);
        app.MapPost("/api/encryption/disable", Disable);
    }

    private static IResult GetStatus(
        DatabaseKeyProvider keys, SettingsService settings, DatabaseUnlockService unlock)
    {
        var identity = DatabaseEncryption.ReadMachineIdentity();
        var keyFile = DatabaseEncryption.LoadKeyFile(unlock.DbPath);
        return Results.Ok(new
        {
            enabled = settings.Settings.DatabaseEncryptionEnabled,
            encryptionActive = keys.IsEncryptionEnabled,
            locked = keys.IsLocked,
            hostStarted = unlock.HostStarted,
            machineGuidAvailable = identity.MachineGuid != null,
            volumeGuidAvailable = identity.VolumeGuid != null,
            allowedParts = keyFile?.AllowedParts,
            passwordConfigured = keyFile?.Password != null,
            recoveryConfigured = keyFile?.Recovery != null
        });
    }

    private static async Task<IResult> Unlock(
        UnlockRequest request, DatabaseUnlockService unlock, CancellationToken cancellationToken)
    {
        var result = await unlock.UnlockAsync(request.Password, request.RecoveryCode, cancellationToken);
        return result switch
        {
            DatabaseUnlockResult.Success => Results.Ok(new { ok = true }),
            DatabaseUnlockResult.NotLocked => Results.Ok(new { ok = true }),
            DatabaseUnlockResult.IncorrectSecret =>
                Results.Json(new { code = "incorrectSecret" }, statusCode: StatusCodes.Status401Unauthorized),
            DatabaseUnlockResult.Misconfigured =>
                Results.Json(new { code = "misconfigured" }, statusCode: StatusCodes.Status500InternalServerError),
            _ => Results.Json(new { code = "failed" }, statusCode: StatusCodes.Status500InternalServerError)
        };
    }

    private static async Task<IResult> Enable(
        EnableRequest request, DatabaseUnlockService unlock, IServiceProvider services)
    {
        var result = await DatabaseUnlockService.EnableAsync(
            services, unlock.DbPath, request.Password ?? string.Empty);
        if (!result.Ok)
            return Results.BadRequest(new { code = result.Error });

        return Results.Ok(new
        {
            ok = true,
            restartRequired = true,
            recoveryCode = result.RecoveryCode
        });
    }

    private static IResult Disable(
        DisableRequest request, DatabaseUnlockService unlock, IServiceProvider services)
    {
        var result = DatabaseUnlockService.Disable(
            services, unlock.DbPath, request.Password ?? string.Empty);
        if (!result.Ok)
            return Results.BadRequest(new { code = result.Error });

        return Results.Ok(new { ok = true, restartRequired = true });
    }

    public sealed record UnlockRequest(string? Password, string? RecoveryCode);
    public sealed record EnableRequest(string? Password);
    public sealed record DisableRequest(string? Password);
}
