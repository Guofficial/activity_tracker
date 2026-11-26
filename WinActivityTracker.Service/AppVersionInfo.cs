using System.Reflection;

namespace WinActivityTracker.Service;

/// <summary>
/// Reads build version and publish-time git commit metadata embedded into the
/// service assembly (<c>AssemblyMetadata("GitCommit")</c> and
/// <c>AssemblyInformationalVersion</c>). Works in framework-dependent,
/// self-contained, trimmed, and single-file Release builds without relying on
/// <see cref="Assembly.Location"/> or external <c>git</c> executables.
/// </summary>
public sealed record AppVersionInfo(
    string Version,
    string InformationalVersion,
    string? GitCommit,
    bool Dirty)
{
    public const string GitCommitMetadataKey = "GitCommit";
    private const string DirtySuffix = ".dirty";

    private static readonly Lazy<AppVersionInfo> CurrentLazy =
        new(() => ReadFrom(typeof(AppVersionInfo).Assembly));

    public static AppVersionInfo Current => CurrentLazy.Value;

    public static AppVersionInfo ReadFrom(Assembly assembly)
    {
        ArgumentNullException.ThrowIfNull(assembly);

        var gitCommitMetadata = assembly
            .GetCustomAttributes<AssemblyMetadataAttribute>()
            .FirstOrDefault(a => string.Equals(a.Key, GitCommitMetadataKey, StringComparison.Ordinal))
            ?.Value;

        var informationalVersion = assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;

        var assemblyVersion = assembly.GetName().Version;

        return Parse(gitCommitMetadata, informationalVersion, assemblyVersion);
    }

    public static AppVersionInfo Parse(
        string? gitCommitMetadata,
        string? informationalVersion,
        Version? assemblyVersion = null)
    {
        var infoVer = string.IsNullOrWhiteSpace(informationalVersion)
            ? (assemblyVersion?.ToString() ?? "0.0.0")
            : informationalVersion.Trim();

        var plusIndex = infoVer.IndexOf('+');
        var version = plusIndex >= 0 ? infoVer[..plusIndex] : infoVer;
        var buildMetadata = plusIndex >= 0 && plusIndex + 1 < infoVer.Length
            ? infoVer[(plusIndex + 1)..].Trim()
            : null;

        var dirty = false;

        string? commitFromInfo = null;
        if (!string.IsNullOrEmpty(buildMetadata))
        {
            if (buildMetadata.EndsWith(DirtySuffix, StringComparison.OrdinalIgnoreCase))
            {
                dirty = true;
                var trimmed = buildMetadata[..^DirtySuffix.Length].Trim();
                commitFromInfo = trimmed.Length > 0 ? trimmed : null;
            }
            else if (string.Equals(buildMetadata, "dirty", StringComparison.OrdinalIgnoreCase))
            {
                dirty = true;
            }
            else
            {
                commitFromInfo = buildMetadata;
            }
        }

        string? commit = null;
        if (!string.IsNullOrWhiteSpace(gitCommitMetadata))
        {
            var raw = gitCommitMetadata.Trim();
            if (raw.EndsWith(DirtySuffix, StringComparison.OrdinalIgnoreCase))
            {
                dirty = true;
                raw = raw[..^DirtySuffix.Length].Trim();
            }
            else if (string.Equals(raw, "dirty", StringComparison.OrdinalIgnoreCase))
            {
                dirty = true;
                raw = string.Empty;
            }

            if (raw.Length > 0)
                commit = raw;
        }

        commit ??= commitFromInfo;

        return new AppVersionInfo(
            Version: version,
            InformationalVersion: infoVer,
            GitCommit: commit,
            Dirty: dirty);
    }
}
