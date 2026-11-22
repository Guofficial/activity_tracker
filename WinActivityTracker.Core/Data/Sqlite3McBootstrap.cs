// SQLite3MC provider bootstrap.
//
// Microsoft.EntityFrameworkCore.Sqlite.Core does not call SQLitePCL.Batteries_V2.Init()
// itself (the non-Core package does). A module initializer runs before the first
// type in this assembly is used, covering the app, the tests and cache harnesses
// that reference Core.
using System.Runtime.CompilerServices;

namespace WinActivityTracker.Core.Data;

internal static class Sqlite3McBootstrap
{
    // Intentional library-level initializer: every consumer (app, tests, cache
    // harnesses) must init the SQLitePCL provider before opening a connection.
#pragma warning disable CA2255
    [ModuleInitializer]
    internal static void Init() => SQLitePCL.Batteries_V2.Init();
#pragma warning restore CA2255
}
