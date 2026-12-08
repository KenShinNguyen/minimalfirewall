using Xunit;

namespace MinimalFirewall.Tests;

public sealed class AppLogReportTests
{
    [Theory]
    [InlineData("[ERROR] Failed to save", AppLogLevel.Error)]
    [InlineData("[AdminTask ERROR] auditpol.exe exited with 5", AppLogLevel.Error)]
    [InlineData("[ProcessHelper FATAL ERROR] boom", AppLogLevel.Error)]
    [InlineData("[WARN] CreateRule: could not inspect a firewall rule.", AppLogLevel.Warning)]
    [InlineData("[SENTRY WARN] skipped", AppLogLevel.Warning)]
    [InlineData("[INFO] CreateRule: re-enabled disabled duplicate 'x'.", AppLogLevel.Info)]
    [InlineData("[IconService] SHGetFileInfo failed for C:\\a.exe: denied", AppLogLevel.Warning)]
    [InlineData("[Startup] Could not query task 'x'.", AppLogLevel.Warning)]
    [InlineData("[EventListener] Suppressed 5157 event: direction unknown (layer '44').", AppLogLevel.Debug)]
    [InlineData("Plain progress note", AppLogLevel.Debug)]
    public void LevelOf_FollowsTheMessageTag(string message, AppLogLevel expected)
    {
        Assert.Equal(expected, AppLog.LevelOf(message));
    }

    [Theory]
    [InlineData(@"D:\a\minimalfirewall\src\UtilityServices.cs", "UtilityServices")]
    [InlineData("/home/runner/src/Theme.cs", "Theme")]
    [InlineData("", "App")]
    public void CategoryOf_UsesTheSourceFileName(string callerFile, string expected)
    {
        Assert.Equal(expected, AppLog.CategoryOf(callerFile));
    }

    [Fact]
    public void ProductionSource_UsesAppLogInsteadOfDebugWriteLine()
    {
        // The analyzer bans it at build time; this keeps the intent visible in the tests too.
        string? directory = AppContext.BaseDirectory;
        while (directory != null && !File.Exists(Path.Combine(directory, "src", "MinimalFirewall.csproj")))
        {
            directory = Path.GetDirectoryName(directory);
        }

        Assert.NotNull(directory);
        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "RotatingFileAppLogger.cs",
            "UserActivityLogger.cs",
            "IAppLogger.cs",
        };
        var offenders = Directory.EnumerateFiles(Path.Combine(directory!, "src"), "*.cs", SearchOption.AllDirectories)
            .Where(path => !path.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar))
            .Where(path => !allowed.Contains(Path.GetFileName(path)))
            .Where(path => File.ReadAllText(path).Contains("Debug.WriteLine(", StringComparison.Ordinal))
            .Select(Path.GetFileName)
            .ToList();

        Assert.Empty(offenders);
    }
}
