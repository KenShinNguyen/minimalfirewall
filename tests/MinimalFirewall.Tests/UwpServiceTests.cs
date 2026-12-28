using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class UwpServiceTests : IDisposable
{
    private const string CachedAppJson =
        "[{\"Name\":\"Cached.App\",\"PackageFamilyName\":\"Cached.App_abc\",\"Publisher\":\"CN=Cached\",\"Status\":\"Undefined\"}]";

    private readonly string _directory = Path.Combine(Path.GetTempPath(), $"mfw-uwp-{Guid.NewGuid():N}");
    private readonly string _cachePath;

    public UwpServiceTests()
    {
        Directory.CreateDirectory(_directory);
        _cachePath = Path.Combine(_directory, "uwp_apps.json");
    }

    public void Dispose()
    {
        try { Directory.Delete(_directory, recursive: true); } catch (IOException) { }
    }

    private UwpService ServiceReturning(UwpQueryResult result) =>
        new(_cachePath, _ => Task.FromResult(result));

    // UwpQueryResult is internal, so the cases are picked by index.
    private static readonly UwpQueryResult[] FailedQueries =
    [
        UwpQueryResult.NotStarted("The system cannot find the file specified."),
        new UwpQueryResult(true, 1, string.Empty, "Get-AppxPackage : Access denied"),
        new UwpQueryResult(true, 0, string.Empty, string.Empty),
        new UwpQueryResult(true, 0, "WARNING: something", string.Empty),
        new UwpQueryResult(true, 0, "[{\"Name\":", string.Empty),
        new UwpQueryResult(true, 1, "[]", "Package enumeration failed"),
    ];

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    public async Task FailedQuery_KeepsTheExistingCache(int failedQuery)
    {
        UwpQueryResult failed = FailedQueries[failedQuery];
        File.WriteAllText(_cachePath, CachedAppJson);
        UwpService service = ServiceReturning(failed);

        List<UwpApp> apps = await service.GetUwpAppsAsync(CancellationToken.None);

        Assert.Equal(CachedAppJson, File.ReadAllText(_cachePath));
        UwpApp app = Assert.Single(apps);
        Assert.Equal("Cached.App_abc", app.PackageFamilyName);
    }

    [Fact]
    public async Task QueryThatThrows_KeepsTheExistingCache()
    {
        File.WriteAllText(_cachePath, CachedAppJson);
        var service = new UwpService(_cachePath, _ => throw new InvalidOperationException("boom"));

        List<UwpApp> apps = await service.GetUwpAppsAsync(CancellationToken.None);

        Assert.Equal(CachedAppJson, File.ReadAllText(_cachePath));
        Assert.Single(apps);
    }

    [Fact]
    public async Task SuccessfulQueryWithNoApps_EmptiesTheCache()
    {
        File.WriteAllText(_cachePath, CachedAppJson);
        UwpService service = ServiceReturning(new UwpQueryResult(true, 0, "[]\r\n", string.Empty));

        List<UwpApp> apps = await service.GetUwpAppsAsync(CancellationToken.None);

        Assert.Empty(apps);
        Assert.Empty(service.LoadUwpAppsFromCache());
    }

    [Fact]
    public async Task SuccessfulQuery_ReplacesTheCacheWithSortedDistinctApps()
    {
        File.WriteAllText(_cachePath, CachedAppJson);
        const string output =
            "[{\"Name\":\"Zeta\",\"PackageFamilyName\":\"Zeta_1\",\"Publisher\":\"CN=Z\"}," +
            "{\"Name\":\"Alpha\",\"PackageFamilyName\":\"Alpha_1\",\"Publisher\":\"CN=A\"}," +
            "{\"Name\":\"Alpha (dup)\",\"PackageFamilyName\":\"alpha_1\",\"Publisher\":\"CN=A\"}," +
            "{\"Name\":\"NoFamily\",\"PackageFamilyName\":\"\",\"Publisher\":\"CN=N\"}]";
        UwpService service = ServiceReturning(new UwpQueryResult(true, 0, output, string.Empty));

        List<UwpApp> apps = await service.GetUwpAppsAsync(CancellationToken.None);

        Assert.Equal(new[] { "Alpha_1", "Zeta_1" }, apps.ConvertAll(app => app.PackageFamilyName));
        Assert.Equal(
            new[] { "Alpha_1", "Zeta_1" },
            service.LoadUwpAppsFromCache().ConvertAll(app => app.PackageFamilyName));
    }

    [Fact]
    public void WindowsPowerShellPath_PointsAtTheInstalledExecutable()
    {
        string path = ProcessHelper.GetWindowsPowerShellPath();

        Assert.Equal(
            Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"),
            path);
        Assert.True(File.Exists(path), $"Windows PowerShell was not found at '{path}'.");
    }

    [Fact]
    public void PackageQueryDoesNotConvertEnumerationErrorsToSuccess()
    {
        Assert.Contains("Get-AppxPackage -ErrorAction Stop", UwpService.PackageQueryArguments);
        Assert.Contains("exit 1", UwpService.PackageQueryArguments);
        Assert.DoesNotContain("SilentlyContinue", UwpService.PackageQueryArguments);
    }

    [Fact]
    public async Task RealPackageQuery_StartsPowerShellAndReturnsAJsonArray()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));

        UwpQueryResult result = await UwpService.RunPowerShellQueryAsync(timeout.Token);

        Assert.True(result.Started, result.Error);
        Assert.Equal(0, result.ExitCode);
        Assert.True(
            UwpService.TryReadQueryResult(result, out _, out string failure),
            failure);
    }
}
