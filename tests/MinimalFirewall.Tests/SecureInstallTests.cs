using Xunit;

namespace MinimalFirewall.Tests;

public sealed class SecureInstallTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "mfw-install-" + Guid.NewGuid().ToString("N"));
    private readonly string _portableDir;
    private readonly string _installDir;
    private readonly string _dataDir;
    private readonly string _exe;

    public SecureInstallTests()
    {
        _portableDir = Path.Combine(_root, "Downloads");
        _installDir = Path.Combine(_root, "Program Files", "MinimalFirewall");
        _dataDir = Path.Combine(_root, "ProgramData", "MinimalFirewall");
        Directory.CreateDirectory(_portableDir);
        Directory.CreateDirectory(Path.Combine(_root, "ProgramData"));
        _exe = Path.Combine(_portableDir, "Minimal.Firewall.exe");
        File.WriteAllText(_exe, "exe-bytes");
        File.WriteAllText(Path.Combine(_portableDir, "settings.json"), "{\"StartOnSystemStartup\":true}");
        File.WriteAllText(Path.Combine(_portableDir, "wildcard_rules.json"), "[]");
        File.WriteAllText(Path.Combine(_portableDir, "debug_log.txt"), "log");
        File.WriteAllText(Path.Combine(_portableDir, "unrelated.json"), "{}");
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    [Fact]
    public void Install_CopiesExecutableAndStateFilesAndMovesStartup()
    {
        string? startupTarget = null;

        var result = Run(startWithWindows: true, enableStartup: path => { startupTarget = path; return true; });

        Assert.True(result.Succeeded, result.Message);
        string installedExe = Path.Combine(_installDir, "Minimal.Firewall.exe");
        Assert.Equal(installedExe, result.InstalledExePath);
        Assert.Equal("exe-bytes", File.ReadAllText(installedExe));
        Assert.False(File.Exists(installedExe + ".new"));
        Assert.Equal("{\"StartOnSystemStartup\":true}", File.ReadAllText(Path.Combine(_dataDir, "settings.json")));
        Assert.True(File.Exists(Path.Combine(_dataDir, "wildcard_rules.json")));
        // Only known state files move; logs and unrelated files in the old folder stay behind.
        Assert.False(File.Exists(Path.Combine(_dataDir, "debug_log.txt")));
        Assert.False(File.Exists(Path.Combine(_dataDir, "unrelated.json")));
        Assert.Equal(installedExe, startupTarget);
    }

    [Fact]
    public void Install_WithoutStartWithWindows_DoesNotTouchStartup()
    {
        bool called = false;

        var result = Run(startWithWindows: false, enableStartup: _ => { called = true; return true; });

        Assert.True(result.Succeeded, result.Message);
        Assert.False(called);
    }

    [Fact]
    public void Install_KeepsExistingProtectedSettings()
    {
        Directory.CreateDirectory(_dataDir);
        File.WriteAllText(Path.Combine(_dataDir, "settings.json"), "{\"protected\":true}");

        var result = Run();

        Assert.True(result.Succeeded, result.Message);
        Assert.Equal("{\"protected\":true}", File.ReadAllText(Path.Combine(_dataDir, "settings.json")));
        Assert.False(File.Exists(Path.Combine(_dataDir, "wildcard_rules.json")));
    }

    [Fact]
    public void Install_UnprotectedDataFolder_FailsWithoutCopyingTrust()
    {
        Directory.CreateDirectory(_dataDir);

        var result = Run(checkData: _ => LocationSecurityResult.Insecure("Users can add or replace files in it."));

        Assert.False(result.Succeeded);
        Assert.Contains("Do not delete that folder", result.Message);
        Assert.False(File.Exists(Path.Combine(_installDir, "Minimal.Firewall.exe")));
        Assert.False(File.Exists(Path.Combine(_dataDir, "wildcard_rules.json")));
    }

    [Fact]
    public void Install_UnprotectedDataFolder_LeavesTheInstalledExecutableAlone()
    {
        Directory.CreateDirectory(_installDir);
        string installedExe = Path.Combine(_installDir, "Minimal.Firewall.exe");
        File.WriteAllText(installedExe, "old-exe");
        Directory.CreateDirectory(_dataDir);
        File.WriteAllText(Path.Combine(_dataDir, "rules-i-care-about.json"), "keep");

        var result = Run(checkData: _ => LocationSecurityResult.Insecure("Users can add or replace files in it."));

        Assert.False(result.Succeeded);
        Assert.Equal("old-exe", File.ReadAllText(installedExe));
        Assert.False(File.Exists(installedExe + ".new"));
        Assert.Equal("keep", File.ReadAllText(Path.Combine(_dataDir, "rules-i-care-about.json")));
    }

    [Fact]
    public void Install_SettingAsideAnUnprotectedDataFolder_KeepsItAndUsesTheCurrentSettings()
    {
        PlantUnprotectedDataFolder();

        var result = Run(checkData: SecureUnlessPlanted, setAside: true);

        Assert.True(result.Succeeded, result.Message);
        // Nothing from the old folder is trusted, but nothing in it is lost either.
        Assert.Equal("{\"StartOnSystemStartup\":true}", File.ReadAllText(Path.Combine(_dataDir, "settings.json")));
        Assert.Equal("[]", File.ReadAllText(Path.Combine(_dataDir, "wildcard_rules.json")));
        Assert.False(File.Exists(Path.Combine(_dataDir, "planted.txt")));
        string backup = Assert.Single(DataFolderBackups());
        Assert.Equal("planted-settings", File.ReadAllText(Path.Combine(backup, "settings.json")));
        Assert.Equal("planted-rules", File.ReadAllText(Path.Combine(backup, "wildcard_rules.json")));
        Assert.Contains(backup, result.Message);
    }

    [Fact]
    public void Install_SettingAsideTheFolderInUse_CopiesTheSettingsFromIt()
    {
        PlantUnprotectedDataFolder();

        var result = Run(checkData: SecureUnlessPlanted, setAside: true, carryOver: false, configRoot: _dataDir);

        Assert.True(result.Succeeded, result.Message);
        Assert.Equal("planted-settings", File.ReadAllText(Path.Combine(_dataDir, "settings.json")));
        Assert.False(File.Exists(Path.Combine(_dataDir, "wildcard_rules.json")));
        Assert.Single(DataFolderBackups());
    }

    [Theory]
    [InlineData(true)] // the new data folder is not protected either, e.g. because of its parent
    [InlineData(false)] // the final check of the installed executable fails
    public void Install_FailingAfterSettingTheDataFolderAside_PutsItBack(bool dataFails)
    {
        PlantUnprotectedDataFolder();

        var result = Run(
            checkData: dataFails ? _ => LocationSecurityResult.Insecure("Users can rename it.") : SecureUnlessPlanted,
            checkExe: path => dataFails || path.EndsWith(".new", StringComparison.Ordinal)
                ? LocationSecurityResult.Secure
                : LocationSecurityResult.Insecure("Users can modify it."),
            setAside: true);

        Assert.False(result.Succeeded);
        Assert.Equal("planted-settings", File.ReadAllText(Path.Combine(_dataDir, "settings.json")));
        Assert.True(File.Exists(Path.Combine(_dataDir, "planted.txt")));
        Assert.Empty(DataFolderBackups());
    }

    [Fact]
    public void Install_ProtectedDataFolder_IsNeverSetAside()
    {
        Directory.CreateDirectory(_dataDir);
        File.WriteAllText(Path.Combine(_dataDir, "settings.json"), "{\"protected\":true}");

        var result = Run(setAside: true);

        Assert.True(result.Succeeded, result.Message);
        Assert.Equal("{\"protected\":true}", File.ReadAllText(Path.Combine(_dataDir, "settings.json")));
        Assert.Empty(DataFolderBackups());
    }

    private void PlantUnprotectedDataFolder()
    {
        Directory.CreateDirectory(_dataDir);
        File.WriteAllText(Path.Combine(_dataDir, "planted.txt"), "planted");
        File.WriteAllText(Path.Combine(_dataDir, "settings.json"), "planted-settings");
        File.WriteAllText(Path.Combine(_dataDir, "wildcard_rules.json"), "planted-rules");
    }

    private static LocationSecurityResult SecureUnlessPlanted(string directory) =>
        File.Exists(Path.Combine(directory, "planted.txt"))
            ? LocationSecurityResult.Insecure("Users can add or replace files in it.")
            : LocationSecurityResult.Secure;

    private string[] DataFolderBackups() =>
        Directory.GetDirectories(Path.GetDirectoryName(_dataDir)!, "MinimalFirewall.old-*");

    [Fact]
    public void Install_FailingAfterTheSwap_RestoresThePreviousExecutableAndRemovesCopiedFiles()
    {
        Directory.CreateDirectory(_installDir);
        string installedExe = Path.Combine(_installDir, "Minimal.Firewall.exe");
        File.WriteAllText(installedExe, "old-exe");

        // Staging passes; the final check on the installed path fails.
        var result = Run(checkExe: path => path.EndsWith(".new", StringComparison.Ordinal)
            ? LocationSecurityResult.Secure
            : LocationSecurityResult.Insecure("Users can modify it."));

        Assert.False(result.Succeeded);
        Assert.Equal("old-exe", File.ReadAllText(installedExe));
        Assert.False(File.Exists(installedExe + ".bak"));
        Assert.False(File.Exists(Path.Combine(_dataDir, "settings.json")));
        Assert.Empty(Directory.GetFiles(_dataDir, "*.installing"));
        // The folder itself is never deleted.
        Assert.True(Directory.Exists(_dataDir));
    }

    [Fact]
    public void Install_OverAnOlderCopy_ReplacesItAndLeavesNoBackupOrStagingFiles()
    {
        Directory.CreateDirectory(_installDir);
        string installedExe = Path.Combine(_installDir, "Minimal.Firewall.exe");
        File.WriteAllText(installedExe, "old-exe");

        var result = Run();

        Assert.True(result.Succeeded, result.Message);
        Assert.Equal("exe-bytes", File.ReadAllText(installedExe));
        Assert.Equal(new[] { installedExe }, Directory.GetFiles(_installDir));
        Assert.Empty(Directory.GetFiles(_dataDir, "*.installing"));
    }

    [Fact]
    public void Install_UnprotectedInstallFolder_Fails()
    {
        var result = Run(checkExe: _ => LocationSecurityResult.Insecure("Users can modify it."));

        Assert.False(result.Succeeded);
        Assert.Null(result.InstalledExePath);
        Assert.False(Directory.Exists(_dataDir));
    }

    [Fact]
    public void Install_UnprotectedInstallFolder_FailsBeforeWritingTheExecutable()
    {
        var result = Run(checkInstallDir: _ => LocationSecurityResult.Insecure("Users can add files."));

        Assert.False(result.Succeeded);
        Assert.Contains("nothing was installed", result.Message);
        Assert.False(File.Exists(Path.Combine(_installDir, "Minimal.Firewall.exe")));
        Assert.False(File.Exists(Path.Combine(_installDir, "Minimal.Firewall.exe.new")));
    }

    [Fact]
    public void Install_WithoutCarryingOverAutoAllowEntries_LeavesThemBehind()
    {
        File.WriteAllText(Path.Combine(_portableDir, "trusted_publishers.json"), "{}");

        var result = Run(carryOver: false);

        Assert.True(result.Succeeded, result.Message);
        Assert.True(File.Exists(Path.Combine(_dataDir, "settings.json")));
        Assert.False(File.Exists(Path.Combine(_dataDir, "wildcard_rules.json")));
        Assert.False(File.Exists(Path.Combine(_dataDir, "trusted_publishers.json")));
        Assert.Contains("not carried over", result.Message);
    }

    [Fact]
    public void DescribeTrustEntries_ListsWildcardsAndPublishers()
    {
        File.WriteAllText(Path.Combine(_portableDir, "wildcard_rules.json"),
            "[{\"FolderPath\":\"C:\\\\Users\\\\me\\\\AppData\\\\Local\\\\Temp\",\"ExeName\":\"\",\"Action\":\"Allow\"}]");
        File.WriteAllText(Path.Combine(_portableDir, "trusted_publishers.json"),
            "{\"Version\":2,\"Certificates\":[{\"Sha256Thumbprint\":\"AB\",\"DisplayName\":\"Evil Corp\",\"Subject\":\"CN=Evil Corp\"}]}");

        var lines = SecureInstallService.DescribeTrustEntries(_portableDir);

        Assert.Equal(2, lines.Count);
        Assert.Contains("Allow", lines[0]);
        Assert.Contains(@"AppData\Local\Temp", lines[0]);
        Assert.Equal("Trusted publisher: Evil Corp", lines[1]);
    }

    [Fact]
    public void DescribeTrustEntries_ReportsUnreadableFiles()
    {
        File.WriteAllText(Path.Combine(_portableDir, "wildcard_rules.json"), "{ not json");

        var lines = SecureInstallService.DescribeTrustEntries(_portableDir);

        Assert.Equal(new[] { "wildcard_rules.json (could not be read)" }, lines);
    }

    [Fact]
    public void Install_WithoutSettingsToCopy_StillMarksTheProtectedFolder()
    {
        foreach (var file in Directory.GetFiles(_portableDir, "*.json"))
        {
            File.Delete(file);
        }

        var result = Run();

        Assert.True(result.Succeeded, result.Message);
        Assert.True(File.Exists(Path.Combine(_dataDir, "settings.json")));
    }

    [Fact]
    public void ChooseActiveRoot_PrefersPortableThenProtectedThenAppData()
    {
        const string exeDir = @"C:\Tools";
        const string protectedDir = @"C:\ProgramData\MinimalFirewall";
        const string appData = @"C:\Users\me\AppData\Local\MinimalFirewall";

        string Choose(bool portable, bool protectedExists, bool isProtected, bool appDataExists) =>
            ConfigPathManager.ChooseActiveRoot(
                exeDir, protectedDir, appData,
                path => path == Path.Combine(exeDir, "settings.json") ? portable
                      : path == Path.Combine(protectedDir, "settings.json") ? protectedExists
                      : path == Path.Combine(appData, "settings.json") && appDataExists,
                _ => isProtected);

        Assert.Equal(exeDir, Choose(portable: true, protectedExists: true, isProtected: true, appDataExists: true));
        Assert.Equal(protectedDir, Choose(portable: false, protectedExists: true, isProtected: true, appDataExists: true));
        // A ProgramData folder others can change is never used.
        Assert.Equal(appData, Choose(portable: false, protectedExists: true, isProtected: false, appDataExists: true));
        Assert.Equal(exeDir, Choose(portable: false, protectedExists: true, isProtected: false, appDataExists: false));
        Assert.Equal(exeDir, Choose(portable: false, protectedExists: false, isProtected: true, appDataExists: false));
    }

    [Fact]
    public void StartupService_RefusesTaskForUnprotectedExecutable()
    {
        var service = new StartupService(_exe, _ => LocationSecurityResult.Insecure("Users can modify it."));

        Assert.False(service.CheckExecutableLocation().IsSecure);
        Assert.False(service.SetStartup(true));
    }

    [Fact]
    public void StartupService_ParsesTaskExecutablePath()
    {
        const string output = "\"PC\",\"\\MinimalFirewall Startup\",\"N/A\",\"Ready\",\"Interactive only\",\"N/A\",\"1\",\"me\",\"\"C:\\Program Files\\MinimalFirewall\\Minimal.Firewall.exe\" -tray\"";

        Assert.Equal(@"C:\Program Files\MinimalFirewall\Minimal.Firewall.exe", StartupService.ParseTaskExecutablePath(output));
        Assert.Null(StartupService.ParseTaskExecutablePath("\"PC\",\"no exe here\""));
    }

    private SecureInstallResult Run(
        bool startWithWindows = false,
        Func<string, LocationSecurityResult>? checkExe = null,
        Func<string, LocationSecurityResult>? checkData = null,
        Func<string, bool>? enableStartup = null,
        bool carryOver = true,
        Func<string, LocationSecurityResult>? checkInstallDir = null,
        bool setAside = false,
        string? configRoot = null)
        => SecureInstallService.Install(
            _exe,
            configRoot ?? _portableDir,
            _installDir,
            _dataDir,
            startWithWindows,
            checkExe ?? (_ => LocationSecurityResult.Secure),
            checkData ?? (_ => LocationSecurityResult.Secure),
            path =>
            {
                if (Directory.Exists(path))
                {
                    return false;
                }

                Directory.CreateDirectory(path);
                return true;
            },
            enableStartup ?? (_ => true),
            carryOver,
            checkInstallDir ?? (_ => LocationSecurityResult.Secure),
            setAside);
}
