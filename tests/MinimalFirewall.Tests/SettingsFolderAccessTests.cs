using System.Security.AccessControl;
using System.Security.Principal;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class SettingsFolderAccessTests
{
    private const string ProtectedDir = @"C:\ProgramData\MinimalFirewall";
    private const string InstallDir = @"C:\Program Files\MinimalFirewall";
    private const string PortableDir = @"C:\Tools";
    private const string AppData = @"C:\Users\me\AppData\Local\MinimalFirewall";
    private const string Problem = @"PC\me can add or replace files in C:\ProgramData\MinimalFirewall.";

    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Admins = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);

    [Theory]
    [InlineData(@"C:\ProgramData\MinimalFirewall")]
    [InlineData(@"c:\programdata\minimalfirewall\")]
    public void CanOpenInExplorer_ProtectedDataFolder_IsNeverOpened(string folder)
    {
        // Even when someone may read it: the reader entry need not be for the signed-in user.
        var reader = new StubReader(Info(Allow(Users, FileSystemRights.ReadAndExecute)));

        Assert.False(SettingsFolderAccess.CanOpenInExplorer(folder, ProtectedDir, reader));
    }

    [Fact]
    public void CanOpenInExplorer_FolderCreatedAdminOnly_IsNotOpened()
    {
        var entries = SecureDirectory.CreateAdminOnlySecurity()
            .GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Select(rule => Allow((SecurityIdentifier)rule.IdentityReference, rule.FileSystemRights))
            .ToArray();

        Assert.NotEmpty(entries);
        Assert.False(SettingsFolderAccess.CanOpenInExplorer(PortableDir, ProtectedDir, new StubReader(Info(entries))));
    }

    [Fact]
    public void CanOpenInExplorer_FolderUsersCanRead_IsOpened()
    {
        var reader = new StubReader(Info(
            Allow(SystemSid, FileSystemRights.FullControl),
            Allow(Users, FileSystemRights.ReadAndExecute)));

        Assert.True(SettingsFolderAccess.CanOpenInExplorer(InstallDir, ProtectedDir, reader));
    }

    [Fact]
    public void CanOpenInExplorer_EntriesThatDoNotAllowListing_DoNotCount()
    {
        var reader = new StubReader(Info(
            Allow(Admins, FileSystemRights.FullControl),
            new PathAccessEntry(Users, FileSystemRights.FullControl, AccessControlType.Allow, InheritOnly: true),
            new PathAccessEntry(Users, FileSystemRights.FullControl, AccessControlType.Deny, InheritOnly: false),
            Allow(Users, FileSystemRights.ReadAttributes)));

        Assert.False(SettingsFolderAccess.CanOpenInExplorer(PortableDir, ProtectedDir, reader));
    }

    [Fact]
    public void CanOpenInExplorer_FolderWithoutReadablePermissions_IsOpened()
    {
        Assert.True(SettingsFolderAccess.CanOpenInExplorer(PortableDir, ProtectedDir, new StubReader(null)));
    }

    [Theory]
    [InlineData(AppData, false)]
    [InlineData(InstallDir, true)]
    public void FindIgnored_UnprotectedFolderWithSettings_IsReported(string activeRoot, bool activeIsExeDirectory)
    {
        var ignored = Find(activeRoot, InstallDir, filesIn: [ProtectedDir], isProtected: false);

        Assert.Equal(new IgnoredProtectedData(ProtectedDir, Problem, activeRoot, activeIsExeDirectory), ignored);
    }

    [Fact]
    public void FindIgnored_InstalledCopyThatSavedSettingsNextToItself_IsStillReported()
    {
        // Second start after the folder lost its protection: the first one saved settings.json here.
        var ignored = Find(InstallDir, InstallDir, filesIn: [ProtectedDir, InstallDir], isProtected: false);

        Assert.NotNull(ignored);
        Assert.True(ignored.ActiveRootIsExeDirectory);
    }

    [Fact]
    public void FindIgnored_PortableCopy_IsNotReported()
    {
        Assert.Null(Find(PortableDir, PortableDir, filesIn: [ProtectedDir, PortableDir], isProtected: false));
    }

    [Fact]
    public void FindIgnored_NothingWasIgnored_IsNotReported()
    {
        Assert.Null(Find(ProtectedDir, InstallDir, filesIn: [ProtectedDir], isProtected: true));
        Assert.Null(Find(InstallDir, InstallDir, filesIn: [ProtectedDir, InstallDir], isProtected: true));
        Assert.Null(Find(AppData, InstallDir, filesIn: [AppData], isProtected: false));
    }

    [Fact]
    public void DescribeIgnoredData_NamesFoldersAndCause()
    {
        var ignored = new IgnoredProtectedData(ProtectedDir, Problem, AppData, ActiveRootIsExeDirectory: false);

        foreach (string text in new[] { SettingsFolderAccess.DescribeIgnoredData(ignored), SettingsFolderAccess.SummarizeIgnoredData(ignored) })
        {
            Assert.Contains(ProtectedDir, text);
            Assert.Contains(Problem, text);
            Assert.Contains(AppData, text);
        }

        Assert.DoesNotContain("Move settings.json", SettingsFolderAccess.DescribeIgnoredData(ignored));
    }

    [Fact]
    public void DescribeIgnoredData_WhenSettingsNextToTheExeTookOver_SaysToMoveThem()
    {
        var ignored = new IgnoredProtectedData(ProtectedDir, Problem, InstallDir, ActiveRootIsExeDirectory: true);

        Assert.Contains($"Move settings.json out of {InstallDir}", SettingsFolderAccess.DescribeIgnoredData(ignored));
    }

    private static IgnoredProtectedData? Find(string activeRoot, string exeDirectory, string[] filesIn, bool isProtected) =>
        ConfigPathManager.FindIgnoredProtectedData(
            activeRoot,
            exeDirectory,
            ProtectedDir,
            InstallDir,
            path => filesIn.Any(folder => path == Path.Combine(folder, "settings.json")),
            _ => isProtected ? LocationSecurityResult.Secure : LocationSecurityResult.Insecure(Problem));

    private static PathSecurityInfo Info(params PathAccessEntry[] entries) => new(Admins, entries);

    private static PathAccessEntry Allow(SecurityIdentifier sid, FileSystemRights rights) =>
        new(sid, rights, AccessControlType.Allow, InheritOnly: false);

    private sealed class StubReader(PathSecurityInfo? info) : IPathSecurityReader
    {
        public PathSecurityInfo? Read(string path) => info;
    }
}
