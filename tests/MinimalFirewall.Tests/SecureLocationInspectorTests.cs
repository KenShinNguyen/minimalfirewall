using System.Security.AccessControl;
using System.Security.Principal;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class SecureLocationInspectorTests
{
    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Admins = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);
    private static readonly SecurityIdentifier AuthUsers = new(WellKnownSidType.AuthenticatedUserSid, null);
    private static readonly SecurityIdentifier CreatorOwner = new(WellKnownSidType.CreatorOwnerSid, null);
    private static readonly SecurityIdentifier TrustedInstaller = new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
    private static readonly SecurityIdentifier SignedInUser = new("S-1-5-21-1111111111-2222222222-3333333333-1001");

    private const string Root = @"C:\";
    private const string ProgramFiles = @"C:\Program Files";
    private const string InstallDir = @"C:\Program Files\MinimalFirewall";
    private const string InstalledExe = @"C:\Program Files\MinimalFirewall\Minimal.Firewall.exe";

    [Fact]
    public void CheckExecutable_ProgramFilesLayout_IsSecure()
    {
        var reader = ProgramFilesLayout();

        var result = SecureLocationInspector.CheckExecutable(InstalledExe, reader);

        Assert.True(result.IsSecure, result.Problem);
    }

    [Fact]
    public void CheckExecutable_InDownloadsOwnedByTheUser_IsNotSecure()
    {
        var reader = ProgramFilesLayout();
        reader.Add(@"C:\Users", Owner(SystemSid), Allow(Users, FileSystemRights.ReadAndExecute));
        reader.Add(@"C:\Users\me", Owner(SystemSid), Allow(SignedInUser, FileSystemRights.FullControl));
        reader.Add(@"C:\Users\me\Downloads", Owner(SignedInUser), Allow(SignedInUser, FileSystemRights.FullControl));
        reader.Add(@"C:\Users\me\Downloads\Minimal.Firewall.exe", Owner(SignedInUser), Allow(SignedInUser, FileSystemRights.FullControl));

        var result = SecureLocationInspector.CheckExecutable(@"C:\Users\me\Downloads\Minimal.Firewall.exe", reader);

        Assert.False(result.IsSecure);
        Assert.Contains("Minimal.Firewall.exe", result.Problem);
    }

    [Fact]
    public void CheckExecutable_FolderInheritingModifyForAuthenticatedUsers_IsNotSecure()
    {
        // A folder made directly under C:\ inherits "Authenticated Users: Modify".
        var reader = ProgramFilesLayout();
        reader.Add(@"C:\Tools", Owner(Admins), Allow(Admins, FileSystemRights.FullControl), Allow(AuthUsers, FileSystemRights.Modify));
        reader.Add(@"C:\Tools\Minimal.Firewall.exe", Owner(Admins), Allow(Admins, FileSystemRights.FullControl), Allow(AuthUsers, FileSystemRights.Modify));

        var result = SecureLocationInspector.CheckExecutable(@"C:\Tools\Minimal.Firewall.exe", reader);

        Assert.False(result.IsSecure);
    }

    [Fact]
    public void CheckExecutable_WritableExecutableInProtectedFolder_IsNotSecure()
    {
        var reader = ProgramFilesLayout();
        reader.Add(InstalledExe, Owner(Admins), Allow(Admins, FileSystemRights.FullControl), Allow(Users, FileSystemRights.Write));

        var result = SecureLocationInspector.CheckExecutable(InstalledExe, reader);

        Assert.False(result.IsSecure);
        Assert.Contains(InstalledExe, result.Problem);
    }

    [Fact]
    public void CheckExecutable_FolderUsersMayAddFilesTo_IsNotSecure()
    {
        // Planting a DLL next to the exe is enough to run code elevated.
        var reader = ProgramFilesLayout();
        reader.Add(InstallDir, Owner(Admins), Allow(Admins, FileSystemRights.FullControl), Allow(Users, FileSystemRights.CreateFiles));

        Assert.False(SecureLocationInspector.CheckExecutable(InstalledExe, reader).IsSecure);
    }

    [Fact]
    public void CheckExecutable_ParentLetsUsersDeleteChildren_IsNotSecure()
    {
        // Renaming the protected folder away and creating another in its place.
        var reader = ProgramFilesLayout();
        reader.Add(ProgramFiles, Owner(TrustedInstaller), Allow(TrustedInstaller, FileSystemRights.FullControl), Allow(Users, FileSystemRights.DeleteSubdirectoriesAndFiles));

        var result = SecureLocationInspector.CheckExecutable(InstalledExe, reader);

        Assert.False(result.IsSecure);
        Assert.Contains(ProgramFiles, result.Problem);
    }

    [Fact]
    public void CheckExecutable_FolderOwnedByUser_IsNotSecureEvenWithoutWriteEntries()
    {
        var reader = ProgramFilesLayout();
        reader.Add(InstallDir, Owner(SignedInUser), Allow(Admins, FileSystemRights.FullControl));

        Assert.False(SecureLocationInspector.CheckExecutable(InstalledExe, reader).IsSecure);
    }

    [Fact]
    public void CheckExecutable_IgnoresInheritOnlyAndDenyEntries()
    {
        var reader = ProgramFilesLayout();
        reader.Add(InstallDir, Owner(Admins),
            Allow(Admins, FileSystemRights.FullControl),
            new PathAccessEntry(CreatorOwner, FileSystemRights.FullControl, AccessControlType.Allow, InheritOnly: true),
            new PathAccessEntry(Users, FileSystemRights.FullControl, AccessControlType.Allow, InheritOnly: true),
            new PathAccessEntry(Users, FileSystemRights.Write, AccessControlType.Deny, InheritOnly: false));

        Assert.True(SecureLocationInspector.CheckExecutable(InstalledExe, reader).IsSecure);
    }

    [Fact]
    public void CheckExecutable_GenericAllForUsers_IsNotSecure()
    {
        var reader = ProgramFilesLayout();
        reader.Add(InstalledExe, Owner(Admins), Allow(Users, (FileSystemRights)0x10000000));

        Assert.False(SecureLocationInspector.CheckExecutable(InstalledExe, reader).IsSecure);
    }

    [Fact]
    public void CheckExecutable_UnreadablePermissions_FailClosed()
    {
        var reader = ProgramFilesLayout();
        reader.Remove(InstalledExe);

        Assert.False(SecureLocationInspector.CheckExecutable(InstalledExe, reader).IsSecure);
    }

    [Fact]
    public void CheckDataDirectory_ProtectedFolder_IsSecureAndIgnoresMissingFiles()
    {
        var reader = ProgramDataLayout();

        var result = SecureLocationInspector.CheckDataDirectory(@"C:\ProgramData\MinimalFirewall", ["settings.json", "wildcard_rules.json"], reader);

        Assert.True(result.IsSecure, result.Problem);
    }

    [Fact]
    public void CheckDataDirectory_TrustFileWritableByUsers_IsNotSecure()
    {
        var reader = ProgramDataLayout();
        reader.Add(@"C:\ProgramData\MinimalFirewall\wildcard_rules.json", Owner(Admins), Allow(Users, FileSystemRights.WriteData));

        var result = SecureLocationInspector.CheckDataDirectory(@"C:\ProgramData\MinimalFirewall", ["settings.json", "wildcard_rules.json"], reader);

        Assert.False(result.IsSecure);
        Assert.Contains("wildcard_rules.json", result.Problem);
    }

    [Fact]
    public void CheckDataDirectory_ExistingFileWithUnreadablePermissions_IsNotSecure()
    {
        // Missing and unreadable used to look the same; only missing is harmless.
        var reader = ProgramDataLayout();
        reader.AddUnreadable(@"C:\ProgramData\MinimalFirewall\trusted_publishers.json");

        var result = SecureLocationInspector.CheckDataDirectory(@"C:\ProgramData\MinimalFirewall", ["settings.json", "trusted_publishers.json"], reader);

        Assert.False(result.IsSecure);
        Assert.Contains("could not be read", result.Problem);
    }

    [Fact]
    public void CheckDirectory_ChecksTheFolderChainOnly()
    {
        var reader = ProgramFilesLayout();

        Assert.True(SecureLocationInspector.CheckDirectory(InstallDir, reader).IsSecure);
        reader.Add(InstallDir, Owner(Admins), Allow(Users, FileSystemRights.CreateFiles));
        Assert.False(SecureLocationInspector.CheckDirectory(InstallDir, reader).IsSecure);
    }

    [Fact]
    public void CheckDataDirectory_ProgramDataDefaultsForUsers_AreNotSecure()
    {
        // A folder created in ProgramData without a protected ACL inherits "Users: create files".
        var reader = ProgramDataLayout();
        reader.Add(@"C:\ProgramData\MinimalFirewall", Owner(Admins), Allow(Admins, FileSystemRights.FullControl), Allow(Users, FileSystemRights.CreateFiles | FileSystemRights.AppendData));

        Assert.False(SecureLocationInspector.CheckDataDirectory(@"C:\ProgramData\MinimalFirewall", [], reader).IsSecure);
    }

    [Fact]
    public void AdminOnlySecurity_GrantsOnlySystemAndAdministratorsAndIsProtected()
    {
        var security = SecureDirectory.CreateAdminOnlySecurity();

        Assert.True(security.AreAccessRulesProtected);
        Assert.Equal(Admins, (SecurityIdentifier?)security.GetOwner(typeof(SecurityIdentifier)));
        var identities = security.GetAccessRules(true, true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Select(rule => (SecurityIdentifier)rule.IdentityReference)
            .ToHashSet();
        Assert.Equal(new HashSet<SecurityIdentifier> { SystemSid, Admins }, identities);
    }

    private static FakeReader ProgramFilesLayout()
    {
        var reader = new FakeReader();
        reader.Add(Root, Owner(TrustedInstaller),
            Allow(Admins, FileSystemRights.FullControl),
            Allow(SystemSid, FileSystemRights.FullControl),
            Allow(Users, FileSystemRights.ReadAndExecute),
            Allow(AuthUsers, FileSystemRights.AppendData),
            new PathAccessEntry(AuthUsers, FileSystemRights.Modify, AccessControlType.Allow, InheritOnly: true));
        reader.Add(ProgramFiles, Owner(TrustedInstaller),
            Allow(TrustedInstaller, FileSystemRights.FullControl),
            Allow(Admins, FileSystemRights.Modify),
            Allow(SystemSid, FileSystemRights.Modify),
            Allow(Users, FileSystemRights.ReadAndExecute),
            new PathAccessEntry(CreatorOwner, FileSystemRights.FullControl, AccessControlType.Allow, InheritOnly: true));
        reader.Add(InstallDir, Owner(Admins),
            Allow(Admins, FileSystemRights.FullControl),
            Allow(SystemSid, FileSystemRights.FullControl),
            Allow(Users, FileSystemRights.ReadAndExecute));
        reader.Add(InstalledExe, Owner(Admins),
            Allow(Admins, FileSystemRights.FullControl),
            Allow(SystemSid, FileSystemRights.FullControl),
            Allow(Users, FileSystemRights.ReadAndExecute));
        return reader;
    }

    private static FakeReader ProgramDataLayout()
    {
        var reader = ProgramFilesLayout();
        reader.Add(@"C:\ProgramData", Owner(SystemSid),
            Allow(SystemSid, FileSystemRights.FullControl),
            Allow(Admins, FileSystemRights.FullControl),
            Allow(Users, FileSystemRights.ReadAndExecute | FileSystemRights.CreateFiles | FileSystemRights.AppendData),
            new PathAccessEntry(CreatorOwner, FileSystemRights.FullControl, AccessControlType.Allow, InheritOnly: true));
        reader.Add(@"C:\ProgramData\MinimalFirewall", Owner(Admins),
            Allow(SystemSid, FileSystemRights.FullControl),
            Allow(Admins, FileSystemRights.FullControl));
        return reader;
    }

    private static SecurityIdentifier Owner(SecurityIdentifier sid) => sid;

    private static PathAccessEntry Allow(SecurityIdentifier sid, FileSystemRights rights) =>
        new(sid, rights, AccessControlType.Allow, InheritOnly: false);

    private sealed class FakeReader : IPathSecurityReader
    {
        private readonly Dictionary<string, PathSecurityInfo> _entries = new(StringComparer.OrdinalIgnoreCase);

        public void Add(string path, SecurityIdentifier owner, params PathAccessEntry[] entries) =>
            _entries[Key(path)] = new PathSecurityInfo(owner, entries);

        public void Remove(string path) => _entries.Remove(Key(path));

        private readonly HashSet<string> _unreadable = new(StringComparer.OrdinalIgnoreCase);

        public void AddUnreadable(string path) => _unreadable.Add(Key(path));

        public bool Exists(string path) => _entries.ContainsKey(Key(path)) || _unreadable.Contains(Key(path));

        public PathSecurityInfo? Read(string path) =>
            _entries.TryGetValue(Key(path), out var info) ? info : null;

        private static string Key(string path) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
    }
}

public sealed class SecureLocationRealAclTests
{
    [Fact]
    public void RealAcl_System32Executable_IsProtected()
    {
        string cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");

        var result = SecureLocationInspector.CheckExecutable(cmd);

        Assert.True(result.IsSecure, result.Problem);
    }

    [Fact]
    public void RealAcl_UserTempFolder_IsNotProtected()
    {
        string folder = Path.Combine(Path.GetTempPath(), "mfw-acl-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var result = SecureLocationInspector.CheckDataDirectory(folder, ["settings.json"]);

            Assert.False(result.IsSecure);
        }
        finally
        {
            Directory.Delete(folder);
        }
    }

    [Fact]
    public void RealAcl_AdminOnlyFolderCreatedUnderTemp_IsProtectedItselfButNotItsParents()
    {
        // The new folder's own ACL is admin-only; the user-owned Temp above it still makes the
        // whole location unprotected, which is why the installer uses ProgramData.
        string folder = Path.Combine(Path.GetTempPath(), "mfw-acl-" + Guid.NewGuid().ToString("N"));
        Assert.True(SecureDirectory.TryCreateAdminOnly(folder));
        try
        {
            var info = WindowsPathSecurityReader.Instance.Read(folder);
            Assert.NotNull(info);
            Assert.All(info!.Entries, entry => Assert.True(SecureLocationInspector.IsTrustedPrincipal(entry.Identity), entry.Identity.Value));
            Assert.False(SecureLocationInspector.CheckDataDirectory(folder, []).IsSecure);
        }
        finally
        {
            Directory.Delete(folder);
        }
    }
}
