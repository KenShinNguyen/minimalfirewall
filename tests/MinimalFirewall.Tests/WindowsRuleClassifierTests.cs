using Xunit;

namespace MinimalFirewall.Tests;

public sealed class WindowsRuleClassifierTests
{
    private static readonly string Windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    private static readonly string Svchost = Path.Combine(Environment.SystemDirectory, "svchost.exe");
    private static readonly string WindowsTempTool = Path.Combine(Windows, "Temp", "tool.exe");
    private static readonly string VendorApp = @"C:\Program Files\Vendor\app.exe";
    private static readonly string EdgeApp = @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";

    // Protected: System32 files and Program Files. Not protected: Windows\Temp.
    private static bool IsProtected(string path) =>
        !path.StartsWith(Path.Combine(Windows, "Temp"), StringComparison.OrdinalIgnoreCase);

    [Fact]
    public void KernelRules_AreWindowsRules()
    {
        Assert.True(WindowsRuleClassifier.IsWindowsRule("Core Networking", "", "System", "", IsProtected));
    }

    [Fact]
    public void ProtectedProgramInsideWindows_IsWindowsRuleEvenWithoutPublisher()
    {
        Assert.True(WindowsRuleClassifier.IsWindowsRule("DNS", "", @"%SystemRoot%\system32\svchost.exe", "", IsProtected));
        Assert.True(WindowsRuleClassifier.IsWindowsRule("DNS", "", Svchost, "Microsoft Windows", IsProtected));
    }

    [Fact]
    public void ProgramInWritableWindowsFolder_IsNotWindowsRule()
    {
        // Used to pass because the path started with C:\Windows.
        Assert.False(WindowsRuleClassifier.IsWindowsRule("Tool", "", WindowsTempTool, "Microsoft Corporation", IsProtected));
    }

    [Fact]
    public void MicrosoftSignedProgramOutsideWindows_IsWindowsRule()
    {
        Assert.True(WindowsRuleClassifier.IsWindowsRule("Edge", "", EdgeApp, "Microsoft Corporation", IsProtected));
    }

    [Theory]
    [InlineData("")]
    [InlineData("Vendor Inc.")]
    [InlineData("Not Microsoft Corporation Ltd")]
    [InlineData("Microsoft Windows Hardware Compatibility Publisher")]
    public void ThirdPartyProgramOutsideWindows_IsNotWindowsRule(string publisher)
    {
        // "Contains Microsoft" used to be enough.
        Assert.False(WindowsRuleClassifier.IsWindowsRule("Vendor", "@FirewallAPI.dll,-28502", VendorApp, publisher, IsProtected));
    }

    [Fact]
    public void RelativeProgramPath_IsNotWindowsRule()
    {
        Assert.False(WindowsRuleClassifier.IsWindowsRule("x", "", "svchost.exe", "Microsoft Windows", IsProtected));
    }

    [Theory]
    [InlineData("@FirewallAPI.dll,-28502")]
    [InlineData(@"@%SystemRoot%\system32\wlansvc.dll,-37378")]
    public void ProgramlessRuleWithSystemResourceGroup_IsWindowsRule(string grouping)
    {
        Assert.True(WindowsRuleClassifier.IsWindowsRule("Rule", grouping, "", "", IsProtected));
        Assert.True(WindowsRuleClassifier.IsWindowsRule(grouping, "", "*", "", IsProtected));
    }

    [Theory]
    [InlineData("@vendor")]
    [InlineData("@Vendor Rules")]
    [InlineData(@"@C:\Windows\Temp\evil.dll,-1")]
    [InlineData(@"@..\Temp\evil.dll,-1")]
    [InlineData("@FirewallAPI.dll,-notanumber")]
    public void ProgramlessRuleWithMadeUpResourceGroup_IsNotWindowsRule(string grouping)
    {
        Assert.False(WindowsRuleClassifier.IsWindowsRule("Rule", grouping, "", "", IsProtected));
    }

    [Theory]
    [InlineData("@{Microsoft.WindowsStore_8wekyb3d8bbwe?ms-resource://Microsoft.WindowsStore/Resources/StoreTitle}", true)]
    [InlineData("@{MicrosoftWindows.Client.CBS_cw5n1h2txyewy?ms-resource://x}", true)]
    [InlineData("@{VendorGame_abcd1234?ms-resource://VendorGame/Resources/Title}", false)]
    public void PackagedAppRules_FollowThePackageName(string name, bool expected)
    {
        Assert.Equal(expected, WindowsRuleClassifier.IsWindowsRule(name, "", "", "", IsProtected));
    }

    [Fact]
    public void RealSystemModule_IsProtectedOnThisMachine()
    {
        // End to end with real ACLs: FirewallAPI.dll in System32 must count as Windows'.
        Assert.True(WindowsRuleClassifier.IsWindowsRule(new FirewallRuleChange
        {
            Type = ChangeType.New,
            Rule = new AdvancedRuleViewModel { Name = "Core rule", Grouping = "@FirewallAPI.dll,-23255" },
        }));
    }
}
