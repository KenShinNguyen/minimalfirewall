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

    [Theory]
    [InlineData("Block", "*")]
    [InlineData("Allow", "LocalSubnet")]
    [InlineData("Allow", "192.168.1.0/24,fe80::/64")]
    [InlineData("Allow", "DefaultGateway,DHCP")]
    public void NarrowKernelRules_AreWindowsRules(string action, string remote)
    {
        Assert.True(WindowsRuleClassifier.IsWindowsRule("Kernel rule", "", "System", "", IsProtected, action, remote));
    }

    [Theory]
    [InlineData("*")]
    [InlineData("")]
    [InlineData("LocalSubnet,8.8.8.8")]
    [InlineData("10.0.0.0-11.0.0.0")]
    [InlineData("0.0.0.0/0")]
    public void BroadKernelAllowRules_WithoutBuiltInLabel_AreNotWindowsRules(string remote)
    {
        // "Allow System to anywhere" is what an installer would add to slip past Lockdown.
        Assert.False(WindowsRuleClassifier.IsWindowsRule("Kernel helper", "Vendor", "System", "", IsProtected, "Allow", remote));
    }

    [Fact]
    public void BroadKernelAllowRule_WithBuiltInLabel_IsWindowsRule()
    {
        Assert.True(WindowsRuleClassifier.IsWindowsRule("@FirewallAPI.dll,-28502", "@FirewallAPI.dll,-28502", "System", "", IsProtected, "Allow", "*"));
    }

    [Theory]
    [InlineData("LocalSubnet", true)]
    [InlineData("10.1.2.3", true)]
    [InlineData("172.16.0.0-172.31.255.255", true)]
    [InlineData("100.64.0.0/10", true)]
    [InlineData("224.0.0.251", true)]
    [InlineData("ff02::1", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("172.16.0.0/11", false)]
    [InlineData("*", false)]
    [InlineData("Internet", false)]
    public void IsLocalOnlyScope_RecognisesLocalAddresses(string remote, bool expected)
    {
        Assert.Equal(expected, WindowsRuleClassifier.IsLocalOnlyScope(remote));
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
