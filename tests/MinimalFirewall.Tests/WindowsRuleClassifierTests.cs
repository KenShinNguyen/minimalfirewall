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

    // Narrow shapes real built-in rules have: a service, a non-TCP/UDP protocol, specific ports.
    private static readonly WindowsRuleClassifier.RuleReach SmbPort = new(6, "445", "*");
    private static readonly WindowsRuleClassifier.RuleReach Icmp = new(58);
    private static readonly WindowsRuleClassifier.RuleReach Service = new(256, ServiceName: "Dnscache");
    private static readonly WindowsRuleClassifier.RuleReach Package = new(256, PackageId: "S-1-15-2-1");
    private static readonly WindowsRuleClassifier.RuleReach Everything = new(256);
    private static readonly WindowsRuleClassifier.RuleReach AllTcp = new(6, "*", "*");

    [Fact]
    public void BroadKernelAllowRule_WithBuiltInLabel_IsNotWindowsRule()
    {
        // The label is plain text: any installer can copy it onto "allow System to anywhere".
        Assert.False(WindowsRuleClassifier.IsWindowsRule("@FirewallAPI.dll,-28502", "@FirewallAPI.dll,-28502", "System", "", IsProtected, "Allow", "*", Everything));
    }

    [Fact]
    public void NarrowKernelAllowRule_WithBuiltInLabel_IsWindowsRule()
    {
        Assert.True(WindowsRuleClassifier.IsWindowsRule("@FirewallAPI.dll,-28502", "@FirewallAPI.dll,-28502", "System", "", IsProtected, "Allow", "*", SmbPort));
    }

    [Theory]
    [InlineData("@FirewallAPI.dll,-1", "")]
    [InlineData("", "@FirewallAPI.dll,-1")]
    [InlineData("@{Microsoft.Anything_8wekyb3d8bbwe?ms-resource://x}", "")]
    [InlineData("", "@{MicrosoftWindows.Fake_cw5n1h2txyewy?ms-resource://x}")]
    public void ProgramlessAllowForEveryPortAndApp_WithWindowsStyleLabel_IsNotWindowsRule(string name, string grouping)
    {
        // An installer's "allow everything" rule dressed up with a Windows-looking name.
        Assert.False(WindowsRuleClassifier.IsWindowsRule(name, grouping, "", "", IsProtected, "Allow", "*", Everything));
        Assert.False(WindowsRuleClassifier.IsWindowsRule(name, grouping, "*", "", IsProtected, "Allow", "*", AllTcp));
    }

    [Fact]
    public void ResourceLabelThatDoesNotExist_IsNotWindowsRule()
    {
        static bool OnlyReal(string reference) => reference == "@FirewallAPI.dll,-28502";

        Assert.False(WindowsRuleClassifier.IsWindowsRule("Rule", "@FirewallAPI.dll,-1", "", "", IsProtected, "Allow", "*", SmbPort, OnlyReal));
        Assert.True(WindowsRuleClassifier.IsWindowsRule("Rule", "@FirewallAPI.dll,-28502", "", "", IsProtected, "Allow", "*", SmbPort, OnlyReal));
    }

    [Fact]
    public void ProgramlessBlockRule_StillNeedsALabel()
    {
        Assert.True(WindowsRuleClassifier.IsWindowsRule("Rule", "@FirewallAPI.dll,-28502", "", "", IsProtected, "Block", "*", Everything));
        Assert.False(WindowsRuleClassifier.IsWindowsRule("Rule", "Vendor", "", "", IsProtected, "Block", "*", Everything));
    }

    [Fact]
    public void IsNarrow_FollowsServicePackageProtocolAndPorts()
    {
        Assert.True(WindowsRuleClassifier.IsNarrow(SmbPort));
        Assert.True(WindowsRuleClassifier.IsNarrow(Icmp));
        Assert.True(WindowsRuleClassifier.IsNarrow(Service));
        Assert.True(WindowsRuleClassifier.IsNarrow(Package));
        Assert.False(WindowsRuleClassifier.IsNarrow(Everything));
        Assert.False(WindowsRuleClassifier.IsNarrow(AllTcp));
        Assert.False(WindowsRuleClassifier.IsNarrow(default));
    }

    [Theory]
    [InlineData("1-65535", "*")]
    [InlineData("0-65535", "*")]
    [InlineData("1024-65535", "*")]
    [InlineData("*", "1-65535")]
    [InlineData("1-32767,32768-65535", "*")]
    [InlineData("445,1-65535", "*")]
    [InlineData("445,Any", "*")]
    [InlineData("88-80", "*")]
    [InlineData("70000", "*")]
    public void WidePortRange_IsNotNarrow(string localPorts, string remotePorts)
    {
        var reach = new WindowsRuleClassifier.RuleReach(6, localPorts, remotePorts);

        Assert.False(WindowsRuleClassifier.IsNarrow(reach));
        // The real built-in label no longer vouches for "every port, every program".
        Assert.False(WindowsRuleClassifier.IsWindowsRule("@FirewallAPI.dll,-28502", "@FirewallAPI.dll,-28502", "", "", IsProtected, "Allow", "*", reach));
    }

    [Theory]
    [InlineData("445")]
    [InlineData("554,8554-8558")]
    [InlineData("RPC-EPMap")]
    [InlineData("Teredo")]
    [InlineData("5000-5099")]
    public void FewSpecificPorts_AreNarrow(string localPorts)
    {
        Assert.True(WindowsRuleClassifier.IsNarrow(new WindowsRuleClassifier.RuleReach(17, localPorts, "*")));
    }

    [Fact]
    public void PortCountJustAboveLimit_IsNotNarrow()
    {
        Assert.False(WindowsRuleClassifier.IsFewPorts("5000-5100"));
    }

    [Theory]
    [InlineData("@{Microsoft.WindowsStore_12107.1001.15.0_x64__8wekyb3d8bbwe?ms-resource://Microsoft.WindowsStore/Resources/AppName}", true)]
    [InlineData("@{MicrosoftWindows.Client.CBS_cw5n1h2txyewy?ms-resource://x}", true)]
    [InlineData("@{Microsoft.Evil_1.0.0.0_x64__abcdefghjkmnp?ms-resource://x}", false)] // not Microsoft's publisher ID
    [InlineData("@{Microsoft.Evil_abcdefghjkmnp?ms-resource://x}", false)]
    [InlineData("@{Microsoft.Evil?ms-resource://x}", false)]
    [InlineData("@{Microsoft.Evil}", false)]
    [InlineData("@{Microsoft.Evil_8wekyb3d8bbwe_extra?ms-resource://x}", false)]
    [InlineData("@{Vendor.App_8wekyb3d8bbwe?ms-resource://x}", false)]
    [InlineData("@{Microsoft.WindowsStore_8wekyb3d8bbwe?ms-resource://x", false)]
    public void PackageLabel_NeedsMicrosoftPublisherId(string label, bool expected)
    {
        Assert.Equal(expected, WindowsRuleClassifier.IsMicrosoftPackageReference(label));
        Assert.Equal(expected, WindowsRuleClassifier.IsWindowsRule(label, "", "", "", IsProtected, "Allow", "*", SmbPort));
    }

    [Fact]
    public void PackageLabelThatDoesNotLoad_IsNotWindowsRule()
    {
        const string label = "@{Microsoft.WindowsStore_8wekyb3d8bbwe?ms-resource://x}";

        Assert.False(WindowsRuleClassifier.IsMicrosoftPackageReference(label, _ => false));
        Assert.False(WindowsRuleClassifier.IsWindowsRule(label, "", "", "", IsProtected, "Allow", "*", SmbPort, _ => false));
    }

    [Fact]
    public void PackageLabelWithWidePorts_IsNotWindowsRule()
    {
        // The combination from the review: a Microsoft-looking package label plus "every port".
        var reach = new WindowsRuleClassifier.RuleReach(6, "1-65535", "*");

        Assert.False(WindowsRuleClassifier.IsWindowsRule("@{Microsoft.WindowsStore_8wekyb3d8bbwe?ms-resource://x}", "", "", "", IsProtected, "Allow", "*", reach));
    }

    [Theory]
    [InlineData("LocalSubnet", true)]
    [InlineData("10.1.2.3", true)]
    [InlineData("172.16.0.0-172.31.255.255", true)]
    [InlineData("100.64.0.0/10", false)] // CGNAT: the carrier's network or a VPN overlay, not the LAN
    [InlineData("100.100.1.1", false)]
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
        Assert.True(WindowsRuleClassifier.IsWindowsRule("Rule", grouping, "", "", IsProtected, "Allow", "*", SmbPort));
        Assert.True(WindowsRuleClassifier.IsWindowsRule(grouping, "", "*", "", IsProtected, "Allow", "*", Icmp));
    }

    [Theory]
    [InlineData("@vendor")]
    [InlineData("@Vendor Rules")]
    [InlineData(@"@C:\Windows\Temp\evil.dll,-1")]
    [InlineData(@"@..\Temp\evil.dll,-1")]
    [InlineData("@FirewallAPI.dll,-notanumber")]
    public void ProgramlessRuleWithMadeUpResourceGroup_IsNotWindowsRule(string grouping)
    {
        Assert.False(WindowsRuleClassifier.IsWindowsRule("Rule", grouping, "", "", IsProtected, "Allow", "*", SmbPort));
    }

    [Theory]
    [InlineData("@{Microsoft.WindowsStore_8wekyb3d8bbwe?ms-resource://Microsoft.WindowsStore/Resources/StoreTitle}", true)]
    [InlineData("@{MicrosoftWindows.Client.CBS_cw5n1h2txyewy?ms-resource://x}", true)]
    [InlineData("@{VendorGame_abcd1234?ms-resource://VendorGame/Resources/Title}", false)]
    public void PackagedAppRules_FollowThePackageName(string name, bool expected)
    {
        Assert.Equal(expected, WindowsRuleClassifier.IsWindowsRule(name, "", "", "", IsProtected, "Allow", "*", Package));
    }

    [Fact]
    public void RealSystemModule_IsProtectedOnThisMachine()
    {
        // End to end with real ACLs: FirewallAPI.dll in System32 must count as Windows'.
        Assert.True(WindowsRuleClassifier.IsWindowsRule(new FirewallRuleChange
        {
            Type = ChangeType.New,
            // Real label (File and Printer Sharing), real module, narrow rule (TCP 445).
            Rule = new AdvancedRuleViewModel
            {
                Name = "Core rule",
                Grouping = "@FirewallAPI.dll,-28502",
                Status = "Allow",
                Protocol = 6,
                LocalPorts = "445",
                RemotePorts = "*",
                RemoteAddresses = "*",
            },
        }));
    }
}
