using Xunit;

namespace MinimalFirewall.Tests;

public sealed class FirewallPackageScopeTests
{
    private static FirewallRuleSnapshot Rule(string name, string path, string description = "", string sid = "") =>
        new(name, description, false, 2, true, 256, path, "", "*", "*", "*", "*", int.MaxValue,
            MFWConstants.MainRuleGroup, "All", "", sid);

    [Fact]
    public void DisabledLegacyUwpMustNotBeReenabledWithoutNativeScope()
    {
        Assert.False(FirewallPackageScope.CanEnable("uwp app; pfn=Example", () => ""));
        Assert.False(FirewallPackageScope.CanEnable(MFWConstants.UwpDescriptionPrefix + "Example", () => null));
        Assert.True(FirewallPackageScope.CanEnable(MFWConstants.UwpDescriptionPrefix + "Example", () => "S-1-15-2-1"));
        Assert.True(FirewallPackageScope.CanEnable("Ordinary rule", () => throw new Exception("not read")));
    }

    [Fact]
    public void FailedPackageReadDoesNotApproveEnable()
    {
        Assert.Throws<InvalidOperationException>(() => FirewallPackageScope.CanEnable(
            MFWConstants.UwpDescriptionPrefix + "Example", () => throw new InvalidOperationException("unreadable")));
    }

    [Fact]
    public void ScopeConflictingPathCannotBeReplaced()
    {
        var existing = Rule("Scoped", "app.exe", sid: "S-1-15-2-1");
        Assert.Throws<NotSupportedException>(() => FirewallPackageScope.RefuseConflictingTargets(
            [existing], r => r.ApplicationName == "app.exe"));
    }

    [Fact]
    public void PackageRuleThatOnlySharesANameDoesNotPreventReplacement()
    {
        var old = Rule("Same name", "app.exe");
        var scoped = Rule("SAME NAME", "other.exe", description: MFWConstants.UwpDescriptionPrefix + "Other");

        // Only "app.exe" is deleted: rules are matched by all their settings, not by name.
        FirewallPackageScope.RefuseConflictingTargets([old, scoped], r => r.ApplicationName == "app.exe");
    }

    [Fact]
    public void UnrelatedPackageDoesNotPreventOrdinaryReplacement()
    {
        var old = Rule("Ordinary", "app.exe");
        var scoped = Rule("Scoped", "other.exe", sid: "S-1-15-2-1");
        FirewallPackageScope.RefuseConflictingTargets([old, scoped], r => r.ApplicationName == "app.exe");
        Assert.Equal("", FirewallPackageScope.LegacyIdentity("Ordinary"));
        Assert.NotEqual(FirewallPackageScope.LegacyIdentity(MFWConstants.UwpDescriptionPrefix + "A"),
            FirewallPackageScope.LegacyIdentity(MFWConstants.UwpDescriptionPrefix + "B"));
    }
}
