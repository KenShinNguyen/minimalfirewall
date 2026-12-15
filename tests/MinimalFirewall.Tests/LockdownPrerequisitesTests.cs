using System;
using System.Collections.Generic;
using Xunit;

namespace MinimalFirewall.Tests;

/// <summary>One system rule that cannot be created must not stop the others.</summary>
public sealed class LockdownPrerequisitesTests
{
    [Fact]
    public void FailedRule_DoesNotSkipDhcpAndDns_AndIsNamedInTheError()
    {
        var backend = new RecordingSystemRuleBackend
        {
            FailEnsureFor = "Minimal Firewall System - Certificate Checks"
        };
        var service = new TestableService(backend);

        var error = Assert.Throws<InvalidOperationException>(() => service.Prepare(enableLockdown: true));

        Assert.Contains("Minimal Firewall System - Certificate Checks", error.Message);
        Assert.Contains("Minimal Firewall System - DHCP Client", backend.Ensured);
        Assert.Contains(FirewallActionsService.Dhcpv6RuleName, backend.Ensured);
        Assert.Contains(FirewallActionsService.DnsClientRuleName, backend.Ensured);
        Assert.Contains(FirewallActionsService.DnsClientTcpRuleName, backend.Ensured);
        Assert.Contains(FirewallActionsService.SmbInternetBlockRuleName, backend.Ensured);
    }

    [Fact]
    public void FailedUdpDnsRule_StillCreatesTcpDnsRule()
    {
        var backend = new RecordingSystemRuleBackend { FailEnsureFor = FirewallActionsService.DnsClientRuleName };
        var service = new TestableService(backend);

        var error = Assert.Throws<InvalidOperationException>(() => service.Prepare(enableLockdown: true));

        Assert.Contains(FirewallActionsService.DnsClientRuleName, error.Message);
        Assert.Contains(FirewallActionsService.DnsClientTcpRuleName, backend.Ensured);
    }

    [Fact]
    public void FailedRemoval_StillRemovesTheOtherRules()
    {
        var backend = new RecordingSystemRuleBackend { FailRemoveFor = "Minimal Firewall System - DHCP Client" };
        var service = new TestableService(backend);

        var error = Assert.Throws<InvalidOperationException>(() => service.Prepare(enableLockdown: false));

        Assert.Contains("removed", error.Message);
        Assert.Contains("Minimal Firewall System - DHCP Client", error.Message);
        Assert.Contains(FirewallActionsService.DnsClientRuleName, backend.Removed);
        Assert.Contains(FirewallActionsService.SmbInternetBlockRuleName, backend.Removed);
    }

    [Fact]
    public void AllRulesSucceed_DoesNotThrow()
    {
        var service = new TestableService(new RecordingSystemRuleBackend());
        service.Prepare(enableLockdown: true);
    }

    private sealed class TestableService(ISystemFirewallRuleBackend systemBackend)
        : FirewallActionsService(
            new UserActivityLogger(), null!, null!, null!, null!, null!,
            new NoopPolicyBackend(), systemBackend)
    {
        public void Prepare(bool enableLockdown) => PrepareLockdownPrerequisites(enableLockdown);
    }

    private sealed class NoopPolicyBackend : IFirewallBackend
    {
        public FirewallPolicyState GetDefaultOutboundState() => FirewallPolicyState.Allow;

        public FirewallPolicyOperationResult SetDefaultOutboundAction(FirewallOutboundAction action) =>
            new() { RequestedAction = action, Succeeded = true };
    }

    private sealed class RecordingSystemRuleBackend : ISystemFirewallRuleBackend
    {
        public List<string> Ensured { get; } = [];
        public List<string> Removed { get; } = [];
        public string? FailEnsureFor { get; set; }
        public string? FailRemoveFor { get; set; }

        public SystemFirewallRuleOperationResult EnsureRule(SystemFirewallRuleDefinition definition)
        {
            if (string.Equals(definition.Name, FailEnsureFor, StringComparison.OrdinalIgnoreCase))
            {
                return SystemFirewallRuleOperationResult.Failure("Simulated create failure.");
            }

            Ensured.Add(definition.Name);
            return SystemFirewallRuleOperationResult.Success();
        }

        public SystemFirewallRuleOperationResult RemoveRule(string ruleName)
        {
            if (string.Equals(ruleName, FailRemoveFor, StringComparison.OrdinalIgnoreCase))
            {
                return SystemFirewallRuleOperationResult.Failure("Simulated delete failure.");
            }

            Removed.Add(ruleName);
            return SystemFirewallRuleOperationResult.Success();
        }

        public SystemFirewallRuleState GetRuleState(SystemFirewallRuleDefinition definition) =>
            SystemFirewallRuleState.Missing;
    }
}
