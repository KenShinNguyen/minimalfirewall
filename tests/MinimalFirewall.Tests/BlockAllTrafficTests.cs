using System;
using System.Collections.Generic;
using System.Linq;
using Xunit;

namespace MinimalFirewall.Tests;

/// <summary>Coverage for Block All Traffic, ported from upstream PR #186.</summary>
public sealed class BlockAllTrafficTests
{
    [Fact]
    public void Enable_CreatesInboundAndOutboundProgramLessBlockRules()
    {
        var backend = new StatefulSystemRuleBackend();
        var service = new TestableService(backend);

        Assert.True(service.SetBlockAllTraffic(true));

        Assert.True(service.IsBlockAllTrafficEnabled());
        Assert.True(service.IsBlockAllTrafficActive);
        Assert.Empty(service.Messages);

        var rules = backend.Rules.Values.ToList();
        Assert.Equal(2, rules.Count);
        Assert.All(rules, rule =>
        {
            Assert.Equal(SystemFirewallRuleAction.Block, rule.Action);
            Assert.Equal(SystemFirewallRuleProtocol.Any, rule.Protocol);
            Assert.Equal(string.Empty, rule.ApplicationName);
            Assert.Equal(string.Empty, rule.ServiceName);
            Assert.True(FirewallActionsService.IsBlockAllRuleName(rule.Name));
        });
        Assert.Contains(rules, rule => rule.Direction == SystemFirewallRuleDirection.Inbound);
        Assert.Contains(rules, rule => rule.Direction == SystemFirewallRuleDirection.Outbound);
    }

    [Fact]
    public void Toggle_WhenOnlyOneDirectionIsBlocked_RemovesItInsteadOfBlockingBoth()
    {
        var backend = new StatefulSystemRuleBackend();
        var service = new TestableService(backend);
        backend.Rules[FirewallActionsService.BlockAllOutboundRuleName] =
            FirewallActionsService.BlockAllRuleDefinition(SystemFirewallRuleDirection.Outbound);
        Assert.Equal(BlockAllTrafficState.Partial, service.GetBlockAllTrafficState());

        Assert.Equal(BlockAllTrafficState.Off, service.ToggleBlockAllTraffic());

        Assert.Empty(backend.Rules);
        Assert.Empty(service.Messages);
    }

    [Fact]
    public void Toggle_WhenARuleCannotBeRead_DoesNotAddTheOtherDirection()
    {
        var backend = new StatefulSystemRuleBackend { ForcedState = SystemFirewallRuleState.Unknown };
        var service = new TestableService(backend);

        service.ToggleBlockAllTraffic();

        Assert.Empty(backend.Rules);
    }

    [Fact]
    public void Toggle_FromOff_TurnsOnAndFromOn_TurnsOff()
    {
        var backend = new StatefulSystemRuleBackend();
        var service = new TestableService(backend);

        Assert.Equal(BlockAllTrafficState.On, service.ToggleBlockAllTraffic());
        Assert.Equal(2, backend.Rules.Count);
        Assert.Equal(BlockAllTrafficState.Off, service.ToggleBlockAllTraffic());
        Assert.Empty(backend.Rules);
    }

    [Fact]
    public void Disable_RemovesBothRules()
    {
        var backend = new StatefulSystemRuleBackend();
        var service = new TestableService(backend);
        service.SetBlockAllTraffic(true);

        Assert.True(service.SetBlockAllTraffic(false));

        Assert.Empty(backend.Rules);
        Assert.False(service.IsBlockAllTrafficEnabled());
        Assert.False(service.IsBlockAllTrafficActive);
    }

    [Fact]
    public void PartialEnable_RemovesTheRuleThatWasCreatedAndReportsFailure()
    {
        var backend = new StatefulSystemRuleBackend
        {
            FailEnsureFor = FirewallActionsService.BlockAllInboundRuleName
        };
        var service = new TestableService(backend);

        Assert.False(service.SetBlockAllTraffic(true));

        Assert.Empty(backend.Rules);
        Assert.False(service.IsBlockAllTrafficActive);
        Assert.Single(service.Messages);
        Assert.Contains("could not be fully enabled", service.Messages[0]);
    }

    [Fact]
    public void FailedDisable_ReportsThatARuleMayStillExist()
    {
        var backend = new StatefulSystemRuleBackend();
        var service = new TestableService(backend);
        service.SetBlockAllTraffic(true);
        backend.FailRemoveFor = FirewallActionsService.BlockAllOutboundRuleName;

        Assert.False(service.SetBlockAllTraffic(false));

        Assert.Single(service.Messages);
        Assert.Contains("could not be fully disabled", service.Messages[0]);
        Assert.Contains(FirewallActionsService.BlockAllOutboundRuleName, backend.Rules.Keys);
    }

    [Fact]
    public void OnlyOneRulePresent_IsNotReportedAsActive()
    {
        var backend = new StatefulSystemRuleBackend();
        var service = new TestableService(backend);
        backend.Rules[FirewallActionsService.BlockAllOutboundRuleName] =
            FirewallActionsService.BlockAllRuleDefinition(SystemFirewallRuleDirection.Outbound);

        Assert.False(service.IsBlockAllTrafficEnabled());
    }

    [Fact]
    public void OnlyOneRulePresent_IsReportedAsPartial()
    {
        var backend = new StatefulSystemRuleBackend();
        var service = new TestableService(backend);
        backend.Rules[FirewallActionsService.BlockAllInboundRuleName] =
            FirewallActionsService.BlockAllRuleDefinition(SystemFirewallRuleDirection.Inbound);

        Assert.Equal(BlockAllTrafficState.Partial, service.GetBlockAllTrafficState());
        Assert.False(service.IsBlockAllTrafficActive);
    }

    [Fact]
    public void States_OffWithNoRules_OnWithBoth_PartialWhenUnreadable()
    {
        var backend = new StatefulSystemRuleBackend();
        var service = new TestableService(backend);
        Assert.Equal(BlockAllTrafficState.Off, service.GetBlockAllTrafficState());

        service.SetBlockAllTraffic(true);
        Assert.Equal(BlockAllTrafficState.On, service.GetBlockAllTrafficState());

        backend.ForcedState = SystemFirewallRuleState.Unknown;
        Assert.Equal(BlockAllTrafficState.Partial, service.GetBlockAllTrafficState());
    }

    [Fact]
    public void DisableThatLeavesOneRuleBehind_IsReportedAsFailure()
    {
        var backend = new StatefulSystemRuleBackend();
        var service = new TestableService(backend);
        service.SetBlockAllTraffic(true);
        // The backend reports success but the rule is still there.
        backend.SilentlyKeepOnRemove = FirewallActionsService.BlockAllOutboundRuleName;

        Assert.False(service.SetBlockAllTraffic(false));

        Assert.Equal(BlockAllTrafficState.Partial, service.GetBlockAllTrafficState());
        Assert.Single(service.Messages);
        Assert.Contains("could not be fully disabled", service.Messages[0]);
    }

    [Fact]
    public void MismatchedOrUnreadableRules_AreNotReportedAsActive()
    {
        var backend = new StatefulSystemRuleBackend { ForcedState = SystemFirewallRuleState.Mismatched };
        var service = new TestableService(backend);
        Assert.False(service.IsBlockAllTrafficEnabled());

        backend.ForcedState = SystemFirewallRuleState.Unknown;
        Assert.False(service.IsBlockAllTrafficEnabled());
    }

    [Theory]
    [InlineData("Minimal Firewall System - Block All Outbound", true)]
    [InlineData("minimal firewall system - block all inbound", true)]
    [InlineData("Minimal Firewall System - DHCP Client", false)]
    [InlineData(null, false)]
    public void BlockAllRuleNames_AreRecognisedForExportExclusion(string? name, bool expected)
    {
        Assert.Equal(expected, FirewallActionsService.IsBlockAllRuleName(name));
    }

    private sealed class TestableService(ISystemFirewallRuleBackend systemBackend)
        : FirewallActionsService(
            new UserActivityLogger(), null!, null!, null!, null!, null!,
            new NoopPolicyBackend(), systemBackend)
    {
        public List<string> Messages { get; } = [];

        protected override void ShowBlockAllMessage(string text, string caption) => Messages.Add(text);
    }

    private sealed class NoopPolicyBackend : IFirewallBackend
    {
        public FirewallPolicyState GetDefaultOutboundState() => FirewallPolicyState.Allow;

        public FirewallPolicyOperationResult SetDefaultOutboundAction(FirewallOutboundAction action) =>
            new() { RequestedAction = action, Succeeded = true };
    }

    private sealed class StatefulSystemRuleBackend : ISystemFirewallRuleBackend
    {
        public Dictionary<string, SystemFirewallRuleDefinition> Rules { get; } =
            new(StringComparer.OrdinalIgnoreCase);

        public string? FailEnsureFor { get; set; }
        public string? FailRemoveFor { get; set; }
        public string? SilentlyKeepOnRemove { get; set; }
        public SystemFirewallRuleState? ForcedState { get; set; }

        public SystemFirewallRuleOperationResult EnsureRule(SystemFirewallRuleDefinition definition)
        {
            if (string.Equals(definition.Name, FailEnsureFor, StringComparison.OrdinalIgnoreCase))
            {
                return SystemFirewallRuleOperationResult.Failure("Simulated create failure.");
            }

            Rules[definition.Name] = definition;
            return SystemFirewallRuleOperationResult.Success();
        }

        public SystemFirewallRuleOperationResult RemoveRule(string ruleName)
        {
            if (string.Equals(ruleName, FailRemoveFor, StringComparison.OrdinalIgnoreCase))
            {
                return SystemFirewallRuleOperationResult.Failure("Simulated delete failure.");
            }

            if (!string.Equals(ruleName, SilentlyKeepOnRemove, StringComparison.OrdinalIgnoreCase))
            {
                Rules.Remove(ruleName);
            }

            return SystemFirewallRuleOperationResult.Success();
        }

        public SystemFirewallRuleState GetRuleState(SystemFirewallRuleDefinition definition)
        {
            if (ForcedState is { } forced)
            {
                return forced;
            }

            return Rules.TryGetValue(definition.Name, out var existing)
                ? existing == definition ? SystemFirewallRuleState.Active : SystemFirewallRuleState.Mismatched
                : SystemFirewallRuleState.Missing;
        }
    }
}
