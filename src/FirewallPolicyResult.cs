using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace MinimalFirewall
{
    /// <summary>
    /// Tri-state result of reading a firewall default action.
    /// <see cref="Unknown"/> means the policy could not be read at all. It must never be
    /// collapsed into <see cref="Allow"/>: "we could not determine the state" and
    /// "the firewall is permitting traffic" are different facts, and treating the first
    /// as the second is how a firewall front-end silently reports the wrong protection level.
    /// </summary>
    public enum FirewallPolicyState
    {
        Unknown = 0,
        Allow,
        Block
    }

    /// <summary>
    /// Outcome of applying a default outbound action to one firewall profile.
    /// </summary>
    public sealed class ProfileActionResult
    {
        public int Profile { get; init; }
        public bool Succeeded { get; init; }

        /// <summary>Action the profile held before the change, when it could be read.</summary>
        public FirewallOutboundAction? PreviousAction { get; init; }

        /// <summary>Populated only when <see cref="Succeeded"/> is false.</summary>
        public string? Error { get; init; }

        public string ProfileName => FirewallPolicyNames.Describe(Profile);
    }

    /// <summary>
    /// Outcome of applying the default outbound action across all three
    /// profiles. A partial application is reported as a failure, not as success.
    /// </summary>
    public sealed class SetDefaultOutboundActionResult
    {
        public FirewallOutboundAction RequestedAction { get; init; }
        public IReadOnlyList<ProfileActionResult> Profiles { get; init; } = [];

        /// <summary>True when the firewall policy object itself could not be obtained.</summary>
        public bool PolicyUnavailable { get; init; }

        /// <summary>True when at least one profile was restored to its previous action after a failure.</summary>
        public bool RolledBack { get; init; }

        /// <summary>True when a rollback was attempted but did not fully succeed, leaving mixed profiles.</summary>
        public bool RollbackIncomplete { get; init; }

        public bool Succeeded =>
            !PolicyUnavailable && Profiles.Count > 0 && Profiles.All(p => p.Succeeded);

        public IEnumerable<ProfileActionResult> FailedProfiles => Profiles.Where(p => !p.Succeeded);

        /// <summary>Per-profile breakdown suitable for a log entry or an error dialog.</summary>
        public string BuildSummary()
        {
            if (PolicyUnavailable)
            {
                return "The Windows Firewall policy object could not be opened.";
            }

            var sb = new StringBuilder();
            foreach (var profile in Profiles)
            {
                sb.Append(profile.ProfileName)
                  .Append(": ")
                  .Append(profile.Succeeded ? "OK" : "FAILED")
                  .AppendLine(profile.Succeeded ? string.Empty : $" ({profile.Error})");
            }

            if (RollbackIncomplete)
            {
                sb.AppendLine("Rollback did not fully succeed - profiles may be in a mixed state.");
            }
            else if (RolledBack)
            {
                sb.AppendLine("Changes were rolled back to the previous policy.");
            }

            return sb.ToString().TrimEnd();
        }
    }

    /// <summary>
    /// Group Policy can set DefaultOutboundAction per profile under
    /// HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\{Domain|Private|Public}Profile.
    /// That value overrides the local policy, but INetFwPolicy2 only reports the local value,
    /// so a Lockdown toggle could read back "Block" while a profile still allows all
    /// outbound traffic. Ported from upstream deminimis/minimalfirewall PR #202.
    /// </summary>
    internal static class FirewallGroupPolicy
    {
        internal const string PoliciesRoot = @"SOFTWARE\Policies\Microsoft\WindowsFirewall";
        internal const string DefaultOutboundActionValueName = "DefaultOutboundAction";

        /// <summary>Registry key name of a profile, or null for an unknown profile bit.</summary>
        public static string? GetProfileKeyName(int profile) => profile switch
        {
            1 => "DomainProfile",
            2 => "PrivateProfile",
            4 => "PublicProfile",
            _ => null
        };

        /// <summary>
        /// Describes why a configured Group Policy value conflicts with the requested action,
        /// or returns null when no policy is configured or it agrees with the request.
        /// </summary>
        /// <param name="policyValue">The raw registry value; null when not configured.</param>
        public static string? DescribeOverride(object? policyValue, FirewallOutboundAction requested)
        {
            if (policyValue is null)
            {
                return null;
            }

            FirewallOutboundAction? enforced = policyValue switch
            {
                0 => FirewallOutboundAction.Allow,
                1 => FirewallOutboundAction.Block,
                _ => null
            };

            if (enforced == requested)
            {
                return null;
            }

            return enforced is null
                ? $"Group Policy sets an unrecognised default outbound action ({policyValue}), so the result cannot be verified."
                : $"Group Policy enforces the default outbound action '{enforced}', which overrides the local policy.";
        }
    }

    // Read the final state after *all* rollback writes. Even a profile for which
    // the original write threw cannot be assumed to have remained unchanged.
    internal static class FirewallRollbackVerification
    {
        internal static bool MatchesPrevious(
            IReadOnlyList<ProfileActionResult> profiles,
            Func<int, FirewallOutboundAction?> readLocal,
            Func<int, object?> readPolicy)
        {
            int seen = 0;
            foreach (var profile in profiles)
            {
                if (profile.Profile is not (1 or 2 or 4) || (seen & profile.Profile) != 0 ||
                    profile.PreviousAction is not { } previous)
                {
                    return false;
                }

                try
                {
                    if (readLocal(profile.Profile) != previous ||
                        FirewallGroupPolicy.DescribeOverride(readPolicy(profile.Profile), previous) != null)
                    {
                        return false;
                    }
                }
                catch (Exception ex) when (ex is System.Runtime.InteropServices.COMException
                    or System.Security.SecurityException or UnauthorizedAccessException or System.IO.IOException)
                {
                    return false;
                }

                seen |= profile.Profile;
            }

            return seen == (1 | 2 | 4);
        }
    }

    internal static class FirewallPolicyNames
    {
        public static string Describe(int profile) => profile switch
        {
            1 => "Domain",
            2 => "Private",
            4 => "Public",
            _ => profile.ToString()
        };
    }
}
