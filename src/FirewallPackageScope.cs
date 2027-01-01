namespace MinimalFirewall;

/// <summary>Never treat package metadata as a native executable scope.</summary>
internal static class FirewallPackageScope
{
    internal static bool IsTagged(string? description) =>
        description?.StartsWith(MFWConstants.UwpDescriptionPrefix, StringComparison.OrdinalIgnoreCase) == true;

    internal static bool HasScope(FirewallRuleSnapshot rule) =>
        IsTagged(rule.Description) || !string.IsNullOrWhiteSpace(rule.LocalAppPackageId);

    // Native package ID is read only when an attempt is made to enable a legacy tagged rule.
    // An exception must reach the caller rather than imply an unscoped rule is safe.
    internal static bool CanEnable(string? description, Func<string?> readPackageId) =>
        !IsTagged(description) || !string.IsNullOrWhiteSpace(readPackageId());

    internal static string LegacyIdentity(string? description) =>
        IsTagged(description) ? description!.ToUpperInvariant() : string.Empty;

    internal static void RefuseConflictingTargets(
        IReadOnlyList<FirewallRuleSnapshot> rules, Func<FirewallRuleSnapshot, bool> matches)
    {
        // Rules are deleted exactly, not by name, so a package rule that only shares a name is safe.
        if (rules.Any(r => matches(r) && HasScope(r)))
            throw new NotSupportedException(FirewallRuleCreationMapper.PackageScopeUnavailable);
    }
}
