using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;

namespace MinimalFirewall;

/// <summary>Display row for one live firewall rule; keeps the snapshot it was read from.</summary>
public sealed class ApplicationRuleRow(FirewallRuleSnapshot snapshot)
{
    public FirewallRuleSnapshot Snapshot { get; } = snapshot;
    public string Name => Snapshot.Name;
    public bool IsEnabled => Snapshot.IsEnabled;
    public string Status => Snapshot.IsAllow ? "Allow" : "Block";
    public string Direction => Snapshot.Direction == ApplicationRuleReplacementService.DirectionInbound ? "Inbound" : "Outbound";
    public string Profiles => ApplicationRuleReplacementService.ProfilesToDisplayText(Snapshot.Profiles);
    public string ProtocolName => ApplicationRuleReplacementService.ProtocolToDisplayText(Snapshot.Protocol);
    public string ServiceName => Snapshot.ServiceName;
    public string LocalPorts => Snapshot.LocalPorts;
    public string RemotePorts => Snapshot.RemotePorts;
    public string LocalAddresses => Snapshot.LocalAddresses;
    public string RemoteAddresses => Snapshot.RemoteAddresses;
    public string InterfaceTypes => Snapshot.InterfaceTypes;
    public string IcmpTypesAndCodes => Snapshot.IcmpTypesAndCodes;
    public string Grouping => Snapshot.Grouping;
    public string Description => Snapshot.Description;
}

/// <summary>One executable with its explicit rules and the blocked attempts reported this session.</summary>
public sealed class ApplicationEntry
{
    public string AppPath { get; init; } = string.Empty;
    public string Name => Path.GetFileName(AppPath.Replace('\\', '/'));
    public List<ApplicationRuleRow> Rules { get; } = [];
    public List<PendingConnectionViewModel> Attempts { get; } = [];
    public DateTime? LatestAttempt => Attempts.Count == 0 ? null : Attempts.Max(a => a.ObservedAt);

    public string RuleSummary => Rules.Count switch
    {
        0 => "No explicit executable rules",
        1 => $"{Rules[0].Status} rule ({(Rules[0].IsEnabled ? "enabled" : "disabled")})",
        _ => Rules.Select(r => r.Status).Distinct(StringComparer.OrdinalIgnoreCase).Count() > 1
            ? $"Mixed ({Rules.Count} rules)"
            : $"Multiple rules ({Rules.Count})"
    };

    /// <summary>Filter: 0 all, 1 reported blocked attempts, 2 explicit allow rules, 3 explicit block rules.</summary>
    public bool Matches(string search, int filter) =>
        (Name.Contains(search, StringComparison.OrdinalIgnoreCase) ||
         AppPath.Contains(search, StringComparison.OrdinalIgnoreCase)) &&
        filter switch
        {
            1 => Attempts.Count > 0,
            2 => Rules.Any(r => r.Snapshot.IsAllow),
            3 => Rules.Any(r => !r.Snapshot.IsAllow),
            _ => true
        };

    public static List<ApplicationEntry> Build(
        IEnumerable<FirewallRuleSnapshot> rules,
        IEnumerable<PendingConnectionViewModel> attempts)
    {
        var entries = new Dictionary<string, ApplicationEntry>(StringComparer.OrdinalIgnoreCase);
        ApplicationEntry Get(string path)
        {
            if (!entries.TryGetValue(path, out var entry))
            {
                entry = new ApplicationEntry { AppPath = path };
                entries.Add(path, entry);
            }

            return entry;
        }

        // Global rules and package identities cannot be attributed to one executable.
        foreach (var rule in rules)
        {
            string path = ApplicationRuleReplacementService.NormalizeRulePath(rule.ApplicationName);
            if (IsExecutablePath(path))
            {
                Get(path).Rules.Add(new ApplicationRuleRow(rule));
            }
        }

        foreach (var attempt in attempts.Where(a => IsExecutablePath(a.AppPath)))
        {
            Get(attempt.AppPath).Attempts.Add(attempt);
        }

        return entries.Values
            .OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(e => e.AppPath, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    internal static bool IsExecutablePath(string? path) =>
        !string.IsNullOrWhiteSpace(path) && !path.Contains('*') && Path.IsPathFullyQualified(path);
}

/// <summary>Builds web lookup links for an executable.</summary>
public static class ApplicationWebLookup
{
    public static readonly string[] SearchEngines = ["Google", "Bing", "DuckDuckGo"];

    public static string BuildSearchUrl(string appPath, string? engine, string? companyName = null)
    {
        string prefix = engine switch
        {
            "Bing" => "https://www.bing.com/search?q=",
            "DuckDuckGo" => "https://duckduckgo.com/?q=",
            _ => "https://www.google.com/search?q="
        };

        string query = $"\"{Path.GetFileName(appPath.Replace('\\', '/'))}\"";
        if (!string.IsNullOrWhiteSpace(companyName))
        {
            query += " " + companyName.Trim();
        }

        // Steer results toward pages that explain the program's purpose and whether it is risky.
        query += " what is it used for, is it safe or malware";
        return prefix + Uri.EscapeDataString(query);
    }

    /// <summary>The file's company name, or null when it cannot be read.</summary>
    public static string? TryGetCompanyName(string appPath)
    {
        try
        {
            return File.Exists(appPath) ? FileVersionInfo.GetVersionInfo(appPath).CompanyName : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            Debug.WriteLine($"[WARN] Could not read company name for {appPath}: {ex.Message}");
            return null;
        }
    }

    /// <summary>VirusTotal file report for a SHA-256 hash. Only the hash leaves the machine.</summary>
    public static string BuildVirusTotalUrl(string sha256) =>
        "https://www.virustotal.com/gui/file/" + Uri.EscapeDataString(sha256.Trim().ToLowerInvariant());
}
