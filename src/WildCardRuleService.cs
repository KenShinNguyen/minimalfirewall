using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;

namespace MinimalFirewall
{
    public class WildcardRuleService : IDisposable
    {
        private readonly string _configPath;
        private readonly Action<string, string> _writeAtomic;
        private List<WildcardRule> _rules = [];

        private readonly ReaderWriterLockSlim _lock = new ReaderWriterLockSlim();

        private Dictionary<WildcardRule, (Regex? FolderRegex, Regex? ExeRegex)> _regexCache = [];

        public WildcardRuleService()
            : this(ConfigPathManager.GetConfigPath("wildcard_rules.json"))
        {
        }

        internal WildcardRuleService(string configPath, Action<string, string>? writeAtomic = null)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(configPath);
            _configPath = configPath;
            _writeAtomic = writeAtomic ?? FileUtility.WriteAllTextAtomic;
            LoadRules();
        }

        public List<WildcardRule> GetRules()
        {
            _lock.EnterReadLock();
            try
            {
                return new List<WildcardRule>(_rules);
            }
            finally
            {
                _lock.ExitReadLock();
            }
        }

        // Compare-and-swap prevents a simultaneous edit from being lost. Publish the in-memory
        // list only after the complete file was durably replaced. Persistence errors reach the caller.
        internal void ReplaceForImport(IReadOnlyList<WildcardRule> expected, IReadOnlyList<WildcardRule> desired)
        {
            _lock.EnterWriteLock();
            try
            {
                if (_rules.Count != expected.Count || !_rules.Zip(expected, RulesEqual).All(equal => equal))
                    throw new InvalidOperationException("Wildcard definitions changed during import.");
                var next = desired.ToList();
                if (next.Count == expected.Count && next.Zip(expected, RulesEqual).All(equal => equal)) return;
                SaveAndPublish(next);
            }
            finally { _lock.ExitWriteLock(); }
        }

        public bool AddRule(WildcardRule rule)
        {
            ArgumentNullException.ThrowIfNull(rule);
            if (!WildcardAction.TryParse(rule.Action, out _, out _))
                throw new ArgumentException("Invalid wildcard action or direction.", nameof(rule));

            _lock.EnterWriteLock();
            try
            {
                // One definition per folder and program: an Allow and a Block for the same programs would
                // conflict, and only the first match would ever apply.
                if (_rules.Any(existing => SameTarget(existing, rule)))
                {
                    return false;
                }

                SaveAndPublish([.. _rules, rule]);
                return true;
            }
            finally
            {
                _lock.ExitWriteLock();
            }
        }

        /// <summary>Whether a definition other than <paramref name="except"/> covers the same folder and program.</summary>
        internal bool HasSameTarget(WildcardRule candidate, WildcardRule? except = null) =>
            GetRules().Any(rule =>
                (except == null || !RulesEqual(rule, except)) &&
                SameTarget(rule, candidate));

        /// <summary>Returns false, changing nothing, when the old rule is gone or another one has the new target.</summary>
        public bool UpdateRule(
            WildcardRule oldRule,
            WildcardRule newRule)
        {
            ArgumentNullException.ThrowIfNull(oldRule);
            ArgumentNullException.ThrowIfNull(newRule);
            if (!WildcardAction.TryParse(newRule.Action, out _, out _))
                throw new ArgumentException("Invalid wildcard action or direction.", nameof(newRule));

            _lock.EnterWriteLock();
            try
            {
                WildcardRule? storedRule =
                    _rules.FirstOrDefault(rule =>
                        RulesEqual(rule, oldRule));

                if (storedRule == null)
                {
                    return false;
                }

                if (_rules.Any(rule =>
                        !ReferenceEquals(rule, storedRule) &&
                        SameTarget(rule, newRule)))
                {
                    return false;
                }

                int index = _rules.IndexOf(storedRule);

                var next = _rules.ToList();
                next[index] = newRule;
                SaveAndPublish(next);
                return true;
            }
            finally
            {
                _lock.ExitWriteLock();
            }
        }

        public bool RemoveRule(WildcardRule rule)
        {
            ArgumentNullException.ThrowIfNull(rule);

            _lock.EnterWriteLock();
            try
            {
                WildcardRule? storedRule =
                    _rules.FirstOrDefault(existing =>
                        RulesEqual(existing, rule));

                if (storedRule == null)
                {
                    return false;
                }

                var next = _rules.ToList();
                next.Remove(storedRule);
                SaveAndPublish(next);
                return true;
            }
            finally
            {
                _lock.ExitWriteLock();
            }
        }

        public void ClearRules()
        {
            _lock.EnterWriteLock();
            try
            {
                SaveAndPublish([]);
            }
            finally
            {
                _lock.ExitWriteLock();
            }
        }

        private void LoadRules()
        {
            _lock.EnterWriteLock();
            try
            {
                if (File.Exists(_configPath))
                {
                    string json = File.ReadAllText(_configPath);
                    var loadedRules = JsonSerializer.Deserialize(json, WildcardRuleJsonContext.Default.ListWildcardRule);
                    _rules = loadedRules ?? [];
                }
                else
                {
                    _rules = [];
                }

                RebuildCache();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                AppLog.Report("[ERROR] Failed to load wildcard rules: " + ex.Message);
                _rules = [];
                _regexCache.Clear();
            }
            finally
            {
                _lock.ExitWriteLock();
            }
        }

        // Called under the write lock. A failed replace must not change the active
        // definitions or the matching cache (nor permit dependent firewall changes).
        private void SaveAndPublish(List<WildcardRule> next)
        {
            _writeAtomic(_configPath, JsonSerializer.Serialize(next, WildcardRuleJsonContext.Default.ListWildcardRule));
            _rules = next;
            RebuildCache();
        }

        // Converts wildcard strings (e.g. "path\to\*" or "*.exe") into compiled Regex objects.
        private void RebuildCache()
        {
            _regexCache.Clear();
            foreach (var rule in _rules)
            {
                UpdateCacheForRule(rule);
            }
        }

        private void UpdateCacheForRule(WildcardRule rule)
        {
            Regex? folderRegex = null;
            Regex? exeRegex = null;

            // Compile Folder Regex if it contains wildcards
            string expandedFolderPath = PathResolver.NormalizePath(rule.FolderPath);
            if (expandedFolderPath.Contains('*') || expandedFolderPath.Contains('?'))
            {
                try
                {
                    string pattern = "^" + Regex.Escape(expandedFolderPath)
                                           .Replace("\\*", ".*")
                                           .Replace("\\?", ".") + "$";


                    folderRegex = new Regex(pattern, RegexOptions.IgnoreCase);
                }
                catch (Exception ex)
                {
                    AppLog.Report($"[Wildcard Cache] Invalid folder regex for {rule.FolderPath}: {ex.Message}");
                }
            }

            try
            {
                string exePattern = string.IsNullOrWhiteSpace(rule.ExeName) ? "*" : rule.ExeName.Trim();
                string regexPattern = "^" + Regex.Escape(exePattern)
                                       .Replace("\\*", ".*")
                                       .Replace("\\?", ".") + "$";

                exeRegex = new Regex(regexPattern, RegexOptions.IgnoreCase);
            }
            catch (Exception ex)
            {
                AppLog.Report($"[Wildcard Cache] Invalid exe regex for {rule.ExeName}: {ex.Message}");
            }

            _regexCache[rule] = (folderRegex, exeRegex);
        }

        // Version folders (app-1.0.9015, 120.0.6099.71) change on every update, so a wildcard on them stops
        // matching. Suggest the stable parent instead, but never a drive root or a shared system folder,
        // where a wildcard would cover unrelated programs.
        private static readonly Regex VersionFolder = new(
            @"^(?:.*[-_])?\d+(?:[._-]\d+)+$",
            RegexOptions.CultureInvariant | RegexOptions.Compiled);
        private static readonly string[] BroadFolders =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
        ];

        public static string? SuggestFolder(string? exePath)
        {
            if (string.IsNullOrWhiteSpace(exePath))
            {
                return null;
            }

            string? folder = Path.GetDirectoryName(exePath);

            for (int level = 0;
                 level < 3 && folder != null && VersionFolder.IsMatch(Path.GetFileName(folder));
                 level++)
            {
                string? parent = Path.GetDirectoryName(folder);
                if (parent == null
                    || string.Equals(Path.GetPathRoot(parent), parent, StringComparison.OrdinalIgnoreCase)
                    || BroadFolders.Any(broad =>
                        !string.IsNullOrEmpty(broad)
                        && string.Equals(
                            Path.TrimEndingDirectorySeparator(parent),
                            Path.TrimEndingDirectorySeparator(broad),
                            StringComparison.OrdinalIgnoreCase)))
                {
                    break;
                }

                folder = parent;
            }

            return folder;
        }

        internal static bool SameTarget(WildcardRule left, WildcardRule right) =>
            string.Equals(
                PathResolver.NormalizePath(left.FolderPath).TrimEnd('\\', '/'),
                PathResolver.NormalizePath(right.FolderPath).TrimEnd('\\', '/'),
                StringComparison.OrdinalIgnoreCase) &&
            string.Equals(
                string.IsNullOrWhiteSpace(left.ExeName) ? "*" : left.ExeName.Trim(),
                string.IsNullOrWhiteSpace(right.ExeName) ? "*" : right.ExeName.Trim(),
                StringComparison.OrdinalIgnoreCase);

        internal static bool RulesEqual(
            WildcardRule left,
            WildcardRule right)
        {
            static bool Equal(string? a, string? b) =>
                string.Equals(
                    a?.Trim(),
                    b?.Trim(),
                    StringComparison.OrdinalIgnoreCase);

            return
                Equal(
                    PathResolver.NormalizePath(left.FolderPath)
                        .TrimEnd('\\', '/'),
                    PathResolver.NormalizePath(right.FolderPath)
                        .TrimEnd('\\', '/')) &&
                Equal(
                    string.IsNullOrWhiteSpace(left.ExeName)
                        ? "*"
                        : left.ExeName,
                    string.IsNullOrWhiteSpace(right.ExeName)
                        ? "*"
                        : right.ExeName) &&
                Equal(left.Action, right.Action) &&
                left.Protocol == right.Protocol &&
                Equal(left.LocalPorts, right.LocalPorts) &&
                Equal(left.RemotePorts, right.RemotePorts) &&
                Equal(left.RemoteAddresses, right.RemoteAddresses);
        }

        // A folder prefix only matches on a separator boundary: "C:\Tools" must not match "C:\ToolsEvil\x.exe".
        public static bool IsInFolder(string? path, string? folder)
        {
            if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(folder))
            {
                return false;
            }

            string root = folder.TrimEnd('\\', '/');
            if (root.Length == 0 || path.Length <= root.Length)
            {
                return false;
            }

            return path.StartsWith(root, StringComparison.OrdinalIgnoreCase)
                && (path[root.Length] == '\\' || path[root.Length] == '/');
        }

        public WildcardRule? Match(string path)
        {
            if (string.IsNullOrEmpty(path))
            {
                return null;
            }

            string normalizedPath = PathResolver.NormalizePath(path);
            string fileName = Path.GetFileName(normalizedPath);

            _lock.EnterReadLock();
            try
            {
                foreach (var rule in _rules)
                {
                    if (!_regexCache.TryGetValue(rule, out var regexes))
                    {
                        continue;
                    }

                    string expandedFolderPath = PathResolver.NormalizePath(rule.FolderPath);
                    bool isFolderMatch = false;

                    if (regexes.FolderRegex != null)
                    {
                        // Use the cached Regex for folder wildcards
                        string? directoryName = Path.GetDirectoryName(normalizedPath);
                        if (directoryName != null && regexes.FolderRegex.IsMatch(directoryName))
                        {
                            isFolderMatch = true;
                        }
                        // Fallback: Check if the regex was meant to match the full path prefix
                        else if (regexes.FolderRegex.IsMatch(normalizedPath))
                        {
                            isFolderMatch = true;
                        }
                    }
                    else
                    {
                        if (IsInFolder(normalizedPath, expandedFolderPath))
                        {
                            isFolderMatch = true;
                        }
                    }

                    if (isFolderMatch)
                    {
                        if (regexes.ExeRegex != null)
                        {
                            if (regexes.ExeRegex.IsMatch(fileName))
                            {
                                return rule;
                            }
                        }
                        else
                        {
                            if (rule.ExeName == "*" || rule.ExeName == "*.exe")
                            {
                                return rule;
                            }
                        }
                    }
                }
            }
            finally
            {
                _lock.ExitReadLock();
            }

            return null;
        }

        public void Dispose()
        {
            _lock?.Dispose();
            GC.SuppressFinalize(this);
        }
    }
}
