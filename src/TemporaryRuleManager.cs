using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace MinimalFirewall
{
    public class TemporaryRuleManager
    {
        private readonly string _storagePath;
        private readonly ConcurrentDictionary<string, DateTime> _temporaryRules;
        private readonly object _fileLock = new object();

        public TemporaryRuleManager()
            : this(ConfigPathManager.GetConfigPath("temporary_rules.json"))
        {
        }

        internal TemporaryRuleManager(string storagePath)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(storagePath);
            _storagePath = storagePath;
            _temporaryRules = Load();
        }

        private ConcurrentDictionary<string, DateTime> Load()
        {
            try
            {
                lock (_fileLock)
                {
                    if (File.Exists(_storagePath))
                    {
                        string json = File.ReadAllText(_storagePath);
                        var rules = JsonSerializer.Deserialize(json, TempRuleJsonContext.Default.DictionaryStringDateTime);
                        return new ConcurrentDictionary<string, DateTime>(rules ?? [], StringComparer.OrdinalIgnoreCase);
                    }
                }
            }
            catch (Exception ex)
            {
                AppLog.Report($"[ERROR] Failed to load temporary rules: {ex.Message}");
            }
            return new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        }

        private bool Save()
        {
            lock (_fileLock)
            {
                try
                {
                    string? dir = Path.GetDirectoryName(_storagePath);
                    if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir))
                    {
                        Directory.CreateDirectory(dir);
                    }

                    var rulesToSave = new Dictionary<string, DateTime>(_temporaryRules, StringComparer.OrdinalIgnoreCase);
                    string json = JsonSerializer.Serialize(rulesToSave, TempRuleJsonContext.Default.DictionaryStringDateTime);
                    FileUtility.WriteAllTextAtomic(_storagePath, json);
                    return true;
                }
                catch (Exception ex)
                {
                    AppLog.Report($"[ERROR] Failed to save temporary rules: {ex.Message}");
                    return false;
                }
            }
        }

        /// <summary>
        /// Records a temporary rule's expiry. Returns false when the record could not be saved:
        /// the caller must then remove the rule, because after a crash or restart nothing would
        /// know when it expires.
        /// </summary>
        public bool Add(string ruleName, DateTime expiryTimeUtc)
        {
            _temporaryRules[ruleName] = expiryTimeUtc;
            if (Save())
            {
                return true;
            }

            _temporaryRules.TryRemove(ruleName, out _);
            return false;
        }

        /// <summary>Whether a rule name is tracked here (expired or not).</summary>
        public bool IsTracked(string ruleName) => _temporaryRules.ContainsKey(ruleName);

        public void Remove(string ruleName)
        {
            if (_temporaryRules.TryRemove(ruleName, out _))
            {
                Save();
            }
        }

        public Dictionary<string, DateTime> GetActiveRules()
        {
            var now = DateTime.UtcNow;
            return _temporaryRules
                .Where(kvp => kvp.Value > now)
                .ToDictionary(kvp => kvp.Key, kvp => kvp.Value);
        }

        public Dictionary<string, DateTime> GetExpiredRules()
        {
            var now = DateTime.UtcNow;
            return _temporaryRules
                .Where(kvp => kvp.Value <= now)
                .ToDictionary(kvp => kvp.Key, kvp => kvp.Value);
        }
    }

    [JsonSourceGenerationOptions(WriteIndented = true)]
    [JsonSerializable(typeof(Dictionary<string, DateTime>))]
    internal partial class TempRuleJsonContext : JsonSerializerContext { }
}