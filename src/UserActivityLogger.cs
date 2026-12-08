using System.IO;
using System.Text.Json;
using System.Collections.Generic;
using System.Diagnostics;

namespace MinimalFirewall
{
    public class UserActivityLogger
    {
        private readonly string _debugLogFilePath;
        private readonly string _changeLogFilePath;

        private readonly object _debugLock = new object();
        private readonly IAppLogger? _appLogger;
        private readonly object _changeLock = new object();

        // Bounds for log files that otherwise grow for the lifetime of the install.
        internal const int MaxChangeLogEntries = 1000;
        internal const long MaxDebugLogBytes = 5 * 1024 * 1024;

        private static readonly JsonSerializerOptions _jsonOptions = new JsonSerializerOptions
        {
            WriteIndented = true
        };

        public bool IsEnabled { get; set; }

        public UserActivityLogger(IAppLogger? appLogger = null)
        {
            _appLogger = appLogger;
            _debugLogFilePath = ConfigPathManager.GetConfigPath("debug_log.txt");
            _changeLogFilePath = ConfigPathManager.GetConfigPath("changelog.json");
        }

        public void LogChange(string action, string details)
        {
            if (!IsEnabled)
            {
                return;
            }

            // Ensure only one thread writes to the JSON file at a time
            lock (_changeLock)
            {
                try
                {
                    var newLogEntry = new { Timestamp = DateTime.Now, Action = action, Details = details };
                    List<object> logEntries;

                    if (File.Exists(_changeLogFilePath))
                    {
                        string json = File.ReadAllText(_changeLogFilePath);
                        // Handle case where file exists but is empty
                        if (string.IsNullOrWhiteSpace(json))
                        {
                            logEntries = [];
                        }
                        else
                        {
                            logEntries = JsonSerializer.Deserialize<List<object>>(json) ?? [];
                        }
                    }
                    else
                    {
                        logEntries = [];
                    }

                    logEntries.Add(newLogEntry);
                    if (logEntries.Count > MaxChangeLogEntries)
                    {
                        logEntries.RemoveRange(0, logEntries.Count - MaxChangeLogEntries);
                    }

                    string newJson = JsonSerializer.Serialize(logEntries, _jsonOptions);
                    FileUtility.WriteAllTextAtomic(_changeLogFilePath, newJson);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
                {
                    // Fallback to debug log 
                    LogDebug($"[FATAL LOGGING ERROR] Could not write to changelog: {ex.Message}");
                }
            }
        }

        public virtual void LogDebug(string message)
        {
            if (!IsEnabled)
            {
                return;
            }

            _appLogger?.Debug(nameof(UserActivityLogger), message);

            string timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            string logEntry = $"[{timestamp}] {message}{Environment.NewLine}";

            WriteToDebugFile(logEntry);
        }

        public virtual void LogException(string context, Exception ex)
        {
            if (!IsEnabled)
            {
                return;
            }

            string errorId = SafeAsyncRunner.CreateErrorId();
            _appLogger?.Error(nameof(UserActivityLogger), context, ex, errorId);

            string timestamp = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            string hex = $"0x{ex.HResult:X8}";
            string type = ex.GetType().Name;
            string msg = ex.Message?.Replace(Environment.NewLine, " ").Trim() ?? "";

            string logEntry = $"[{timestamp}] ERROR {context} {type} HResult={hex} Message={msg}{Environment.NewLine}";

            WriteToDebugFile(logEntry);
        }

        private void WriteToDebugFile(string text)
        {
            lock (_debugLock)
            {
                try
                {
                    var info = new FileInfo(_debugLogFilePath);
                    if (info.Exists && info.Length > MaxDebugLogBytes)
                    {
                        File.Move(_debugLogFilePath, _debugLogFilePath + ".old", overwrite: true);
                    }

                    File.AppendAllText(_debugLogFilePath, text);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Fallback to system debug listener
                    // The logger cannot log its own failure; the debugger is the only place left.
                    #pragma warning disable RS0030
                    Debug.WriteLine($"[FATAL DEBUG LOGGING ERROR] {ex.Message}");
                    #pragma warning restore RS0030
                }
            }
        }
    }
}