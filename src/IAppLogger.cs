using System;

namespace MinimalFirewall;

public enum AppLogLevel { Debug = 0, Info = 1, Warning = 2, Error = 3 }

public interface IAppLogger
{
    AppLogLevel MinimumLevel { get; set; }
    void Log(AppLogLevel level, string category, string message, Exception? exception = null, string? errorId = null);
    void Debug(string category, string message) => Log(AppLogLevel.Debug, category, message);
    void Info(string category, string message) => Log(AppLogLevel.Info, category, message);
    void Warning(string category, string message, Exception? exception = null) => Log(AppLogLevel.Warning, category, message, exception);
    void Error(string category, string message, Exception? exception = null, string? errorId = null) => Log(AppLogLevel.Error, category, message, exception, errorId);
}

public sealed class NullAppLogger : IAppLogger
{
    public static NullAppLogger Instance { get; } = new();
    public AppLogLevel MinimumLevel { get; set; } = AppLogLevel.Error;
    private NullAppLogger() { }
    public void Log(AppLogLevel level, string category, string message, Exception? exception = null, string? errorId = null) { }
}

public static class AppLog
{
    private static IAppLogger _current = NullAppLogger.Instance;
    public static IAppLogger Current => _current;
    public static void Initialize(IAppLogger logger) { ArgumentNullException.ThrowIfNull(logger); _current = logger; }

    /// <summary>
    /// Writes a diagnostic message to the app log. Replaces Debug.WriteLine, which the compiler
    /// removes from Release builds, so failures logged that way never reached a user's log.
    /// The level comes from the message's leading tag ("[ERROR]", "[WARN]", "[INFO]"); an untagged
    /// message that reports a failure is a warning, anything else is debug output. The category
    /// is the calling source file.
    /// </summary>
    public static void Report(string? message, [System.Runtime.CompilerServices.CallerFilePath] string callerFile = "")
    {
        if (string.IsNullOrEmpty(message))
        {
            return;
        }

        try
        {
            _current.Log(LevelOf(message), CategoryOf(callerFile), message);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException or InvalidOperationException)
        {
            // Logging must never take the app down.
        }
    }

    internal static AppLogLevel LevelOf(string message)
    {
        string tag = string.Empty;
        if (message.StartsWith('['))
        {
            int end = message.IndexOf(']');
            if (end > 0)
            {
                tag = message[1..end];
            }
        }

        if (tag.Contains("ERROR", StringComparison.OrdinalIgnoreCase) ||
            tag.Contains("FATAL", StringComparison.OrdinalIgnoreCase))
        {
            return AppLogLevel.Error;
        }

        if (tag.Contains("WARN", StringComparison.OrdinalIgnoreCase))
        {
            return AppLogLevel.Warning;
        }

        if (tag.Contains("INFO", StringComparison.OrdinalIgnoreCase))
        {
            return AppLogLevel.Info;
        }

        return message.Contains("fail", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("error", StringComparison.OrdinalIgnoreCase) ||
               message.Contains("could not", StringComparison.OrdinalIgnoreCase)
            ? AppLogLevel.Warning
            : AppLogLevel.Debug;
    }

    internal static string CategoryOf(string callerFile)
    {
        // CallerFilePath is the build machine's path; only the file name is useful.
        int slash = Math.Max(callerFile.LastIndexOf('\\'), callerFile.LastIndexOf('/'));
        string name = slash >= 0 ? callerFile[(slash + 1)..] : callerFile;
        return name.EndsWith(".cs", StringComparison.OrdinalIgnoreCase) ? name[..^3] : (name.Length > 0 ? name : "App");
    }
}
