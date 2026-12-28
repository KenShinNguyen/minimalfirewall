// File: UwpService.cs
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace MinimalFirewall
{
    /// <summary>What one run of the package query produced.</summary>
    internal readonly record struct UwpQueryResult(bool Started, int ExitCode, string Output, string Error)
    {
        public static UwpQueryResult NotStarted(string error) => new(false, -1, string.Empty, error);
    }

    public class UwpService
    {
        // -InputObject keeps the output a JSON array for 0 or 1 packages too; piping
        // would print nothing for none and a bare object for one.
        internal const string PackageQueryArguments =
            "-NoProfile -NonInteractive -Command \"try { $ErrorActionPreference = 'Stop'; ConvertTo-Json -Compress -InputObject @(Get-AppxPackage -ErrorAction Stop | Select-Object Name, PackageFamilyName, Publisher) } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }\"";

        private readonly string _cachePath;
        private readonly Func<CancellationToken, Task<UwpQueryResult>> _runQuery;
        private static readonly SemaphoreSlim _cacheLock = new SemaphoreSlim(1, 1);

        // Matches "@{PackageFamilyName?ms-resource" or "@{PackageFamilyName}"
        private static readonly Regex _pfnRegex = new Regex(
            @"^@\{(?<pfn>[^?}]+)(\?ms-resource|\})",
            RegexOptions.Compiled | RegexOptions.IgnoreCase);

        public UwpService()
            : this(ConfigPathManager.GetConfigPath("uwp_apps.json"))
        {
        }

        internal UwpService(string cachePath, Func<CancellationToken, Task<UwpQueryResult>>? runQuery = null)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(cachePath);
            _cachePath = cachePath;
            _runQuery = runQuery ?? RunPowerShellQueryAsync;
        }

        /// <summary>
        /// Queries the installed packages and replaces the cache with them. If the query
        /// fails, the cache is left as it was and its current contents are returned.
        /// </summary>
        public async Task<List<UwpApp>> GetUwpAppsAsync(CancellationToken token)
        {
            return await Task.Run(async () =>
            {
                if (token.IsCancellationRequested) return [];

                UwpQueryResult result;
                try
                {
                    result = await _runQuery(token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    return [];
                }
                catch (Exception ex)
                {
                    result = UwpQueryResult.NotStarted(ex.Message);
                }

                if (token.IsCancellationRequested) return [];

                if (!TryReadQueryResult(result, out List<UwpApp> apps, out string failure))
                {
                    AppLog.Report($"[ERROR] Failed to fetch UWP apps via PowerShell: {failure} Keeping the existing UWP cache.");
                    return LoadUwpAppsFromCache();
                }

                SaveUwpAppsToCache(apps);
                return apps;

            }, token).ConfigureAwait(false);
        }

        /// <summary>
        /// Accepts a result only if PowerShell ran, exited with 0 and printed a JSON array.
        /// An empty array is a valid answer: no packages are installed.
        /// </summary>
        internal static bool TryReadQueryResult(UwpQueryResult result, out List<UwpApp> apps, out string failure)
        {
            apps = [];

            if (!result.Started)
            {
                failure = $"PowerShell could not be started: {result.Error}".TrimEnd();
                return false;
            }

            if (result.ExitCode != 0)
            {
                failure = $"PowerShell exited with code {result.ExitCode}. {result.Error}".TrimEnd();
                return false;
            }

            string output = result.Output?.Trim() ?? string.Empty;
            if (!output.StartsWith('['))
            {
                failure = output.Length == 0
                    ? "PowerShell printed no output."
                    : "PowerShell did not print a JSON array.";
                return false;
            }

            List<UwpApp>? parsed;
            try
            {
                parsed = JsonSerializer.Deserialize(output, UwpAppJsonContext.Default.ListUwpApp);
            }
            catch (JsonException ex)
            {
                failure = $"PowerShell output is not valid JSON: {ex.Message}";
                return false;
            }

            if (parsed is null)
            {
                failure = "PowerShell output is not valid JSON.";
                return false;
            }

            apps = parsed
                .Where(app => app is not null && !string.IsNullOrEmpty(app.PackageFamilyName))
                .DistinctBy(app => app.PackageFamilyName, StringComparer.OrdinalIgnoreCase)
                .OrderBy(app => app.Name)
                .ToList();
            failure = string.Empty;
            return true;
        }

        internal static async Task<UwpQueryResult> RunPowerShellQueryAsync(CancellationToken token)
        {
            var processInfo = new ProcessStartInfo
            {
                FileName = ProcessHelper.GetWindowsPowerShellPath(),
                Arguments = PackageQueryArguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using var process = Process.Start(processInfo);
            if (process is null)
            {
                return UwpQueryResult.NotStarted("Process.Start returned no process.");
            }

            try
            {
                Task<string> standardOutputTask = process.StandardOutput.ReadToEndAsync(token);
                Task<string> standardErrorTask = process.StandardError.ReadToEndAsync(token);
                await process.WaitForExitAsync(token).ConfigureAwait(false);
                string output = await standardOutputTask.ConfigureAwait(false);
                string error = await standardErrorTask.ConfigureAwait(false);
                return new UwpQueryResult(true, process.ExitCode, output, error.Trim());
            }
            catch (OperationCanceledException)
            {
                try
                {
                    process.Kill(entireProcessTree: true);
                }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
                {
                    // Already exited.
                }

                throw;
            }
        }

        public List<UwpApp> LoadUwpAppsFromCache()
        {
            _cacheLock.Wait();
            try
            {
                if (File.Exists(_cachePath))
                {
                    string json = File.ReadAllText(_cachePath);
                    var apps = JsonSerializer.Deserialize(json, UwpAppJsonContext.Default.ListUwpApp);
                    return apps ?? [];
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                AppLog.Report("[ERROR] Failed to load UWP cache: " + ex.Message);
            }
            finally
            {
                _cacheLock.Release();
            }
            return [];
        }

        private void SaveUwpAppsToCache(List<UwpApp> apps)
        {
            _cacheLock.Wait();
            try
            {
                string json = JsonSerializer.Serialize(apps, UwpAppJsonContext.Default.ListUwpApp);
                FileUtility.WriteAllTextAtomic(_cachePath, json);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                AppLog.Report("[ERROR] Failed to save UWP cache: " + ex.Message);
            }
            finally
            {
                _cacheLock.Release();
            }
        }
    }
}
