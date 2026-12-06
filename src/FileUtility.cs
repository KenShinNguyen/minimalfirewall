using System.Text;

namespace MinimalFirewall
{
    /// <summary>
    /// Crash-safe file writes for configuration and state files.
    /// Ported from upstream deminimis/minimalfirewall PR #179 (atomic config writes),
    /// hardened with a write-through flush so a power loss after the rename cannot
    /// leave an empty or truncated target.
    /// </summary>
    public static class FileUtility
    {
        private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

        /// <summary>
        /// Writes <paramref name="contents"/> to a uniquely named temporary file in the
        /// destination directory, flushes it to disk, then replaces the destination.
        /// A crash mid-write leaves the previous file intact; concurrent writers never
        /// share a temporary file.
        /// </summary>
        public static void WriteAllTextAtomic(string path, string contents)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(path);
            ArgumentNullException.ThrowIfNull(contents);

            string destinationPath = Path.GetFullPath(path);
            string? destinationDirectory = Path.GetDirectoryName(destinationPath);

            if (string.IsNullOrEmpty(destinationDirectory))
            {
                throw new ArgumentException(
                    "The destination path must include a valid directory.",
                    nameof(path));
            }

            string tempPath = CreateTemporaryPath(destinationPath);

            try
            {
                byte[] payload = Utf8NoBom.GetBytes(contents);
                using (var stream = new FileStream(
                    tempPath,
                    FileMode.CreateNew,
                    FileAccess.Write,
                    FileShare.None,
                    bufferSize: 4096,
                    FileOptions.WriteThrough))
                {
                    stream.Write(payload, 0, payload.Length);
                    stream.Flush(flushToDisk: true);
                }

                // Same directory => same volume, so the move is a rename and never exposes
                // a partially written destination.
                File.Move(tempPath, destinationPath, overwrite: true);
            }
            finally
            {
                TryDelete(tempPath);
            }
        }

        internal static string CreateTemporaryPath(string destinationPath)
        {
            string directory = Path.GetDirectoryName(destinationPath) ?? string.Empty;
            return Path.Combine(
                directory,
                $".{Path.GetFileName(destinationPath)}.{Guid.NewGuid():N}.tmp");
        }

        private static void TryDelete(string path)
        {
            try
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            catch (IOException)
            {
                // Best-effort cleanup only. Do not mask a write or move failure.
            }
            catch (UnauthorizedAccessException)
            {
                // Best-effort cleanup only. Do not mask a write or move failure.
            }
        }
    }
}
