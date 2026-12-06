using System;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using Xunit;

namespace MinimalFirewall.Tests;

public sealed class FileUtilityTests : IDisposable
{
    private readonly string _directory = Path.Combine(
        Path.GetTempPath(),
        "MinimalFirewall.FileUtilityTests",
        Guid.NewGuid().ToString("N"));

    public FileUtilityTests()
    {
        Directory.CreateDirectory(_directory);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_directory, recursive: true);
        }
        catch (IOException)
        {
        }
    }

    [Fact]
    public void WriteAllTextAtomic_CreatesFileWithExactUtf8ContentAndNoBom()
    {
        string path = Path.Combine(_directory, "settings.json");

        FileUtility.WriteAllTextAtomic(path, "{\"name\":\"café\"}");

        byte[] bytes = File.ReadAllBytes(path);
        Assert.Equal(Encoding.UTF8.GetBytes("{\"name\":\"café\"}"), bytes);
    }

    [Fact]
    public void WriteAllTextAtomic_ReplacesExistingFileAndLeavesNoTemporaryFiles()
    {
        string path = Path.Combine(_directory, "wildcard_rules.json");
        File.WriteAllText(path, "old-content-that-is-longer-than-the-new-one");

        FileUtility.WriteAllTextAtomic(path, "new");

        Assert.Equal("new", File.ReadAllText(path));
        Assert.Equal(new[] { path }, Directory.GetFiles(_directory));
    }

    [Fact]
    public void WriteAllTextAtomic_WhenReplaceFails_KeepsPreviousContentAndCleansUp()
    {
        string path = Path.Combine(_directory, "locked.json");
        File.WriteAllText(path, "previous");

        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            Exception error = Assert.ThrowsAny<Exception>(() => FileUtility.WriteAllTextAtomic(path, "next"));
            Assert.True(
                error is IOException or UnauthorizedAccessException,
                $"Unexpected exception type: {error.GetType()}");
        }

        Assert.Equal("previous", File.ReadAllText(path));
        Assert.Equal(new[] { path }, Directory.GetFiles(_directory));
    }

    [Fact]
    public void WriteAllTextAtomic_WhenDirectoryIsMissing_ThrowsWithoutCreatingFiles()
    {
        string path = Path.Combine(_directory, "missing", "settings.json");

        Assert.Throws<DirectoryNotFoundException>(() => FileUtility.WriteAllTextAtomic(path, "{}"));

        Assert.False(Directory.Exists(Path.Combine(_directory, "missing")));
    }

    [Fact]
    public void WriteAllTextAtomic_ConcurrentWritersNeverShareTemporaryFile()
    {
        string path = Path.Combine(_directory, "timestamps.json");

        Parallel.For(0, 32, i =>
        {
            try
            {
                FileUtility.WriteAllTextAtomic(path, $"writer-{i}");
            }
            catch (IOException)
            {
                // Concurrent replacement of the same target may be refused by the OS;
                // the guarantee under test is that the target is never torn.
            }
            catch (UnauthorizedAccessException)
            {
            }
        });

        Assert.StartsWith("writer-", File.ReadAllText(path));
        Assert.Equal(new[] { path }, Directory.GetFiles(_directory));
    }

    [Fact]
    public void CreateTemporaryPath_IsHiddenUniqueAndInDestinationDirectory()
    {
        string path = Path.Combine(_directory, "settings.json");

        string first = FileUtility.CreateTemporaryPath(path);
        string second = FileUtility.CreateTemporaryPath(path);

        Assert.NotEqual(first, second);
        Assert.Equal(_directory, Path.GetDirectoryName(first));
        Assert.StartsWith(".settings.json.", Path.GetFileName(first));
        Assert.EndsWith(".tmp", first);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void WriteAllTextAtomic_RejectsBlankPath(string path)
    {
        Assert.ThrowsAny<ArgumentException>(() => FileUtility.WriteAllTextAtomic(path, "{}"));
    }
}
