using System;
using System.Collections.Generic;
using System.Threading;
using Xunit;

namespace MinimalFirewall.Tests;

/// <summary>Coverage for the cache that replaced Microsoft.Extensions.Caching.Memory (upstream #191).</summary>
public sealed class SlidingCacheTests
{
    [Fact]
    public void StoredValue_IsReturnedWithItsType()
    {
        var cache = new SlidingCache();
        var list = new List<string> { "a" };

        cache.Set("k", list, TimeSpan.FromMinutes(1));

        Assert.True(cache.TryGetValue("k", out List<string>? value));
        Assert.Same(list, value);
    }

    [Fact]
    public void WrongType_OrMissingKey_IsAMiss()
    {
        var cache = new SlidingCache();
        cache.Set("k", "text", TimeSpan.FromMinutes(1));

        Assert.False(cache.TryGetValue("k", out List<string>? wrongType));
        Assert.Null(wrongType);
        Assert.False(cache.TryGetValue("missing", out string? missing));
        Assert.Null(missing);
    }

    [Fact]
    public void ExpiredEntry_IsAMiss()
    {
        var cache = new SlidingCache();
        cache.Set("k", "text", TimeSpan.FromMilliseconds(1));

        Thread.Sleep(50);

        Assert.False(cache.TryGetValue("k", out string? _));
    }

    [Fact]
    public void Remove_DropsTheEntry()
    {
        var cache = new SlidingCache();
        cache.Set("k", "text", TimeSpan.FromMinutes(1));

        cache.Remove("k");

        Assert.False(cache.TryGetValue("k", out string? _));
    }

    [Theory]
    [InlineData(true, "popup")]
    [InlineData(false, "Popups are off")]
    public void DashboardEmptyState_ExplainsWhatTheListIsFor(bool popupsEnabled, string expected)
    {
        string message = DashboardControl.EmptyStateMessage(popupsEnabled);

        Assert.StartsWith("No blocked connections", message, StringComparison.Ordinal);
        Assert.Contains(expected, message, StringComparison.Ordinal);
    }
}
