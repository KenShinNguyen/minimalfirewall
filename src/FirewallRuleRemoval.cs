using System.Runtime.InteropServices;

namespace MinimalFirewall;

/// <summary>
/// Deals with another program writing to a rule while it is being deleted. Windows saves a changed
/// rule in two steps, "update" and, when it is missing, "add". A concurrent write can therefore fail
/// with ERROR_ALREADY_EXISTS, and it can bring back a rule that was just removed.
/// </summary>
internal static class FirewallRuleRemoval
{
    internal const int AlreadyExists = unchecked((int)0x800700B7);
    internal const int MaxAttempts = 10;
    internal static readonly TimeSpan SettleDelay = TimeSpan.FromMilliseconds(100);
    private static readonly TimeSpan RetryDelay = TimeSpan.FromMilliseconds(50);

    /// <summary>Runs a rule change again while it collides with another writer.</summary>
    internal static void Retry(Action change, Action<TimeSpan>? wait = null)
    {
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                change();
                return;
            }
            catch (COMException ex) when (ex.HResult == AlreadyExists && attempt < MaxAttempts)
            {
                (wait ?? Thread.Sleep)(RetryDelay);
            }
        }
    }

    /// <summary>
    /// The positions in <paramref name="live"/> of deleted rules that are back, under the name they were
    /// removed with or as they were before. <paramref name="kept"/> holds the identical copies that were
    /// not to be deleted.
    /// </summary>
    internal static List<int> FindRestored(IReadOnlyList<FirewallRuleSnapshot> live,
        IReadOnlyCollection<string> transactionNames, IReadOnlyCollection<FirewallRuleSnapshot> deleted,
        IReadOnlyList<FirewallRuleSnapshot> kept)
    {
        var copiesToKeep = kept.CountBy(rule => rule).ToDictionary(pair => pair.Key, pair => pair.Value);
        var restored = new List<int>();
        for (int index = 0; index < live.Count; index++)
        {
            var rule = live[index];
            if (transactionNames.Contains(rule.Name))
            {
                restored.Add(index);
            }
            else if (deleted.Contains(rule))
            {
                if (copiesToKeep.TryGetValue(rule, out int copies) && copies > 0) copiesToKeep[rule] = copies - 1;
                else restored.Add(index);
            }
        }

        return restored;
    }
}
