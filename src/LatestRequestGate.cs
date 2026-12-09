// File: LatestRequestGate.cs
using System.Threading;

namespace MinimalFirewall
{
    /// <summary>
    /// Hands out increasing tickets so that, of several overlapping async passes,
    /// only the most recently started one applies its result.
    /// </summary>
    internal sealed class LatestRequestGate
    {
        private int _latest;

        public int Begin() => Interlocked.Increment(ref _latest);

        public bool IsCurrent(int ticket) => Volatile.Read(ref _latest) == ticket;
    }
}
