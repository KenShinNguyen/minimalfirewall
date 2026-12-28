using System;
using MinimalFirewall.TypedObjects;

namespace MinimalFirewall;

internal static class WildcardAction
{
    // New definitions use "Allow (Inbound)". Preserve older "Block Outgoing" and
    // bare Allow/Block (outbound) without accepting arbitrary suffixes as outbound.
    internal static bool TryParse(string? value, out Actions action, out Directions direction)
    {
        action = default;
        direction = default;
        if (string.IsNullOrWhiteSpace(value)) return false;

        string text = value.Trim();
        if (text.StartsWith("Allow", StringComparison.OrdinalIgnoreCase))
            action = Actions.Allow;
        else if (text.StartsWith("Block", StringComparison.OrdinalIgnoreCase))
            action = Actions.Block;
        else
            return false;

        if (text.Length == 5)
        {
            direction = Directions.Outgoing;
            return true;
        }
        if (!char.IsWhiteSpace(text[5]) && text[5] != '(') return false;

        string label = text[5..].Trim();
        if (label.StartsWith('(') && label.EndsWith(')'))
            label = label[1..^1].Trim();

        direction = label.ToUpperInvariant() switch
        {
            "ALL" => Directions.Incoming | Directions.Outgoing,
            "INBOUND" or "INCOMING" => Directions.Incoming,
            "OUTBOUND" or "OUTGOING" => Directions.Outgoing,
            _ => default
        };
        return direction != 0;
    }
}
