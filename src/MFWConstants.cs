// MFWConstants.cs
namespace MinimalFirewall
{
    public static class MFWConstants
    {
        public const string MainRuleGroup = "Minimal Firewall - MFW";
        public const string WildcardRuleGroup = "Minimal Firewall (Wildcard) - MFW";
        internal const string WildcardNotAppliedMessage =
            "The wildcard definition could not be saved or its firewall rule could not be applied. Check the Wildcards list before retrying.\n\nCheck debug_log.txt for details.";
        public const string WildcardDescriptionPrefix = "MFW_Wildcard_Path:[";
        public const string UwpDescriptionPrefix = "UWP App; PFN=";
        public const string AutoAllowPublisherPrefix = "MFW_AutoAllow_Publisher:[";
        public const string MfwRuleSuffix = " - MFW";
    }
}