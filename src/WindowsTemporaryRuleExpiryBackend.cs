using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace MinimalFirewall;

// Based on deminimis/minimalfirewall v2.9.7; the only privileged action is removal of this grant.
internal static class WindowsTemporaryRuleExpiryBackend
{
    private const string SystemSid = TemporaryGrantExpiryDefinition.SystemSid;

    internal static void ArmAndWrite(Guid grantId, DateTime expiryUtc, Action writeRules)
    {
        // Keep the task registered while a native write is still in flight.
        string taskName = TemporaryGrantExpiryDefinition.TaskName(grantId);
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var security = new MutexSecurity();
        security.SetOwner(administrators);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new MutexAccessRule(new SecurityIdentifier(SystemSid),
            MutexRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new MutexAccessRule(administrators,
            MutexRights.FullControl, AccessControlType.Allow));
        using var creation = MutexAcl.Create(true, @"Global\" + taskName, out bool created, security);
        if (!created)
            throw new InvalidOperationException("Could not reserve temporary firewall rule cleanup.");

        try
        {
            Register(taskName, TemporaryGrantExpiryDefinition.BuildTaskXml(grantId, expiryUtc));
            writeRules();
        }
        finally
        {
            creation.ReleaseMutex();
        }
    }

    private static void Register(string taskName, string xml)
    {
        const int taskCreate = 2;
        const int serviceAccount = 5;
        const string taskSecurity = "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)";
        var schedulerType = Type.GetTypeFromProgID("Schedule.Service", throwOnError: true)!;
        dynamic scheduler = Activator.CreateInstance(schedulerType)!;
        try
        {
            scheduler.Connect();
            dynamic folder = scheduler.GetFolder(@"\");
            try
            {
                object task = folder.RegisterTask(taskName, xml, taskCreate, SystemSid, null, serviceAccount, taskSecurity);
                Marshal.ReleaseComObject(task);
            }
            finally
            {
                Marshal.ReleaseComObject(folder);
            }
        }
        finally
        {
            Marshal.ReleaseComObject(scheduler);
        }
    }

}
