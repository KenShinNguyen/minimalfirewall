using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace MinimalFirewall;

/// <summary>The Windows account that is signed in to the desktop.</summary>
internal static partial class SignedInUser
{
    private const uint TokenQuery = 0x0008;

    /// <summary>
    /// A Windows Firewall user condition (SDDL) for the signed-in account. The app may have been
    /// elevated with another administrator's account, so the owner of the desktop counts.
    /// </summary>
    internal static string GetFirewallCondition()
    {
        using var current = WindowsIdentity.GetCurrent();
        string? sid = GetDesktopOwnerSid() ?? current.User?.Value;
        return IsUserAccount(sid)
            ? $"D:(A;;CC;;;{sid})"
            : throw new InvalidOperationException("The signed-in Windows account could not be determined.");
    }

    /// <summary>Local, domain or Microsoft Entra accounts; never SYSTEM or a service account.</summary>
    internal static bool IsUserAccount(string? sid) =>
        sid is not null && (sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) || sid.StartsWith("S-1-12-1-", StringComparison.Ordinal));

    private static string? GetDesktopOwnerSid()
    {
        if (GetWindowThreadProcessId(GetShellWindow(), out uint processId) == 0)
        {
            return null;
        }

        IntPtr token = IntPtr.Zero;
        try
        {
            using var shell = Process.GetProcessById((int)processId);
            if (!OpenProcessToken(shell.Handle, TokenQuery, out token))
            {
                return null;
            }

            using var identity = new WindowsIdentity(token);
            return identity.User?.Value;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception or System.Security.SecurityException)
        {
            AppLog.Report($"[WARN] Could not read the owner of the desktop: {ex.Message}");
            return null;
        }
        finally
        {
            if (token != IntPtr.Zero)
            {
                CloseHandle(token);
            }
        }
    }

    [LibraryImport("user32.dll")]
    private static partial IntPtr GetShellWindow();

    [LibraryImport("user32.dll")]
    private static partial uint GetWindowThreadProcessId(IntPtr window, out uint processId);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(IntPtr handle);
}
