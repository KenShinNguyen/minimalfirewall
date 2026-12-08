using System.Security.AccessControl;
using System.Security.Principal;

namespace MinimalFirewall
{
    /// <summary>One access control entry of a file or folder, as the location checks need it.</summary>
    internal sealed record PathAccessEntry(
        SecurityIdentifier Identity,
        FileSystemRights Rights,
        AccessControlType Type,
        bool InheritOnly);

    /// <summary>Owner and access entries of a file or folder.</summary>
    internal sealed record PathSecurityInfo(
        SecurityIdentifier? Owner,
        IReadOnlyList<PathAccessEntry> Entries);

    internal interface IPathSecurityReader
    {
        /// <summary>Returns null when the path does not exist or its security cannot be read.</summary>
        PathSecurityInfo? Read(string path);

        /// <summary>Whether something exists at the path, to tell "missing" from "unreadable".</summary>
        bool Exists(string path) => File.Exists(path) || Directory.Exists(path);
    }

    internal sealed class WindowsPathSecurityReader : IPathSecurityReader
    {
        public static WindowsPathSecurityReader Instance { get; } = new();

        public PathSecurityInfo? Read(string path)
        {
            try
            {
                const AccessControlSections sections = AccessControlSections.Access | AccessControlSections.Owner;
                FileSystemSecurity security;
                if (Directory.Exists(path))
                {
                    security = new DirectoryInfo(path).GetAccessControl(sections);
                }
                else if (File.Exists(path))
                {
                    security = new FileInfo(path).GetAccessControl(sections);
                }
                else
                {
                    return null;
                }

                var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                var entries = new List<PathAccessEntry>();
                foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                {
                    if (rule.IdentityReference is SecurityIdentifier sid)
                    {
                        entries.Add(new PathAccessEntry(
                            sid,
                            rule.FileSystemRights,
                            rule.AccessControlType,
                            (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0));
                    }
                }

                return new PathSecurityInfo(owner, entries);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or InvalidOperationException or ArgumentException)
            {
                return null;
            }
        }
    }

    public sealed record LocationSecurityResult(bool IsSecure, string? Problem)
    {
        public static LocationSecurityResult Secure { get; } = new(true, null);

        public static LocationSecurityResult Insecure(string problem) => new(false, problem);
    }

    /// <summary>
    /// Decides whether a program running as a standard user could change a file or folder that
    /// Minimal Firewall trusts while it runs with administrator rights.
    ///
    /// Minimal Firewall is started elevated (and, with "Start with Windows", by a scheduled task
    /// with the highest run level). If its executable, the folder holding it, or its configuration
    /// can be changed without elevation, any program the user runs can replace the executable or
    /// add its own wildcard/publisher trust, and gets past Lockdown without a UAC prompt.
    ///
    /// The signed-in user's own account counts as untrusted: unelevated programs run under the same
    /// account. Only SYSTEM, Administrators and TrustedInstaller may hold write access. Deny entries
    /// are ignored, which can only make the check stricter.
    /// </summary>
    internal static class SecureLocationInspector
    {
        private const FileSystemRights GenericAll = (FileSystemRights)0x10000000;
        private const FileSystemRights GenericWrite = (FileSystemRights)0x40000000;

        // Rights that let someone change a file's content or take it over.
        internal const FileSystemRights FileWriteRights =
            FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | GenericAll | GenericWrite;

        // Rights that let someone add, delete or replace files in a folder, or take it over.
        internal const FileSystemRights FolderWriteRights =
            FileSystemRights.CreateFiles | FileSystemRights.CreateDirectories |
            FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.Delete |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | GenericAll | GenericWrite;

        // Rights on a folder that let someone rename or move it away (and put another in its place).
        internal const FileSystemRights ReplaceRights =
            FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership | GenericAll;

        // Rights on a parent folder that let someone rename or delete any child of it.
        internal const FileSystemRights DeleteChildRights =
            FileSystemRights.DeleteSubdirectoriesAndFiles | GenericAll;

        private static readonly SecurityIdentifier LocalSystem = new(WellKnownSidType.LocalSystemSid, null);
        private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
        private static readonly SecurityIdentifier TrustedInstaller = new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
        private static readonly SecurityIdentifier OwnerRights = new("S-1-3-4");

        internal static bool IsTrustedPrincipal(SecurityIdentifier sid) =>
            sid.Equals(LocalSystem) || sid.Equals(Administrators) || sid.Equals(TrustedInstaller);

        /// <summary>Checks the executable, its folder and every folder above it.</summary>
        public static LocationSecurityResult CheckExecutable(string exePath, IPathSecurityReader? reader = null)
        {
            reader ??= WindowsPathSecurityReader.Instance;
            if (string.IsNullOrWhiteSpace(exePath))
            {
                return LocationSecurityResult.Insecure("The program path is unknown.");
            }

            string file = Path.GetFullPath(exePath);
            var fileInfo = reader.Read(file);
            if (fileInfo == null)
            {
                return LocationSecurityResult.Insecure($"The permissions of {file} could not be read.");
            }

            string? problem = FindWriter(fileInfo, FileWriteRights, file, "can modify or replace");
            if (problem != null)
            {
                return LocationSecurityResult.Insecure(problem);
            }

            string? folder = GetParent(file);
            return folder == null
                ? LocationSecurityResult.Insecure($"The folder of {file} is unknown.")
                : CheckFolderChain(folder, reader);
        }

        /// <summary>
        /// Checks a configuration folder, the folders above it and the given files in it that
        /// already exist (missing files will inherit the folder's permissions).
        /// </summary>
        public static LocationSecurityResult CheckDataDirectory(
            string directory,
            IEnumerable<string> fileNames,
            IPathSecurityReader? reader = null)
        {
            reader ??= WindowsPathSecurityReader.Instance;
            if (string.IsNullOrWhiteSpace(directory))
            {
                return LocationSecurityResult.Insecure("The configuration folder is unknown.");
            }

            string folder = Path.GetFullPath(directory);
            var result = CheckFolderChain(folder, reader);
            if (!result.IsSecure)
            {
                return result;
            }

            foreach (string name in fileNames)
            {
                string file = Path.Combine(folder, name);
                var info = reader.Read(file);
                if (info == null)
                {
                    if (reader.Exists(file))
                    {
                        // There, but its permissions cannot be read: never call that protected.
                        return LocationSecurityResult.Insecure($"The permissions of {file} could not be read.");
                    }

                    continue; // not there yet; it will inherit the folder's permissions
                }

                string? problem = FindWriter(info, FileWriteRights, file, "can modify or replace");
                if (problem != null)
                {
                    return LocationSecurityResult.Insecure(problem);
                }
            }

            return LocationSecurityResult.Secure;
        }

        /// <summary>Checks a folder and every folder above it.</summary>
        public static LocationSecurityResult CheckDirectory(string directory, IPathSecurityReader? reader = null)
            => CheckDataDirectory(directory, [], reader);

        private static LocationSecurityResult CheckFolderChain(string folder, IPathSecurityReader reader)
        {
            var folderInfo = reader.Read(folder);
            if (folderInfo == null)
            {
                return LocationSecurityResult.Insecure($"The permissions of {folder} could not be read.");
            }

            string? problem = FindWriter(folderInfo, FolderWriteRights, folder, "can add or replace files in");
            if (problem != null)
            {
                return LocationSecurityResult.Insecure(problem);
            }

            // Walk up: no folder on the way may be renamed, moved or taken over by a standard user,
            // or the whole tree could be swapped for one they control.
            string current = folder;
            PathSecurityInfo currentInfo = folderInfo;
            while (GetParent(current) is string parent)
            {
                problem = FindWriter(currentInfo, ReplaceRights, current, "can rename or take over");
                if (problem != null)
                {
                    return LocationSecurityResult.Insecure(problem);
                }

                var parentInfo = reader.Read(parent);
                if (parentInfo == null)
                {
                    return LocationSecurityResult.Insecure($"The permissions of {parent} could not be read.");
                }

                problem = FindWriter(parentInfo, DeleteChildRights, parent, "can rename or delete folders in");
                if (problem != null)
                {
                    return LocationSecurityResult.Insecure(problem);
                }

                current = parent;
                currentInfo = parentInfo;
            }

            return LocationSecurityResult.Secure;
        }

        private static string? FindWriter(PathSecurityInfo info, FileSystemRights rights, string path, string verb)
        {
            bool ownerTrusted = info.Owner != null && IsTrustedPrincipal(info.Owner);
            if (!ownerTrusted)
            {
                // The owner can always rewrite the permissions.
                return $"{Describe(info.Owner)} owns {path} and {verb} it.";
            }

            foreach (var entry in info.Entries)
            {
                if (entry.Type != AccessControlType.Allow || entry.InheritOnly || (entry.Rights & rights) == 0)
                {
                    continue;
                }

                // OWNER RIGHTS grants to the owner, which was checked above.
                if (IsTrustedPrincipal(entry.Identity) || entry.Identity.Equals(OwnerRights))
                {
                    continue;
                }

                return $"{Describe(entry.Identity)} {verb} {path}.";
            }

            return null;
        }

        internal static string? GetParent(string path)
        {
            string trimmed = Path.TrimEndingDirectorySeparator(path);
            string? parent = Path.GetDirectoryName(trimmed);
            return string.IsNullOrEmpty(parent) ? null : parent;
        }

        private static string Describe(SecurityIdentifier? sid)
        {
            if (sid == null)
            {
                return "An unknown account";
            }

            try
            {
                return sid.Translate(typeof(NTAccount)).Value;
            }
            catch (SystemException)
            {
                // IdentityNotMappedException, or the lookup could not run at all.
                return sid.Value;
            }
        }
    }

    /// <summary>Creates folders that only SYSTEM and Administrators can change.</summary>
    internal static class SecureDirectory
    {
        public static DirectorySecurity CreateAdminOnlySecurity()
        {
            var security = new DirectorySecurity();
            var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);

            security.SetOwner(administrators);
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (var sid in new[] { system, administrators })
            {
                security.AddAccessRule(new FileSystemAccessRule(
                    sid,
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            }

            return security;
        }

        /// <summary>
        /// Creates <paramref name="path"/> with admin-only permissions. A folder that already
        /// exists is left as it is: it may hold files planted before, so the caller must check it
        /// with <see cref="SecureLocationInspector"/> instead of trusting it.
        /// </summary>
        public static bool TryCreateAdminOnly(string path)
        {
            if (Directory.Exists(path))
            {
                return false;
            }

            new DirectoryInfo(path).Create(CreateAdminOnlySecurity());
            return true;
        }
    }
}
