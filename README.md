<h1>
  Minimal Firewall
  <a href="https://github.com/deminimis/minimalfirewall">
    <img src="https://github.com/deminimis/minimalfirewall/blob/main/assets/logo1.png" alt="Logo" width="100" height="100">
  </a>
</h1>


Minimal Firewall enhances the built-in Windows Firewall to block all unknown network connections by default, giving you complete control. It prompts you for action when an application tries to connect, allowing you to mitigate malware, stop unwanted telemetry, and prevent data leaks. With Minimal Firewall, no application "phones home" without your explicit permission.

Unlike most other Firewall programs, Minimal Firewall acts as a frontend, avoiding enlarging your computer's attack surface by playing around with lower levels of the WFP. Minimal Firewall also has an audit feature to examine new rules added to Windows Firewall. When you use a WFP app, it acts as a filter on top of Windows Firewall. The problem is that Microsoft sets varying levels of importance to its firewall rules (e.g. those changed in group  policy editor or related to Windows Defender may have higher importance). So if the filter and Windows Firewall rules conflict, it's not clear which one supercedes the other. Minimal Firewall avoids this by working directly with Windows Firewall without having to shut off this key part of your Windows security. 

### 💾 Download the latest version of this fork [here](https://github.com/KenShinNguyen/minimalfirewall/releases)
Each release includes `Minimal.Firewall.exe` and a `.sha256` checksum file. The exe also carries a GitHub build provenance attestation; check that it was built from this repository with `gh attestation verify Minimal.Firewall.exe -R KenShinNguyen/minimalfirewall`.
<br>
The <b>Winget</b> package installs the upstream build from [deminimis/minimalfirewall](https://github.com/deminimis/minimalfirewall), not this fork (<i>may be a version behind while waiting to be approved</i>): <pre><code>winget install Deminimis.MinimalFirewall</code></pre>
</br>

#### Prerequisites
If you don't have .NET 10 installed, you can download the desktop runtime from Microsoft [here](https://dotnet.microsoft.com/en-us/download/dotnet/10.0) (the .NET Desktop Runtime x64), or via Winget: `winget install Microsoft.DotNet.DesktopRuntime.10`

## User Guide

The program is designed to be intuitive. For a concise user guide, see the [wiki](https://github.com/deminimis/minimalfirewall/wiki/Minimal-Firewall-User-Guide).

## Core Features

- **Lockdown Mode:** The heart of Minimal Firewall. When enabled, it configures the Windows Firewall to block all outbound connections that don't have an explicit "Allow" rule. 
    - Lockdown adds a few system rules so Windows stays online (DHCP, DNS, network status, certificate checks). The kernel (System) may only reach the local network, and SMB/NetBIOS (TCP 445/139) to Internet addresses is always blocked so Windows cannot leak NTLM credentials to remote servers.
    - WSL2/Hyper-V needs the kernel to reach any address. Turn on **Settings → Protection → Allow WSL2/Hyper-V Internet access in Lockdown** if you use WSL (it starts on automatically when WSL distributions are installed). SMB to the Internet stays blocked either way.
    
- **Temporary allowances:** New time-limited grants register a Windows Task Scheduler cleanup before granting access. The task removes only rules marked for that grant; it can run after the UI closes and retry after sleep or reboot. If scheduling is unavailable, no new temporary allowance is made. Older allowances still use their existing timer/startup cleanup.

- **Real-Time Connection Alerts:** Get instant notifications when a blocked program attempts network access. Choose between interactive pop-ups for immediate action or silent, in-app alerts on the dashboard to review later.
    
- **Simple & Advanced Rule Creation:**
    
    - **Program Rules:** Allow or block applications with a single click.
        
    - **Advanced Rules:** Create detailed rules based on protocol (TCP/UDP/ICMP), local/remote ports, IP addresses, services, and network profiles (Domain, Private, Public).

- **Firewall Auditing & History Log:** The Audit tab serves as an active ledger of all firewall changes on your system. 
    - **Active Interception:** Minimal Firewall tracks exactly how new rules are handled with a dedicated "Intervention" column. 
    - **Smart OS Handling:** Rules that belong to Windows are kept as they are. A rule counts as Windows' own only when its program is the kernel or a file in a folder only administrators can change (inside the Windows folder, or signed by Microsoft elsewhere), or, for rules without a program, when its name or group points to a resource in such a module or to a Microsoft app package. Any other new rule is disabled and shown for review, even if it merely *looks* like a Windows rule.
    - **Visual Ledger:** Rules are intuitively color-coded based on the action taken: Gray for auto-handled Microsoft rules, Green for allowed connections, and Red for blocked rules.
    - **Batch Management:** Select multiple entries to allow, disable, or delete rules in bulk.
    
- **Live Traffic Monitoring:** The "Live Connections" tab displays all active TCP connections on your system in real-time with optimized polling, showing which process is connected to which remote address.
    
- **Wildcard Rules:** Easily manage applications that update frequently (like web browsers) by creating rules that apply to any executable within a specific folder. Updates to the wildcard list are now reflected immediately.

- **Domain Name Filtering:** Block or allow specific websites and domains (e.g., `example.com`). Since Windows Firewall only understands IP addresses, Minimal Firewall acts as a translator. It runs a lightweight, configurable background timer that securely asks your OS's DNS server to resolve domains into IP addresses. If a domain changes its IP (like CDNs often do), the application silently updates the underlying Windows Firewall IP rules to ensure your rules never break.

- **Rule Import & Export**: Save your entire rule configuration (including advanced and wildcard rules) to a single JSON file. This is perfect for backups or migrating your setup to a new computer. Paths are made portable using environment variables (%LOCALAPPDATA%, etc.) for easy sharing. You can choose to either add imported rules to your existing set or completely replace them.

- **Trust Publishers/Digital Certificates**: Automatically allow applications signed with a trusted digital certificate. You can also manage your own list of trusted publishers to automatically allow any software they create.
    
- **Light & Dark Themes:** A clean, modern user interface that's easy on the eyes, day or night, with DPI scaling support for multi-monitor setups.
    
- **100% Local and Private:** Minimal Firewall contains no telemetry, does not connect to the internet, and stores all rules and logs locally in your `%LocalAppData%` folder.
    
- **Portable:** Minimal Firewall is a single executable that requires no installation. All rules are native to Windows Firewall, so no custom drivers or services are left behind.
    - Minimal Firewall runs with administrator rights. If its executable or settings sit in a folder other programs can write to (Downloads, Desktop, a folder made under `C:\`), any program could replace it or add its own trust rules without a UAC prompt. Settings → Protection then shows a warning and **Install to Program Files**, which copies the executable to `%ProgramFiles%\MinimalFirewall` and the settings to `%ProgramData%\MinimalFirewall` (only SYSTEM and Administrators can change either). **Start with Windows** (an elevated logon task) can only be turned on for a protected copy. If `%ProgramData%\MinimalFirewall` already exists and other programs can change it (for example after clicking **Continue** on Explorer's permission prompt for it), the installer offers to rename it to `MinimalFirewall.old-<date>` and create a new protected folder; the old files are kept.
    - If File Explorer offers to "permanently get access" to `%ProgramData%\MinimalFirewall`, choose Cancel: Continue lets every program you run change the folder, and Minimal Firewall then stops using the settings in it (it says so at startup and explains how to get them back).
    



## Why Use Minimal Firewall?

Minimal Firewall offers a secure and integrated approach by managing the native Windows Firewall, eliminating the need for custom drivers or risky system modifications.

|Feature|Minimal Firewall|TinyWall|SimpleWall|Fort Firewall|
|---|---|---|---|---|
|**Size**|~2MB|~2MB|~1MB|~6MB|
|**Portability**|✅|❌|✅|✅|
|**Requires Core Isolation Off?**|No|No|No|Yes|
|**Connection Alerts**|✅|❌|✅|✅|
|**Advanced Rule Editor**|✅|❌|✅|✅|
|**Domain Name Blocking**|✅|✅|✅|❌| 
|**Firewall Change Auditing**|✅|❌|❌|❌|
|**Wildcards**|✅|❌|❌|✅|
|**Open Source**|✅|✅|✅|✅|
|**Avoids low-level filters**|✅|✅|❌|❌|



## Screenshots

![dashboard](https://github.com/deminimis/minimalfirewall/blob/main/assets/dashboard1.png)
![rulees](https://github.com/deminimis/minimalfirewall/blob/main/assets/rules.png)
![lighttheme](https://github.com/deminimis/minimalfirewall/blob/main/assets/lighttheme.png)
![dashboard and poup](https://github.com/deminimis/minimalfirewall/blob/main/assets/dashboard2.png)




## FAQ

1. **Do I need to keep the app running?**
    
    - You do not need to keep the app running to ensure the firewall rules are hardened. These are persistent changes until you unlock it in the app. You only need to run the app when you want to authorize a new program, change a rule, or review the historical ledger in the Audit tab. Wildcard rules are only automatically added if the app is open (or closed to tray). If the app is closed, any new updates to the wildcard folders will silently fail until you open the app again.
  
2. **How do I completely uninstall Minimal Firewall?**

    - Because the application is portable, you can simply delete the executable file. To remove the configuration files, delete the `MinimalFirewall` folder located in `%LocalAppData%` (you can open this folder quickly via the Settings tab). To clean up the rules it has created, you have two options on the Settings tab: "Delete all Minimal Firewall rules" (removes only app-created rules) or "Revert Windows Firewall" (resets the entire firewall configuration to factory defaults).
  
3. **Does this work with other antivirus or security software?**

   - Yes. Minimal Firewall is designed to be compatible with other security products. It does not install any kernel drivers or low-level services. It exclusively uses the official `NetFwTypeLib` COM library, which is the standard Microsoft API for managing the built-in Windows Firewall. This prevents the types of conflicts that can occur with firewalls that use their own filtering drivers.

## Security by Default

By leveraging the battle-tested Windows Defender Firewall, Minimal Firewall avoids reinventing the wheel. It uses documented Microsoft APIs to ensure stability and security.

- **No Service Required:** Creates persistent Windows Firewall rules, eliminating the need for its own background service.
    
- **No Network Activity:** The application itself makes no network connections. No telemetry, no update checks, no "phoning home."
    
- **Auditing:** Allows you to see if other applications silently add or change rules in the Windows Firewall.
    

### Secure Rule Creation

- Follows Microsoft's [best practices](https://support.microsoft.com/en-us/windows/risks-of-allowing-apps-through-windows-firewall-654559af-3f54-3dcf-349f-71ccd90bcc5c) for firewall management by favoring application-based rules over risky port-based rules.
    
- Program-specific rules use executable paths. Store (UWP) package-scoped creation and replacement are refused: the current COM rule writer cannot enforce a package SID. Importing a backup skips such rules, restores the rest and leaves the existing ones in place. A package name in a description does not restrict traffic. Existing rules are not automatically changed; disabled legacy UWP-tagged rules are not re-enabled without a native package ID. Review older app-created UWP rules in Windows Firewall before relying on them.
    

## Technical Architecture

Minimal Firewall is a **Windows Forms** application written in **C#** on the **.NET 10** platform. It serves as a user-friendly management layer for the native **Windows Firewall with Advanced Security**.

- **Core Interaction:** It uses the `NetFwTypeLib` COM Interop library to interact with the `INetFwPolicy2` interface, which is the standard API for managing Windows Firewall rules and policies.
    
- **Connection Alerting:** It listens for Event ID `5157` ("The Windows Filtering Platform has blocked a connection") in the Windows Security event log. This is a native, efficient way to detect blocked connection attempts without a custom driver.
    
- **Auditing:** It uses a `ManagementEventWatcher` (WMI) to monitor for real-time changes to the `MSFT_NetFirewallRule` class, allowing it to detect when other processes modify the firewall ruleset. It maintains a complete local cache to accurately track rule history and changes.
    
- **Live Traffic:** The live connection monitor uses the `GetExtendedTcpTable` function from `iphlpapi.dll` to retrieve a list of active TCP connections and their associated Process IDs.

- - **Domain Resolution:** For domain-based rules, the application uses the native Windows `DnsQuery()` API to resolve hostnames to IP addresses. A thread-safe background timer polls for DNS changes at user-defined intervals (to seamlessly handle CDNs and dynamic IPs) and translates these into standard IP-blocking rules within the Windows Firewall engine.
    
- **Performance:** The UI utilizes double buffering for smooth data grid rendering and optimized polling for live connections to minimize CPU usage.
    
- **No Drivers:** It does not use any custom kernel drivers, relying entirely on documented Windows APIs for maximum stability and security.


## Special Thanks
For dark theme, Minimal Firewall uses a modified version of [Dark-Mode-Forms](https://github.com/BlueMystical/Dark-Mode-Forms). 
    

## Windows 10: Wi-Fi says “No Internet” in Lockdown

1. Check whether Windows still shows the Wi-Fi network as **connected**. An association failure is not the same as a blocked DHCP lease, name resolution, or Windows' Internet-status probe. In a local terminal, `netsh wlan show interfaces` shows association and `ipconfig /all` shows the lease, gateway and DNS servers. Do not post the full output publicly.
2. If connected, a missing DHCP lease (often only a 169.254.x.x IPv4 address on an IPv4 LAN) points to DHCP, not DNS. With a valid lease and gateway, `nslookup example.com` checks DNS separately. If web access works but the icon still says “No Internet”, check the NCSI probe or deployment policy rather than opening all traffic.
3. For local recovery, the tray menu has **Disable Lockdown**. **Block All Traffic** is a separate, explicit block: it can still block connections after Lockdown is disabled. Do not remove unrelated rules or reset Windows Firewall. Managed policy may require the network administrator.
4. Do not allow every service hosted by `svchost.exe`. The maintained prerequisites are scoped to named services and protocols; mDNS and LLMNR are for local discovery, not general Internet connectivity. An explicit block can override an allow. Use the activity log to identify the blocked service/protocol before adding an exception.
5. Some services, such as BITS or the Microsoft account services that OneDrive needs, connect on behalf of the signed-in account. Windows then ignores rules for the service name, and the connection stays blocked. Minimal Firewall shows it as “Blocked although a rule allows the service”. Choose **My Windows account** in the service list to create a rule for `svchost.exe` that is limited to your account and that port.

## Contributing

Contributions are welcome! Please submit an issue, a discussion, or a pull request. Feel free to drop a question or discussion in the discussions tab. 


## Build Instructions

#### Prerequisites
* Visual Studio Community 2026
  * When installing Visual Studio, make sure you select the ".NET desktop development" workload (which includes Windows Forms).

#### Step 1: Clone this repo
* When you open up Visual Studio, click clone the repo if you haven't already.

#### Step 2: Open the .sln
* Open the `.sln`. It should now build correctly. If not, go to the next steps.

_____

#### Step 3: Restore NuGet packages
* Right-click "Solution 'MinimalFirewall'" in Solution Explorer and select "Restore NuGet Packages". The package list lives in the project files; do not add packages by hand. (The app has its own `SlidingCache`, so `Microsoft.Extensions.Caching.Memory` is not needed.)

#### Step 4: Check the COM Reference
* In Solution Explorer, expand the MinimalFirewall project, then expand Dependencies > COM. You should see NetFwTypeLib. If it has a yellow warning icon, right-click it and select "Remove". Then, right-click on Dependencies and select Add COM Reference....In the list, find and check the box for "NetFwTypeLib". 

#### Step 5: Build
* Set configuration manager to x64, and build.

#### Build and test from the command line (same as CI)
The `NetFwTypeLib` COM reference needs the .NET Framework MSBuild, so build with `msbuild` from a Developer PowerShell for Visual Studio, then run the tests without rebuilding:

```powershell
msbuild src/MinimalFirewall.sln /t:Restore /p:Configuration=Release /p:Platform=x64
msbuild src/MinimalFirewall.sln /t:Build /p:Configuration=Release /p:Platform=x64
dotnet test tests/MinimalFirewall.Tests/MinimalFirewall.Tests.csproj --no-build --no-restore --configuration Release --property:Platform=x64
```

`RealWindowsFirewallTests` adds and removes rules and scheduled tasks in the real Windows Firewall, so it is skipped unless `MFW_REAL_FIREWALL_TESTS=1` is set and the tests run as administrator. CI sets it; locally, use a disposable machine.

The tests that need no Windows APIs are also in a cross-platform project that runs with the .NET SDK alone, on Windows, Linux or macOS:

```bash
dotnet test tests/MinimalFirewall.CoreTests/MinimalFirewall.CoreTests.csproj
```



### Thanks to
@shewolf56
@Hanatarou

## License

Minimal Firewall is licensed under the GNU Affero General Public License v3 (AGPL v3). For commercial or proprietary licensing, please contact me.
