using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

using Firewall.Traffic.ViewModels;
using MinimalFirewall.TypedObjects;
using DarkModeForms;
using static DarkModeForms.OSThemeColors;

namespace MinimalFirewall
{
    public partial class SettingsControl : UserControl
    {
        private AppSettings _appSettings = null!;
        private StartupService _startupService = null!;
        private PublisherWhitelistService _whitelistService = null!;
        private FirewallActionsService _actionsService = null!;
        private UserActivityLogger _activityLogger = null!;
        private MainViewModel _mainViewModel = null!;
        private readonly FirewallConfigTransferCoordinator _transferCoordinator = new();
        private ImageList _appImageList = null!;
        private readonly CheckBox wslSupportCheck = new()
        {
            Name = "wslSupportCheck",
            Text = "Allow WSL2/Hyper-V Internet access in Lockdown",
            AutoSize = true,
            UseVisualStyleBackColor = true,
        };
        private bool _revertingStartupSwitch;

        private readonly DarkModeForms.ThemedLabel locationWarningLabel = new()
        {
            Name = "locationWarningLabel",
            AutoSize = true,
            UseMnemonic = false,
            Visible = false,
        };

        private readonly Button installButton = new()
        {
            Name = "installButton",
            Text = "Install to Program Files...",
            BackColor = Color.FromArgb(55, 55, 55),
            FlatStyle = FlatStyle.Flat,
            ForeColor = Color.White,
            UseVisualStyleBackColor = false,
            Visible = false,
        };

        /// <summary>Raised with the installed executable's path when the user wants to switch to it.</summary>
        public event Action<string>? RestartFromInstalledCopyRequested;


        public event Action? ThemeChanged;
        public event Action? IconVisibilityChanged;
        public event Func<Task>? DataRefreshRequested;
        public event Action? AutoRefreshTimerChanged;
        public event Action? TrafficMonitorSettingChanged;

        public SettingsControl()
        {
            InitializeComponent();
            BuildCardLayout();
        }

        #region Card layout
        // The designer places every control at a fixed position in a 680 px column. Re-parent them into
        // titled cards that flow two per row on wide windows and one per row on narrow ones.
        private readonly List<Control> _cards = [];
        private FlowLayoutPanel? _cardFlow;

        private void BuildCardLayout()
        {
            float dpi = DeviceDpi / 96f;
            int S(int value) => (int)Math.Round(value * dpi);

            Control Row(params Control[] controls)
            {
                var row = new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = true, Margin = new Padding(0, 0, 0, S(4)) };
                KeepTransparent(row);
                foreach (var control in controls)
                {
                    control.Anchor = AnchorStyles.Left;
                    if (control is Button button)
                    {
                        button.AutoSize = true;
                        button.AutoSizeMode = AutoSizeMode.GrowAndShrink;
                        button.MinimumSize = new Size(S(150), S(30));
                        button.Padding = new Padding(S(8), 0, S(8), 0);
                    }
                    else if (control is Label or CheckBox)
                    {
                        control.AutoSize = true;
                    }
                    control.Margin = new Padding(0, S(4), S(10), S(4));
                    row.Controls.Add(control);
                }
                return row;
            }

            Control Card(string title, params Control[] rows)
            {
                var header = new DarkModeForms.ThemedLabel
                {
                    Text = title,
                    UseMnemonic = false,
                    AutoSize = true,
                    Font = new Font(Font.FontFamily, Font.SizeInPoints * 1.15f, FontStyle.Bold),
                    Margin = new Padding(0, 0, 0, S(8)),
                };
                var body = new FlowLayoutPanel
                {
                    FlowDirection = FlowDirection.TopDown,
                    WrapContents = false,
                    AutoSize = true,
                    AutoSizeMode = AutoSizeMode.GrowAndShrink,
                    Margin = Padding.Empty,
                };
                KeepTransparent(body);
                body.Controls.Add(header);
                body.Controls.AddRange(rows);
                var card = new DarkModeForms.ThemedPanel
                {
                    AutoSize = true,
                    AutoSizeMode = AutoSizeMode.GrowAndShrink,
                    Padding = new Padding(S(16), S(12), S(16), S(12)),
                    Margin = new Padding(0, 0, S(16), S(16)),
                };
                // An auto-sized panel ignores Padding for a child at (0,0); place the body inside it explicitly.
                body.Location = new Point(card.Padding.Left, card.Padding.Top);
                card.Controls.Add(body);
                _cards.Add(card);
                return card;
            }

            DarkModeForms.ThemedLabel Caption(string text) => new() { Text = text, AutoSize = true, Margin = new Padding(0, S(10), 0, S(2)) };

            label1.Text = "DNS refresh:";
            autoRefreshLabel1.Text = "List refresh:";
            coffeePictureBox.Size = new Size(S(32), S(32));
            coffeePictureBox.SizeMode = PictureBoxSizeMode.Zoom;

            var general = Card("General",
                Row(closeToTraySwitch),
                Row(startOnStartupSwitch),
                Row(darkModeSwitch, autoThemeSwitch),
                Row(popupsSwitch),
                Row(showAppIconsSwitch),
                Row(trafficMonitorSwitch),
                Row(loggingSwitch),
                Row(autoRefreshLabel1, autoRefreshTextBox, autoRefreshLabel2),
                Row(label1, dnsRefreshNumericUpDown, themedLabel1),
                Row(searchEngineLabel, searchEngineComboBox));

            locationWarningLabel.MaximumSize = new Size(S(520), 0);
            installButton.FlatAppearance.BorderSize = 0;
            installButton.Click += InstallButton_Click;

            var protection = Card("Protection",
                Row(locationWarningLabel),
                Row(installButton),
                Row(autoAllowWhitelistedPublishersCheck),
                Row(managePublishersButton),
                Row(autoAllowSystemSignedAppsCheck),
                Row(viewTrustedCertsButton),
                Row(excludedFoldersButton),
                Row(auditAlertsSwitch),
                Row(wslSupportCheck));

            var data = Card("Rules & data",
                Row(exportRulesButton, importMergeButton, importReplaceButton),
                Row(cleanUpOrphanedRulesButton, openFirewallButton, openAppDataButton),
                Row(exportDiagnosticButton),
                Caption("Danger zone — cannot be undone"),
                Row(deleteAllRulesButton, revertFirewallButton));

            var about = Card("About",
                Row(versionLabel, checkForUpdatesButton),
                Row(helpLink, forumLink, reportProblemLink),
                Row(coffeePictureBox, coffeeLinkLabel));

            // Controls that only made sense in the fixed layout.
            dividerPanel1.Visible = false;
            dividerPanel2.Visible = false;
            coffeePanel.Visible = false;

            // A setting added to the designer but not listed above would stay hidden behind the cards.
            // Show it in a "More" card instead, keeping controls on the same designer line together.
            var lines = new List<List<Control>>();
            foreach (var control in mainSettingsPanel.Controls.Cast<Control>()
                .Where(c => c != dividerPanel1 && c != dividerPanel2 && c != coffeePanel)
                .OrderBy(c => c.Top).ThenBy(c => c.Left).ToList())
            {
                if (lines.Count > 0 && control.Top - lines[^1][0].Top < control.Height) lines[^1].Add(control);
                else lines.Add([control]);
            }
            var cards = new List<Control> { general, protection, data };
            if (lines.Count > 0)
            {
                cards.Add(Card("More", [.. lines.Select(line => Row([.. line.OrderBy(c => c.Left)]))]));
            }
            cards.Add(about);

            _cardFlow = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                AutoScroll = true,
                FlowDirection = FlowDirection.LeftToRight,
                WrapContents = true,
                Padding = new Padding(S(16)),
            };
            _cardFlow.Controls.AddRange([.. cards]);
            _cardFlow.Resize += (_, _) => SizeCards();
            mainSettingsPanel.AutoScroll = false;
            mainSettingsPanel.Controls.Add(_cardFlow);
            _cardFlow.BringToFront();
            SizeCards();
        }

        // The theme pass repaints every panel in the window color; inner layout panels must show the card instead.
        private static void KeepTransparent(Control panel)
        {
            panel.BackColor = Color.Transparent;
            panel.BackColorChanged += (_, _) =>
            {
                if (panel.BackColor != Color.Transparent)
                {
                    panel.BackColor = Color.Transparent;
                }
            };
        }

        private void SizeCards()
        {
            if (_cardFlow == null)
            {
                return;
            }

            float dpi = DeviceDpi / 96f;
            int gap = (int)Math.Round(16 * dpi);
            int available = _cardFlow.ClientSize.Width
                - _cardFlow.Padding.Horizontal
                - SystemInformation.VerticalScrollBarWidth;

            int columns = available >= 2 * (int)Math.Round(380 * dpi) + gap ? 2 : 1;
            int width = Math.Max(
                (int)Math.Round(300 * dpi),
                (available - gap * (columns - 1)) / columns);

            _cardFlow.SuspendLayout();

            for (int i = 0; i < _cards.Count; i++)
            {
                var card = _cards[i];
                int contentWidth = Math.Max(0, width - card.Padding.Horizontal);

                card.MinimumSize = new Size(width, 0);
                card.MaximumSize = new Size(width, 0);

                if (card.Controls.Count > 0)
                {
                    card.Controls[0].MaximumSize = new Size(contentWidth, 0);

                    foreach (Control row in card.Controls[0].Controls)
                    {
                        row.MaximumSize = new Size(contentWidth, 0);
                    }
                }

                _cardFlow.SetFlowBreak(card, (i + 1) % columns == 0);
            }

            _cardFlow.ResumeLayout(true);
            _cardFlow.PerformLayout();

            int rows = (_cards.Count + columns - 1) / columns;
            int contentHeight = _cardFlow.Padding.Vertical;

            for (int row = 0; row < rows; row++)
            {
                contentHeight += _cards
                    .Skip(row * columns)
                    .Take(columns)
                    .Max(card => card.Height + card.Margin.Vertical);
            }

            _cardFlow.AutoScrollMinSize = new Size(0, contentHeight);
        }

        protected override void OnDpiChangedAfterParent(EventArgs e)
        {
            base.OnDpiChangedAfterParent(e);
            SizeCards();
        }
        #endregion

        public void Initialize(
            AppSettings appSettings,
            StartupService startupService,
            PublisherWhitelistService whitelistService,
            FirewallActionsService actionsService,
            UserActivityLogger activityLogger,
            MainViewModel mainViewModel,
            ImageList appImageList,
            string version)
        {
            _appSettings = appSettings;
            _startupService = startupService;
            _whitelistService = whitelistService;
            _actionsService = actionsService;
            _activityLogger = activityLogger;
            _mainViewModel = mainViewModel;
            _appImageList = appImageList;

            versionLabel.Text = version;
            loggingSwitch.CheckedChanged += new System.EventHandler(LoggingSwitch_CheckedChanged);

            // Wire live-apply handlers for controls that the Designer does not already wire.
            closeToTraySwitch.CheckedChanged += new System.EventHandler(CloseToTraySwitch_CheckedChanged);
            autoAllowWhitelistedPublishersCheck.CheckedChanged += new System.EventHandler(AutoAllowWhitelistedPublishersCheck_CheckedChanged);
            autoAllowSystemSignedAppsCheck.CheckedChanged += new System.EventHandler(AutoAllowSystemSignedAppsCheck_CheckedChanged);
            auditAlertsSwitch.CheckedChanged += new System.EventHandler(AuditAlertsSwitch_CheckedChanged);
            wslSupportCheck.CheckedChanged += new System.EventHandler(WslSupportCheck_CheckedChanged);
            autoRefreshTextBox.Leave += new System.EventHandler(AutoRefreshTextBox_Leave);

            if (_appImageList != null && _appImageList.Images.ContainsKey("coffee.png"))
            {
                coffeePictureBox.Image = _appImageList.Images["coffee.png"];
            }

            UpdateLocationWarning();
        }

        /// <summary>
        /// Shows a warning and the install button when a standard user could change the
        /// executable or the configuration this elevated process trusts, and says so when settings
        /// in the ProgramData folder are not used for that reason.
        /// </summary>
        private void UpdateLocationWarning()
        {
            var exeLocation = _startupService.CheckExecutableLocation();
            var configLocation = SecureLocationInspector.CheckDataDirectory(
                ConfigPathManager.GetActiveRootDirectory(),
                ConfigPathManager.TrustFileNames);

            string? problem = !exeLocation.IsSecure ? exeLocation.Problem
                : !configLocation.IsSecure ? configLocation.Problem
                : null;

            bool warn = problem != null;
            string locationText = warn
                ? "\u26A0 Other programs can change Minimal Firewall's files without a UAC prompt:\n" +
                  problem + "\n" +
                  "They could replace the program or add their own trust rules. Install to Program Files to protect them. " +
                  "\"Start with Windows\" stays off until then."
                : string.Empty;

            var ignored = ConfigPathManager.GetIgnoredProtectedData();
            string ignoredText = ignored != null ? SettingsFolderAccess.SummarizeIgnoredData(ignored) : string.Empty;

            locationWarningLabel.Text = string.Join("\n\n", new[] { ignoredText, locationText }.Where(text => text.Length > 0));
            bool showWarning = warn || ignored != null;
            locationWarningLabel.Visible = showWarning;
            installButton.Visible = showWarning; // installing also replaces the unprotected ProgramData folder
            locationWarningLabel.Parent?.Visible = showWarning;
            installButton.Parent?.Visible = showWarning;
        }

        private void InstallButton_Click(object? sender, EventArgs e) => RunSecureInstall(requestStartWithWindows: false);

        private void RunSecureInstall(bool requestStartWithWindows)
        {
            string? currentExe = Environment.ProcessPath;
            if (string.IsNullOrEmpty(currentExe))
            {
                return;
            }

            var confirm = Messenger.MessageBox(
                "Minimal Firewall will be copied to\n" + SecureInstallService.InstallDirectory + "\n\n" +
                "and its settings and rules to\n" + ConfigPathManager.GetProtectedDataDirectory() + "\n\n" +
                "Only administrators can change these folders, so other programs cannot replace the program " +
                "or add their own trust rules. Your firewall rules in Windows are not changed.\n\nContinue?",
                "Install to Program Files",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);
            if (confirm != DialogResult.Yes)
            {
                return;
            }

            // Setting the folder aside is the user's decision: it may hold rules of an earlier install.
            bool setAsideDataFolder = SecureInstallService.DataDirectoryNeedsSettingAside();
            if (setAsideDataFolder && Messenger.MessageBox(
                    ConfigPathManager.GetProtectedDataDirectory() + "\nalready exists, and other programs can change it, " +
                    "so its files cannot be trusted.\n\n" +
                    "Minimal Firewall can rename that folder and create a new, protected one with the settings and rules " +
                    "you are using now. Nothing is deleted: the old files stay in the renamed folder.\n\nContinue?",
                    "Install to Program Files",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning) != DialogResult.Yes)
            {
                return;
            }

            // Write pending changes first so the copy carries them.
            SaveSettingsFromUI();

            bool startWithWindows = requestStartWithWindows || startOnStartupSwitch.Checked;
            if (startWithWindows)
            {
                _appSettings.StartOnSystemStartup = true;
                _appSettings.Save();
            }

            // Entries that auto-allow programs only move into the protected folder after the user
            // has seen them: while they lived in an unprotected folder, any program could add one.
            string configRoot = ConfigPathManager.GetActiveRootDirectory();
            bool carryOverAutoAllow = true;
            if (!SecureLocationInspector.CheckDataDirectory(configRoot, ConfigPathManager.TrustFileNames).IsSecure)
            {
                var entries = SecureInstallService.DescribeTrustEntries(configRoot);
                if (entries.Count > 0)
                {
                    const int shown = 15;
                    string list = string.Join("\n", entries.Take(shown).Select(line => "  \u2022 " + line)) +
                                  (entries.Count > shown ? $"\n  \u2026 and {entries.Count - shown} more" : string.Empty);
                    carryOverAutoAllow = Messenger.MessageBox(
                        "These entries let programs through without asking. They were stored where other programs " +
                        "could change them, so check that you added each one yourself:\n\n" + list + "\n\n" +
                        "Yes: carry them over to the installed copy.\nNo: leave them behind and add the ones you need again.",
                        "Install to Program Files",
                        MessageBoxButtons.YesNo,
                        MessageBoxIcon.Warning) == DialogResult.Yes;
                }
            }

            var result = SecureInstallService.Install(
                currentExe,
                configRoot,
                startWithWindows,
                carryOverAutoAllow,
                setAsideDataFolder);
            _activityLogger.LogChange("Install to Program Files", result.Succeeded ? $"Installed to {result.InstalledExePath}" : result.Message);

            if (!result.Succeeded || result.InstalledExePath == null)
            {
                Messenger.MessageBox(result.Message, "Install to Program Files", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            var restart = Messenger.MessageBox(
                result.Message + "\n\nSwitch to the installed copy now? This copy will close; Lockdown and your rules stay as they are. " +
                "You can delete the old executable afterwards.",
                "Install to Program Files",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Information);
            if (restart == DialogResult.Yes)
            {
                RestartFromInstalledCopyRequested?.Invoke(result.InstalledExePath);
            }
        }

        public void ApplyThemeFixes()
        {
            static void StyleButton(Button btn)
            {
                btn.FlatAppearance.BorderSize = 1;
                btn.FlatAppearance.BorderColor = Theme.Colors.ControlDark;
                btn.ForeColor = Theme.Colors.TextActive;
            }

            var buttonsToStyle = new[] {
                deleteAllRulesButton, revertFirewallButton, managePublishersButton,
                openFirewallButton, openAppDataButton, checkForUpdatesButton,
                cleanUpOrphanedRulesButton, exportRulesButton, importMergeButton,
                importReplaceButton, exportDiagnosticButton, viewTrustedCertsButton,
                excludedFoldersButton, installButton
            };

            foreach (var btn in buttonsToStyle)
            {
                StyleButton(btn);
            }

            // Apply theme to dividers
            dividerPanel1.BackColor = Theme.Colors.ControlDark;
            dividerPanel2.BackColor = Theme.Colors.ControlDark;
        }

        public void LoadSettingsToUI()
        {
            if (_appSettings == null)
            {
                return;
            }

            closeToTraySwitch.Checked = _appSettings.CloseToTray;
            startOnStartupSwitch.Checked = _appSettings.StartOnSystemStartup;
            autoThemeSwitch.Checked = _appSettings.Theme == "Auto";
            darkModeSwitch.Checked = _appSettings.IsEffectiveDarkTheme;
            darkModeSwitch.Enabled = !autoThemeSwitch.Checked;
            popupsSwitch.Checked = _appSettings.IsPopupsEnabled;
            loggingSwitch.Checked = _appSettings.IsLoggingEnabled;
            autoRefreshTextBox.Text = _appSettings.AutoRefreshIntervalMinutes.ToString();
            trafficMonitorSwitch.Checked = _appSettings.IsTrafficMonitorEnabled;
            showAppIconsSwitch.Checked = _appSettings.ShowAppIcons;
            autoAllowWhitelistedPublishersCheck.Checked = _appSettings.AutoAllowWhitelistedPublishers;
            autoAllowSystemSignedAppsCheck.Checked = _appSettings.AutoAllowSystemSignedApps;
            auditAlertsSwitch.Checked = _appSettings.AlertOnForeignRules;
            wslSupportCheck.Checked = _appSettings.EnableWslSupport == true;
            managePublishersButton.Enabled = true;
            dnsRefreshNumericUpDown.Value = _appSettings.DnsRefreshIntervalMinutes > 0 ? _appSettings.DnsRefreshIntervalMinutes : 4;
            searchEngineComboBox.SelectedItem = searchEngineComboBox.Items.Contains(_appSettings.SearchEngine) ? _appSettings.SearchEngine : "Google";
        }

        public void SaveSettingsFromUI()
        {
            if (_appSettings == null)
            {
                return;
            }

            _appSettings.CloseToTray = closeToTraySwitch.Checked;
            _appSettings.StartOnSystemStartup = startOnStartupSwitch.Checked;
            // Preserve "Auto" theme — the live AutoThemeSwitch_CheckedChanged handler already keeps
            // _appSettings.Theme in sync; this line only runs on form close and must not clobber it.
            _appSettings.Theme = autoThemeSwitch.Checked ? "Auto" : (darkModeSwitch.Checked ? "Dark" : "Light");
            _appSettings.IsPopupsEnabled = popupsSwitch.Checked;
            _appSettings.IsLoggingEnabled = loggingSwitch.Checked;

            if (int.TryParse(autoRefreshTextBox.Text, out int val) && val >= 1)
            {
                _appSettings.AutoRefreshIntervalMinutes = val;
            }

            _appSettings.IsTrafficMonitorEnabled = trafficMonitorSwitch.Checked;
            _appSettings.ShowAppIcons = showAppIconsSwitch.Checked;
            _appSettings.AutoAllowWhitelistedPublishers = autoAllowWhitelistedPublishersCheck.Checked;
            _appSettings.AutoAllowSystemSignedApps = autoAllowSystemSignedAppsCheck.Checked;
            _appSettings.AlertOnForeignRules = auditAlertsSwitch.Checked;

            _activityLogger.IsEnabled = _appSettings.IsLoggingEnabled;

            if (!_appSettings.IsTrafficMonitorEnabled)
            {
                _mainViewModel?.TrafficMonitorViewModel?.StopMonitoring();
            }

            IconVisibilityChanged?.Invoke();
            AutoRefreshTimerChanged?.Invoke();
            if (searchEngineComboBox.SelectedItem is string engine) _appSettings.SearchEngine = engine;
            _appSettings.DnsRefreshIntervalMinutes = (int)dnsRefreshNumericUpDown.Value;
            _appSettings.Save();
        }

        public void ApplyTheme(bool _isDark)
        {
            foreach (var link in new[] { helpLink, reportProblemLink, forumLink, coffeeLinkLabel })
            {
                link.LinkColor = Theme.Colors.LinkText;
                link.VisitedLinkColor = Theme.Colors.LinkText;
            }

            if (_appImageList != null && _appImageList.Images.ContainsKey("coffee.png"))
            {
                Image? coffeeImage = _appImageList.Images["coffee.png"];
                if (coffeeImage != null)
                {
                    Image? oldImage = coffeePictureBox.Image;
                    coffeePictureBox.Image = RecolorImage(coffeeImage, Theme.Colors.GraphicAccent);

                    // Only dispose if it's not the original resource from ImageList
                    if (oldImage != null && oldImage != coffeeImage)
                    {
                        oldImage.Dispose();
                    }
                }
            }
        }

        private static Bitmap RecolorImage(Image image, Color color)
        {
            var bmp = new Bitmap(image.Width, image.Height);
            using var g = Graphics.FromImage(bmp);
            float r = color.R / 255f, cg = color.G / 255f, b = color.B / 255f;
            var matrix = new System.Drawing.Imaging.ColorMatrix([
                [0, 0, 0, 0, 0],
                [0, 0, 0, 0, 0],
                [0, 0, 0, 0, 0],
                [0, 0, 0, 1, 0],
                [r, cg, b, 0, 1]
            ]);
            using var attr = new System.Drawing.Imaging.ImageAttributes();
            attr.SetColorMatrix(matrix);
            g.DrawImage(image, new Rectangle(0, 0, image.Width, image.Height), 0, 0, image.Width, image.Height, GraphicsUnit.Pixel, attr);
            return bmp;
        }

        private void AutoThemeSwitch_CheckedChanged(object? sender, EventArgs e)
        {
            darkModeSwitch.Enabled = !autoThemeSwitch.Checked;
            if (_appSettings != null)
            {
                _appSettings.Theme = autoThemeSwitch.Checked ? "Auto" : (darkModeSwitch.Checked ? "Dark" : "Light");
                ThemeChanged?.Invoke();
            }
        }

        private void DarkModeSwitch_CheckedChanged(object? sender, EventArgs e)
        {
            if (_appSettings != null && !autoThemeSwitch.Checked)
            {
                _appSettings.Theme = darkModeSwitch.Checked ? "Dark" : "Light";
                ThemeChanged?.Invoke();
            }
        }

        private void StartOnStartupSwitch_CheckedChanged(object? sender, EventArgs e)
        {
            if (_revertingStartupSwitch || _appSettings == null || _startupService == null)
            {
                return;
            }

            bool enable = startOnStartupSwitch.Checked;
            if (enable && !_startupService.SetStartup(true))
            {
                // The logon task would run an executable other programs can replace, elevated and
                // without a UAC prompt. Keep it off until the program is installed somewhere safe.
                _revertingStartupSwitch = true;
                try
                {
                    startOnStartupSwitch.Checked = false;
                }
                finally
                {
                    _revertingStartupSwitch = false;
                }

                _appSettings.StartOnSystemStartup = false;
                var location = _startupService.CheckExecutableLocation();
                var answer = Messenger.MessageBox(
                    "\"Start with Windows\" runs Minimal Firewall with administrator rights at every sign-in, without a UAC prompt.\n\n" +
                    "It stays off because other programs can change the executable:\n" + location.Problem + "\n\n" +
                    "Install Minimal Firewall to Program Files now? \"Start with Windows\" is then turned on for the installed copy.",
                    "Start with Windows",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning);
                if (answer == DialogResult.Yes)
                {
                    RunSecureInstall(requestStartWithWindows: true);
                }

                return;
            }

            _appSettings.StartOnSystemStartup = enable;
            if (!enable)
            {
                _startupService.SetStartup(false);
            }
        }

        private void PopupsSwitch_CheckedChanged(object? sender, EventArgs e)
        {
            _appSettings?.IsPopupsEnabled = popupsSwitch.Checked;
        }

        private void LoggingSwitch_CheckedChanged(object? sender, EventArgs e)
        {
            if (_appSettings != null)
            {
                _appSettings.IsLoggingEnabled = loggingSwitch.Checked;
                _activityLogger.IsEnabled = _appSettings.IsLoggingEnabled;
            }
        }

        private void TrafficMonitorSwitch_CheckedChanged(object? sender, EventArgs e)
        {
            if (_appSettings != null)
            {
                _appSettings.IsTrafficMonitorEnabled = trafficMonitorSwitch.Checked;
                TrafficMonitorSettingChanged?.Invoke();
            }
        }

        private void ShowAppIconsSwitch_CheckedChanged(object? sender, EventArgs e)
        {
            if (_appSettings != null)
            {
                _appSettings.ShowAppIcons = showAppIconsSwitch.Checked;
                IconVisibilityChanged?.Invoke();
            }
        }

        private void CloseToTraySwitch_CheckedChanged(object? sender, EventArgs e)
        {
            _appSettings?.CloseToTray = closeToTraySwitch.Checked;
        }

        private void AutoAllowWhitelistedPublishersCheck_CheckedChanged(object? sender, EventArgs e)
        {
            _appSettings?.AutoAllowWhitelistedPublishers = autoAllowWhitelistedPublishersCheck.Checked;
        }

        private void AutoAllowSystemSignedAppsCheck_CheckedChanged(object? sender, EventArgs e)
        {
            _appSettings?.AutoAllowSystemSignedApps = autoAllowSystemSignedAppsCheck.Checked;
        }


        private void AuditAlertsSwitch_CheckedChanged(object? sender, EventArgs e)
        {
            _appSettings?.AlertOnForeignRules = auditAlertsSwitch.Checked;
        }

        private void WslSupportCheck_CheckedChanged(object? sender, EventArgs e)
        {
            if (_appSettings == null || _actionsService == null)
            {
                return;
            }

            bool enabled = wslSupportCheck.Checked;
            if (_appSettings.EnableWslSupport == enabled && _actionsService.WslSupportEnabled == enabled)
            {
                return;
            }

            if (enabled && Messenger.MessageBox(
                    "WSL2 and Hyper-V reach the Internet through the Windows kernel. Turning this on lets the kernel " +
                    "(the \"System\" process) connect to any address while Lockdown is on, not only the local network.\n\n" +
                    "SMB to the Internet stays blocked either way.\n\nTurn it on?",
                    "WSL2/Hyper-V support",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning) != DialogResult.Yes)
            {
                wslSupportCheck.Checked = false; // re-enters with enabled == false and stored false: no change
                return;
            }

            _appSettings.EnableWslSupport = enabled;
            _actionsService.WslSupportEnabled = enabled;
            _activityLogger?.LogChange("WSL2/Hyper-V support", enabled ? "Enabled" : "Disabled");

            // Lockdown rules are only present while Lockdown is on; apply the new scope right away.
            if (MainViewModel.IsLockedDown)
            {
                _actionsService.EnsureLockdownPrerequisitesOnStartup();
                // Rules that could not be applied for the new scope are reported, with the
                // option to turn Lockdown off.
                _mainViewModel?.StartLockdownHealthCheck(NetworkConnectivity.Unknown);
            }
        }

        private void AutoRefreshTextBox_Leave(object? sender, EventArgs e)
        {
            if (_appSettings == null)
            {
                return;
            }

            if (int.TryParse(autoRefreshTextBox.Text, out int val) && val >= 1)
            {
                if (val != _appSettings.AutoRefreshIntervalMinutes)
                {
                    _appSettings.AutoRefreshIntervalMinutes = val;
                    AutoRefreshTimerChanged?.Invoke();
                }
            }
            else
            {
                // Invalid input — revert the UI to the stored value.
                autoRefreshTextBox.Text = _appSettings.AutoRefreshIntervalMinutes.ToString();
            }
        }

        private void ManagePublishersButton_Click(object? sender, EventArgs e)
        {
            using var form = new ManagePublishersForm(_whitelistService, _appSettings);
            form.ShowDialog(FindForm());
        }

        private void ViewTrustedCertsButton_Click(object? sender, EventArgs e)
        {
            using var form = new TrustedCertificatesForm(_appSettings);
            form.ShowDialog(FindForm());
        }

        private void ExcludedFoldersButton_Click(object? sender, EventArgs e)
        {
            using var form = new ExcludedFoldersForm(_appSettings);
            form.ShowDialog(FindForm());
        }

        private void OpenFirewallButton_Click(object? sender, EventArgs e)
        {
            string wfPath = Path.Combine(Environment.SystemDirectory, "wf.msc");
            OpenLink(wfPath, "Windows Firewall console");
        }

        private void OpenAppDataButton_Click(object? sender, EventArgs e)
        {
            // The folder this copy actually uses: next to the exe (portable), %LocalAppData% or
            // the protected ProgramData folder.
            string configPath = ConfigPathManager.GetActiveRootDirectory();
            if (!SettingsFolderAccess.CanOpenInExplorer(configPath, ConfigPathManager.GetProtectedDataDirectory()))
            {
                OfferToCopyFolderPath(configPath);
                return;
            }

            if (!Directory.Exists(configPath))
            {
                Directory.CreateDirectory(configPath);
            }

            OpenLink(configPath, "settings folder");
        }

        private static void OfferToCopyFolderPath(string folder)
        {
            var answer = Messenger.MessageBox(
                SettingsFolderAccess.DescribeProtectedFolder(folder),
                "Settings folder",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Information);
            if (answer != DialogResult.Yes)
            {
                return;
            }

            try
            {
                Clipboard.SetText(folder);
            }
            catch (System.Runtime.InteropServices.ExternalException ex)
            {
                // Another program is holding the clipboard.
                Messenger.MessageBox($"Could not copy the path.\n\nError: {ex.Message}", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void CheckForUpdatesButton_Click(object? sender, EventArgs e)
        {
            OpenLink("https://github.com/deminimis/minimalfirewall/releases");
        }

        private void LinkLabel_LinkClicked(object? sender, LinkLabelLinkClickedEventArgs e)
        {
            if (sender is not LinkLabel { Tag: string url })
            {
                return;
            }

            OpenLink(url);
        }

        private void CoffeeLink_Click(object? sender, EventArgs e)
        {
            OpenLink("https://www.buymeacoffee.com/deminimis");
        }

        private static void OpenLink(string target, string errorContext = "the link")
        {
            try
            {
                Process.Start(new ProcessStartInfo(target) { UseShellExecute = true });
            }
            catch (Exception ex)
            {
                Messenger.MessageBox($"Could not open {errorContext}.\n\nError: {ex.Message}", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void CoffeePictureBox_MouseEnter(object? sender, EventArgs e) { }
        private void CoffeePictureBox_MouseLeave(object? sender, EventArgs e) { }

        private async void DeleteAllRulesButton_Click(object? sender, EventArgs e)
        {
            var result = Messenger.MessageBox("This will permanently delete all firewall rules created by this application. This action cannot be undone. Are you sure you want to continue?",
                "Delete All Rules", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);

            if (result == DialogResult.Yes)
            {
                try
                {
                    _actionsService.DeleteAllMfwRules();
                    await (DataRefreshRequested?.Invoke() ?? Task.CompletedTask);
                    Messenger.MessageBox("All Minimal Firewall rules have been deleted.", "Operation Complete", MessageBoxButtons.OK, MessageBoxIcon.None);
                }
                catch (Exception ex)
                {
                    _activityLogger?.LogException("DeleteAllRules", ex);
                    Messenger.MessageBox($"Failed to delete rules: {ex.Message}", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private async void RevertFirewallButton_Click(object? sender, EventArgs e)
        {
            var result = Messenger.MessageBox("WARNING: This will reset your ENTIRE Windows Firewall configuration to its default state. " +
                "All custom rules, including those not created by this application, will be deleted. This action is irreversible.\n\n" +
                "Are you absolutely sure you want to continue?",
                "Revert Windows Firewall Confirmation", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);

            if (result == DialogResult.Yes)
            {
                try
                {
                    AdminTaskService.ResetFirewall();
                    await (DataRefreshRequested?.Invoke() ?? Task.CompletedTask);
                    Messenger.MessageBox("Windows Firewall has been reset to its default settings. It is recommended to restart the application.",
                        "Operation Complete", MessageBoxButtons.OK, MessageBoxIcon.None);
                }
                catch (Exception ex)
                {
                    _activityLogger?.LogException("RevertFirewall", ex);
                    Messenger.MessageBox($"Failed to reset firewall: {ex.Message}", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private async void CleanUpOrphanedRulesButton_Click(object? sender, EventArgs e)
        {
            var result = Messenger.MessageBox(
                "This will scan for rules whose associated application no longer exists on disk and delete them.\n\nAre you sure you want to continue?",
                "Clean Up Orphaned Rules",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);

            if (result == DialogResult.Yes)
            {
                try
                {
                    await _mainViewModel.CleanUpOrphanedRulesAsync();
                }
                catch (Exception ex)
                {
                    _activityLogger?.LogException("CleanOrphanedRules", ex);
                    Messenger.MessageBox($"Failed to clean rules: {ex.Message}", "Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private async void ExportRulesButton_Click(object? sender, EventArgs e)
        {
            using var saveDialog = new SaveFileDialog
            {
                Filter = "JSON files (*.json)|*.json|All files (*.*)|*.*",
                Title = "Export Minimal Firewall Rules",
                FileName = $"mfw_rules_backup_{DateTime.Now:yyyyMMdd}.json"
            };

            if (saveDialog.ShowDialog() != DialogResult.OK)
            {
                return;
            }

            try
            {
                await _transferCoordinator.ExportAsync(
                    saveDialog.FileName,
                    _actionsService.ExportAllMfwRulesAsync);

                // Read the file back the way an import would: whatever cannot be restored must be
                // known now, not when the backup is needed.
                string limitation = await DescribeBackupLimitationAsync(saveDialog.FileName);
                if (limitation.Length == 0)
                {
                    Messenger.MessageBox(
                        "All rules have been successfully exported.",
                        "Export Complete",
                        MessageBoxButtons.OK,
                        MsgIcon.Success);
                }
                else
                {
                    Messenger.MessageBox(limitation, "Export Complete", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            }
            catch (Exception ex)
            {
                AppLog.Current.Error(
                    nameof(SettingsControl),
                    $"ExportRules failed for '{Path.GetFileName(saveDialog.FileName)}'.",
                    ex,
                    SafeAsyncRunner.CreateErrorId());
                Messenger.MessageBox(
                    $"An error occurred during export: {ex.Message}",
                    "Export Error",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
            }
        }

        private async Task<string> DescribeBackupLimitationAsync(string fileName)
        {
            try
            {
                var preview = await _transferCoordinator.ReadImportPreviewAsync(fileName);
                return preview.SkippedPackageRuleCount == 0
                    ? string.Empty
                    : $"The rules were exported, but {preview.SkippedPackageRuleCount} Microsoft Store rule(s) cannot be restored from this file. " +
                      "An import will skip them and restore the rest.";
            }
            catch (InvalidDataException ex)
            {
                return "The rules were exported, but this file cannot be imported again:\n" + ex.Message;
            }
        }

        private async Task ProcessRuleImportAsync(bool replace)
        {
            using var openDialog = new OpenFileDialog
            {
                Filter = "JSON files (*.json)|*.json|All files (*.*)|*.*",
                Title = replace ? "Import and Replace Rules" : "Import and Add Rules"
            };

            if (openDialog.ShowDialog() != DialogResult.OK)
            {
                return;
            }

            try
            {
                FirewallConfigImportPreview preview =
                    await _transferCoordinator.ReadImportPreviewAsync(openDialog.FileName);

                string summary =
                    $"This file contains {preview.AdvancedRuleCount} rule(s) ({preview.AllowRuleCount} Allow) " +
                    $"and {preview.WildcardRuleCount} wildcard rule(s)." +
                    (preview.AllProgramsAllowRuleCount > 0
                        ? $"\n\nWarning: {preview.AllProgramsAllowRuleCount} Allow rule(s) name no program or service, so they open their ports for EVERY application."
                        : string.Empty) +
                    (preview.SkippedPackageRuleCount > 0
                        ? $"\n\n{preview.SkippedPackageRuleCount} Microsoft Store rule(s) in this file will be skipped: they cannot be recreated safely."
                        : string.Empty) +
                    (replace ? "\nEligible Minimal Firewall rules and wildcard definitions will be replaced. System, temporary, Microsoft Store and Block All rules are preserved." : string.Empty) +
                    "\n\nOnly import files you created yourself or fully trust — imported Allow rules open network access for the programs they list.\n\nContinue?";

                var proceed = Messenger.MessageBox(
                    summary,
                    "Confirm Import",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning);
                if (proceed != DialogResult.Yes)
                {
                    return;
                }

                try { await _actionsService.ImportRulesAsync(preview.JsonContent, replace); }
                catch
                {
                    try { await (DataRefreshRequested?.Invoke() ?? Task.CompletedTask); }
                    catch (Exception refreshError) { AppLog.Current.Warning(nameof(SettingsControl), "Could not refresh after failed import: " + refreshError.Message); }
                    throw;
                }
                await (DataRefreshRequested?.Invoke() ?? Task.CompletedTask);

                string successMsg = replace
                    ? "The selected rules were replaced and verified."
                    : "Rules have been successfully imported and added.";
                if (preview.SkippedPackageRuleCount > 0)
                {
                    successMsg += $"\n\n{preview.SkippedPackageRuleCount} Microsoft Store rule(s) were skipped.";
                }
                Messenger.MessageBox(successMsg, "Import Complete", MessageBoxButtons.OK, MsgIcon.Success);
            }
            catch (Exception ex)
            {
                AppLog.Current.Error(
                    nameof(SettingsControl),
                    $"ImportRules failed for '{Path.GetFileName(openDialog.FileName)}'.",
                    ex,
                    SafeAsyncRunner.CreateErrorId());
                Messenger.MessageBox(
                    $"An error occurred during import: {ex.Message}",
                    "Import Error",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
            }
        }

        private async void ImportMergeButton_Click(object? sender, EventArgs e)
        {
            await ProcessRuleImportAsync(replace: false);
        }

        private async void ImportReplaceButton_Click(object? sender, EventArgs e)
        {
            var confirmResult = Messenger.MessageBox(
                "Replace eligible Minimal Firewall rules and wildcard definitions? System, temporary, Microsoft Store and Block All rules are preserved. Export a backup first.\n\nAre you sure you want to continue?",
                "Confirm Replace", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);

            if (confirmResult == DialogResult.Yes)
            {
                await ProcessRuleImportAsync(replace: true);
            }
        }

        private static async Task<string> ReadLastNLinesAsync(string filePath, int n)
        {
            if (!File.Exists(filePath))
            {
                return $"{Path.GetFileName(filePath)} not found.";
            }

            try
            {
                var lineQueue = new Queue<string>(n);

                using (var fileStream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                using (var reader = new StreamReader(fileStream))
                {
                    string? line;
                    while ((line = await reader.ReadLineAsync()) != null)
                    {
                        if (lineQueue.Count >= n)
                        {
                            lineQueue.Dequeue();
                        }
                        lineQueue.Enqueue(line);
                    }
                }
                return string.Join(Environment.NewLine, lineQueue);
            }
            catch (Exception ex)
            {
                return $"Error reading {Path.GetFileName(filePath)}: {ex.Message}";
            }
        }

        private async void ExportDiagnosticButton_Click(object? sender, EventArgs e)
        {
            using var saveDialog = new SaveFileDialog
            {
                Filter = "Zip files (*.zip)|*.zip",
                Title = "Export Diagnostic Package",
                FileName = $"mfw_diagnostics_{DateTime.Now:yyyyMMdd_HHmmss}.zip"
            };

            if (saveDialog.ShowDialog() == DialogResult.OK)
            {
                string zipPath = saveDialog.FileName;
                var statusForm = new StatusForm("Gathering diagnostic data...", _appSettings);
                statusForm.Show(FindForm());
                Application.DoEvents();

                try
                {
                    if (File.Exists(zipPath))
                    {
                        File.Delete(zipPath);
                    }

                    using (var archive = ZipFile.Open(zipPath, ZipArchiveMode.Create))
                    {
                        statusForm.UpdateStatus("Adding configuration files...");
                        var configFiles = new List<string>
                        {
                            "settings.json",
                            "wildcard_rules.json",
                            "trusted_publishers.json",
                            "foreign_rules_baseline.json",
                            "temporary_rules.json",
                            "uwp_apps.json"
                        };

                        foreach (var fileName in configFiles)
                        {
                            string filePath = ConfigPathManager.GetConfigPath(fileName);

                            if (File.Exists(filePath))
                            {
                                archive.CreateEntryFromFile(filePath, fileName);
                            }
                        }
                        statusForm.UpdateProgress(20);

                        statusForm.UpdateStatus("Adding debug log...");
                        string debugLogPath = ConfigPathManager.GetConfigPath("debug_log.txt");
                        string logContent = await ReadLastNLinesAsync(debugLogPath, 1500);

                        var logEntry = archive.CreateEntry("debug_log_last1500.txt");
                        using (var writer = new StreamWriter(logEntry.Open()))
                        {
                            await writer.WriteAsync(logContent);
                        }
                        statusForm.UpdateProgress(40);

                        statusForm.UpdateStatus("Exporting current rules...");
                        string rulesJson = await _actionsService.ExportAllMfwRulesAsync();
                        var rulesEntry = archive.CreateEntry("current_mfw_rules.json");
                        using (var writer = new StreamWriter(rulesEntry.Open()))
                        {
                            await writer.WriteAsync(rulesJson);
                        }
                        statusForm.UpdateProgress(60);

                        statusForm.UpdateStatus("Gathering system info...");
                        var sysInfo = new StringBuilder();
                        sysInfo.AppendLine($"OS Version: {Environment.OSVersion}");
                        sysInfo.AppendLine($".NET Runtime: {RuntimeInformation.FrameworkDescription}");
                        sysInfo.AppendLine($"App Version: {Assembly.GetExecutingAssembly().GetName()?.Version}");
                        sysInfo.AppendLine($"Timestamp: {DateTime.Now}");

                        var sysInfoEntry = archive.CreateEntry("system_info.txt");
                        using (var writer = new StreamWriter(sysInfoEntry.Open()))
                        {
                            await writer.WriteAsync(sysInfo.ToString());
                        }
                        statusForm.UpdateProgress(80);
                    }

                    statusForm.UpdateStatus("Finalizing package...");
                    statusForm.UpdateProgress(100);
                    statusForm.Close();
                    Messenger.MessageBox($"Diagnostic package exported successfully to:\n{zipPath}", "Export Complete", MessageBoxButtons.OK, MsgIcon.Success);
                }
                catch (Exception ex)
                {
                    statusForm?.Close();
                    _activityLogger.LogException("ExportDiagnosticPackage", ex);
                    Messenger.MessageBox($"An error occurred while exporting diagnostics:\n{ex.Message}", "Export Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
        }

        private void DnsRefreshNumericUpDown_ValueChanged(
            object sender,
            EventArgs e)
        {
            int value = (int)dnsRefreshNumericUpDown.Value;

            if (_appSettings != null &&
                value != _appSettings.DnsRefreshIntervalMinutes)
            {
                _appSettings.DnsRefreshIntervalMinutes = value;
                _appSettings.QueueSave();
            }
        }

        private void SearchEngineComboBox_SelectedIndexChanged(object? sender, EventArgs e)
        {
            if (_appSettings != null &&
                searchEngineComboBox.SelectedItem is string engine)
            {
                _appSettings.SearchEngine = engine;
            }
        }

        private void Label1_Click(object sender, EventArgs e)
        {

        }
    }
}
