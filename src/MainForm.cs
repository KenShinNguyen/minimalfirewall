using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using DarkModeForms;
using Firewall.Traffic.ViewModels;
using MinimalFirewall;
using MinimalFirewall.Groups;
using MinimalFirewall.TypedObjects;
using static DarkModeForms.OSThemeColors;

namespace MinimalFirewall
{
    public partial class MainForm : Form
    {
        #region Fields
        private FirewallDataService _dataService = null!;
        private FirewallActionsService _actionsService = null!;
        private FirewallEventListenerService _eventListenerService = null!;
        private FirewallSentryService _firewallSentryService = null!;
        private UserActivityLogger _activityLogger = null!;
        private WildcardRuleService _wildcardRuleService = null!;
        private RuleTimestampService _ruleTimestampService = null!;
        private readonly AppSettings _appSettings = null!;
        private StartupService _startupService = null!;
        private FirewallGroupManager _groupManager = null!;
        private IconService _iconService = null!;
        private PublisherWhitelistService _whitelistService = null!;
        private BackgroundFirewallTaskService _backgroundTaskService = null!;
        private MainViewModel _mainViewModel = null!;
        private readonly Queue<PendingConnectionViewModel> _popupQueue = [];
        private volatile bool _isPopupVisible = false;
        private readonly System.Threading.Lock _popupLock = new();

        private readonly Queue<FirewallRuleChange> _rulePopupQueue = new();
        private volatile bool _isRulePopupVisible = false;
        private readonly Dictionary<string, System.Threading.Timer> _tabUnloadTimers = [];
        private Image? _lockedGreenIcon;
        private Image? _unlockedWhiteIcon;
        private Image? _refreshWhiteIcon;
        private ToolStripMenuItem? lockdownTrayMenuItem;
        private Icon? _defaultTrayIcon;
        private Icon? _unlockedTrayIcon;
        private Icon? _alertTrayIcon;
        private bool _isRefreshingData = false;
        private bool _isSentryServiceStarted = false;
        private readonly bool _startMinimized;
        private TrayIconController? _trayIconController;
        private WindowLifecycleController? _windowLifecycleController;
        private StatusForm? _auditStatusForm = null;
        private CancellationTokenSource? _scanCts = null;
        private System.Windows.Forms.Timer? _trayBlinkTimer;
        private System.Windows.Forms.Timer? _fadeTimer;
        private bool _trayBlinkState = false;
        private int _disposed;
        private volatile bool _isWindowsShuttingDown;
        private const int WM_ENDSESSION = 0x0016;
        private const int BaseMainTabItemWidth = 44;
        private const int BaseMainTabItemHeight = 172;
        #endregion

        #region Native Methods
        [LibraryImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool SetProcessWorkingSetSize(IntPtr process, IntPtr minimumWorkingSetSize, IntPtr maximumWorkingSetSize);

        [LibraryImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool DestroyIcon(IntPtr handle);
        #endregion

        #region Constructor and Initialization
        public MainForm(bool startMinimized = false)
        {
            _startMinimized = startMinimized;
            InitializeComponent();

            // UI Initialization
            Opacity = 0;
            ShowInTaskbar = false;
            DoubleBuffered = true;
            Text = "Minimal Firewall";

            ApplyMainTabDpiLayout();

            // Configuration & Theme
            ConfigPathManager.EnsureStorageDirectoryExists();
            _appSettings = AppSettings.Load();
            _appSettings.PropertyChanged += AppSettings_PropertyChanged;
            

            InitializeServices();

            _windowLifecycleController = new WindowLifecycleController(
                this,
                _appSettings,
                _activityLogger,
                () => mainTabControl.SelectedTab?.Name is "rulesTabPage",
                () => ForceDataRefreshAsync());

            // Event Subscriptions
            _backgroundTaskService.QueueCountChanged += OnQueueCountChanged;
            _backgroundTaskService.WildcardRulesChanged += OnWildcardRulesChanged;
            _backgroundTaskService.UserChangeFailed += OnUserChangeFailed;
            _mainViewModel.PendingConnections.CollectionChanged += PendingConnections_CollectionChanged;
            _mainViewModel.PopupRequired += OnPopupRequired;
            _mainViewModel.RulePopupRequired += OnRulePopupRequired;
            _mainViewModel.LockdownHealthProblem += OnLockdownHealthProblem;
            _mainViewModel.DashboardActionProcessed += OnDashboardActionProcessed;
            _mainViewModel.SystemChangesUpdated += OnSystemChangesUpdated;

            settingsControl1.ThemeChanged += UpdateThemeAndColors;
            settingsControl1.IconVisibilityChanged += UpdateIconColumnVisibility;
            settingsControl1.DataRefreshRequested += async () => await ForceDataRefreshAsync(true);
            settingsControl1.AutoRefreshTimerChanged += SetupAutoRefreshTimer;
            settingsControl1.TrafficMonitorSettingChanged += OnTrafficMonitorSettingChanged;
            settingsControl1.RestartFromInstalledCopyRequested += RestartFromInstalledCopy;
            rulesControl1.DataRefreshRequested += async () => await ForceDataRefreshAsync(false, false);
            Microsoft.Win32.SystemEvents.UserPreferenceChanged += SystemEvents_UserPreferenceChanged;
            SetupTrayIcon();
            // The tray only exists now; reflect a Block All left on by a previous session.
            UpdateBlockAllTrayState();

            lockdownButton.BringToFront();
            rescanButton.BringToFront();

            _trayBlinkTimer = new System.Windows.Forms.Timer { Interval = 500 };
            _trayBlinkTimer.Tick += TrayBlinkTimer_Tick;
        }

        private void InitializeServices()
        {
            _startupService = new StartupService();
            _groupManager = new FirewallGroupManager();
            _iconService = new IconService { ImageList = appIconList };
            _whitelistService = new PublisherWhitelistService();
            _activityLogger = new UserActivityLogger(AppLog.Current) { IsEnabled = _appSettings.IsLoggingEnabled };
            _wildcardRuleService = new WildcardRuleService();
            _ruleTimestampService = new RuleTimestampService();

            var uwpService = new UwpService();
            var ruleQueryBackend = new WindowsFirewallRuleQueryBackend();
            _dataService = new FirewallDataService(
                _wildcardRuleService,
                uwpService,
                _ruleTimestampService,
                ruleQueryBackend);
            _firewallSentryService = new FirewallSentryService();
            var trafficMonitorViewModel = new TrafficMonitorViewModel();
            var ruleUpdateBackend = new WindowsFirewallRuleUpdateBackend();

            // Fail closed on an unreadable policy: if the lockdown state cannot be determined we
            // keep reporting blocked connections rather than silently going quiet, which is what
            // treating "unknown" as "not locked down" would do.
            _eventListenerService = new FirewallEventListenerService(_dataService, _wildcardRuleService, () => MainViewModel.LockdownState != FirewallPolicyState.Allow, msg => _activityLogger.LogDebug(msg), _appSettings, _whitelistService);
            _eventListenerService.StartupFailed += OnEventListenerStartupFailed;

            _actionsService = new FirewallActionsService(_activityLogger, _eventListenerService, _firewallSentryService, _whitelistService, _wildcardRuleService, _dataService);
            if (WslDetection.TryResolveInitialValue(_appSettings.EnableWslSupport, WslDetection.HasRegisteredDistributions, out bool wslSupport))
            {
                _appSettings.EnableWslSupport = wslSupport;
                _activityLogger.LogDebug($"[Startup] WSL2/Hyper-V support for Lockdown set to {wslSupport} (first run of this version).");
            }
            _actionsService.WslSupportEnabled = _appSettings.EnableWslSupport == true;
            _eventListenerService.ActionsService = _actionsService;

            _backgroundTaskService = new BackgroundFirewallTaskService(_actionsService, _activityLogger, _wildcardRuleService, _dataService);
            _actionsService.BackgroundTaskService = _backgroundTaskService;
            _eventListenerService.BackgroundTaskService = _backgroundTaskService;

            _mainViewModel = new MainViewModel(ruleUpdateBackend, _wildcardRuleService, _backgroundTaskService, _dataService, _firewallSentryService, trafficMonitorViewModel, _eventListenerService, _appSettings, _activityLogger, _actionsService);

            // Initialize UI Controls with Services
            dashboardControl1.Initialize(_mainViewModel, _appSettings, _iconService, _wildcardRuleService, _actionsService, _backgroundTaskService);
            rulesControl1.Initialize(_mainViewModel, _actionsService, _wildcardRuleService, _backgroundTaskService, _iconService, _appSettings, appIconList);
            wildcardRulesControl1.Initialize(_wildcardRuleService, _backgroundTaskService, _appSettings);
            auditControl1.Initialize(_mainViewModel, _firewallSentryService, _appSettings);
            groupsControl1.Initialize(_groupManager, _backgroundTaskService, _appSettings);
            applicationsControl1.Initialize(_mainViewModel, _appSettings, _iconService, _actionsService, _backgroundTaskService);
            liveConnectionsControl1.Initialize(_mainViewModel.TrafficMonitorViewModel, _appSettings, _iconService, _backgroundTaskService, _actionsService);

            settingsControl1.Initialize(_appSettings, _startupService, _whitelistService, _actionsService, _activityLogger, _mainViewModel, appImageList, "Version " + Assembly.GetExecutingAssembly().GetName()?.Version?.ToString(3));
        }

        private void OnQueueCountChanged(int count)
        {
            SafeInvoke(() =>
            {
                if (count == 0)
                {
                    _mainViewModel.ClearRulesCache();
                }
            });
        }

        private void OnWildcardRulesChanged()
        {
            SafeInvoke(() => wildcardRulesControl1.LoadRules());
        }

        protected override void OnLoad(EventArgs e)
        {
            base.OnLoad(e);
            UpdateThemeAndColors();
            ApplyLastWindowState();
        }
        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            StopFadeTimer();
            Microsoft.Win32.SystemEvents.UserPreferenceChanged -= SystemEvents_UserPreferenceChanged;

            _appSettings?.PropertyChanged -= AppSettings_PropertyChanged;

            _cachedArrowPen?.Dispose();
            base.OnFormClosed(e);
        }

        private void SystemEvents_UserPreferenceChanged(object sender, Microsoft.Win32.UserPreferenceChangedEventArgs e)
        {
            if (e.Category == Microsoft.Win32.UserPreferenceCategory.General && _appSettings.Theme == "Auto")
            {
                SafeInvoke(() => UpdateThemeAndColors());
            }
        }


        protected override async void OnShown(EventArgs e)
        {
            base.OnShown(e);
            rescanButton.BackColor = Color.Transparent;
            lockdownButton.BackColor = Color.Transparent;
            lockdownButton.Paint += OwnerDrawnButton_Paint;
            rescanButton.Paint += OwnerDrawnButton_Paint;
            SetupAppIcons();
            if (!_startMinimized)
            {
                await DisplayCurrentTabData();

                ShowInTaskbar = true;

                _fadeTimer?.Dispose();
                _fadeTimer = new System.Windows.Forms.Timer
                {
                    Interval = 20
                };
                _fadeTimer.Tick += FadeTimer_Tick;
                _fadeTimer.Start();

                Activate();
            }
            else
            {
                Hide();
                _ = PrepareForTrayAsync();
            }

            _actionsService.CleanupTemporaryRulesOnStartup();
            if (_appSettings.StartOnSystemStartup)
            {
                EnforceProtectedStartupLocation();
            }
            if (MainViewModel.IsLockedDown)
            {
                _actionsService.EnsureLockdownPrerequisitesOnStartup();
                // No "before" network state at startup: only the rules themselves are checked.
                _mainViewModel.StartLockdownHealthCheck(NetworkConnectivity.Unknown);
                _eventListenerService.EnableAuditing();
                _eventListenerService.Start();

                if (!AdminTaskService.IsWfpConnectionAuditPolicyEnabled())
                {
                    _activityLogger.LogDebug("[Startup] Lockdown is on but WFP audit policy is not enabled. Connection popups will not work until this is resolved.");
                    MessageBox.Show(this,
                        "Lockdown Mode is active, but Windows Security Auditing could not be verified as enabled.\n\n" +
                        "Blocked-connection popups and the dashboard will not work until this is resolved.\n\n" +
                        "Potential Causes:\n" +
                        "1. A local or domain Group Policy is preventing audit subcategory changes.\n" +
                        "2. Other security software is blocking this action.\n\n" +
                        "Existing firewall rules will continue to apply normally.",
                        "Audit Policy Warning", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            }
            else
            {
                _eventListenerService.DisableAuditing();
            }

            UpdateTrayStatus();

            _actionsService.LockdownGuard.Restored += message => SafeInvoke(() =>
            {
                UpdateTrayStatus();
                notifyIcon?.ShowBalloonTip(5000, "Secure Profile", message, ToolTipIcon.Warning);
            });
            _actionsService.LockdownGuard.Start(MainViewModel.IsLockedDown);

            await Task.Run(_actionsService.ReenableMfwRules);

            string versionInfo = "Version " + Assembly.GetExecutingAssembly().GetName()?.Version?.ToString(3);
            _activityLogger.LogDebug("Application Started: " + versionInfo);
            settingsControl1.LoadSettingsToUI();
            SetupAutoRefreshTimer();
            UpdateIconColumnVisibility();

            // Last, so an unanswered message does not hold up the protection started above.
            WarnAboutIgnoredProtectedData();
        }

        private void FadeTimer_Tick(object? sender, EventArgs e)
        {
            if (Disposing || IsDisposed)
            {
                StopFadeTimer();
                return;
            }

            Opacity = Math.Min(1.0, Opacity + 0.1);

            if (Opacity >= 1.0)
            {
                StopFadeTimer();
            }
        }

        private void StopFadeTimer()
        {
            _fadeTimer?.Stop();
            _fadeTimer?.Dispose();
            _fadeTimer = null;
        }

        protected override void OnDpiChanged(DpiChangedEventArgs e)
        {
            base.OnDpiChanged(e);
            ApplyMainTabDpiLayout(e.DeviceDpiNew / 96f);
            LayoutButtons();
        }

        private void ApplyMainTabDpiLayout()
        {
            using var g = CreateGraphics();
            ApplyMainTabDpiLayout(g.DpiY / 96f);
        }

        private void ApplyMainTabDpiLayout(float dpiScale)
        {
            mainTabControl.ItemSize = new Size(
                (int)Math.Round(BaseMainTabItemWidth * dpiScale),
                (int)Math.Round(BaseMainTabItemHeight * dpiScale));
            mainTabControl.Invalidate();
        }

        private void LayoutButtons()
        {
            if (lockdownButton == null || rescanButton == null)
            {
                return;
            }

            lockdownButton.Text = string.Empty;
            rescanButton.Text = string.Empty;
            lockdownButton.AutoSize = false;
            rescanButton.AutoSize = false;

            using var g = CreateGraphics();
            float dpiScale = g.DpiY / 96f;
            int scaledSize = (int)(44 * dpiScale);

            lockdownButton.Size = new Size(scaledSize, scaledSize);
            rescanButton.Size = new Size(scaledSize, scaledSize);

            // Consistent 8px spacing between buttons
            int rescanX = (int)(16 * dpiScale);
            int lockdownX = rescanX + scaledSize + (int)(8 * dpiScale);

            rescanButton.Left = rescanX;
            lockdownButton.Left = lockdownX;

            // Align bottom with same margin
            int bottomMargin = (int)(8 * dpiScale);
            rescanButton.Top = ClientSize.Height - scaledSize - bottomMargin;
            lockdownButton.Top = rescanButton.Top;
        }

        private static Icon CreateRecoloredIcon(Icon originalIcon, Color color)
        {
            using var bmp = originalIcon.ToBitmap();
            using var recoloredImage = RecolorImage(bmp, color);
            IntPtr hIcon = ((Bitmap)recoloredImage).GetHicon();
            try
            {
                using var newIcon = Icon.FromHandle(hIcon);
                return (Icon)newIcon.Clone();
            }
            finally
            {
                DestroyIcon(hIcon);
            }
        }

        private void SetupAppIcons()
        {
            var assembly = Assembly.GetExecutingAssembly();
            using (var stream = assembly.GetManifestResourceStream("MinimalFirewall.logo.ico"))
            {
                if (stream != null)
                {
                    var icon = new Icon(stream);
                    Icon = icon;
                    _defaultTrayIcon = icon;
                    _unlockedTrayIcon = CreateRecoloredIcon(icon, Color.Red);
                    _alertTrayIcon = CreateRecoloredIcon(icon, Color.Orange);
                    _trayIconController?.SetIcon(MainViewModel.IsLockedDown ?
                        _defaultTrayIcon : _unlockedTrayIcon);
                }
            }

            appImageList.ImageSize = new Size(32, 32);
            mainTabControl.ImageList = appImageList;

            Image? lockedIcon = appImageList.Images["locked.png"];
            if (lockedIcon != null)
            {
                _lockedGreenIcon = RecolorImage(lockedIcon, Theme.Colors.Success);
            }

            Image? unlockedIcon = appImageList.Images["unlocked.png"];
            if (unlockedIcon != null)
            {
                _unlockedWhiteIcon = RecolorImage(unlockedIcon, Color.White);
            }
            Image? refreshIcon = appImageList.Images["refresh.png"];
            if (refreshIcon != null)
            {
                _refreshWhiteIcon = RecolorImage(refreshIcon, Color.White);
            }

            LayoutButtons();

            lockdownButton.Image = null;
            rescanButton.Image = null;
            using var pngStream = assembly.GetManifestResourceStream("MinimalFirewall.logo.png");
            if (pngStream != null)
            {
                logoPictureBox.Image = Image.FromStream(pngStream);
            }
        }
        #endregion

        #region Settings and Theme

        private Pen? _cachedArrowPen;

        private void UpdateThemeAndColors()
        {
            SuspendLayout();
            bool isAuto = _appSettings.Theme == "Auto";
            bool isDark = IsDarkModeEnabled;

            Theme.Colors = Theme.GetSystemColors(isDark ? 0 : 1);
            Theme.ApplyTitleBarTheme(Handle, isAuto ? Theme.DisplayMode.SystemDefault : (isDark ? Theme.DisplayMode.DarkMode : Theme.DisplayMode.ClearMode));
            BackColor = Theme.Colors.Background;
            ForeColor = Theme.Colors.TextInactive;

            _cachedArrowPen?.Dispose();
            _cachedArrowPen = new Pen(Theme.Colors.GraphicAccent, 2.5f) { EndCap = LineCap.ArrowAnchor };

            // Force update themed controls
            RefreshAllThemedControls(this);

            rulesControl1.ApplyThemeFixes();
            applicationsControl1.ApplyThemeFixes();
            auditControl1.ApplyThemeFixes();
            settingsControl1.ApplyTheme(isDark);
            settingsControl1.ApplyThemeFixes();

            rescanButton.Invalidate();
            UpdateTrayStatus();
            ResumeLayout(true);
            Refresh();
            lockdownButton.FlatAppearance.BorderColor = BackColor;
            rescanButton.FlatAppearance.BorderColor = BackColor;
            lockdownButton.BringToFront();
            rescanButton.BringToFront();
        }

        internal static void RefreshAllThemedControls(Control parent)
        {
            foreach (Control control in parent.Controls)
            {
                if (control is ThemedButton btn) btn.ApplyTheme();
                else if (control is ThemedLabel lbl) lbl.ApplyTheme();
                else if (control is ThemedPanel pnl) pnl.ApplyTheme();
                else if (control is ThemedDataGridView dgv) dgv.ApplyTheme();
                else if (control is ThemedTabControl tab) tab.Invalidate();
                // Fallback for native controls 
                else if (control is TextBox or RichTextBox or ComboBox or NumericUpDown)
                {
                    control.BackColor = Theme.Colors.Surface;
                    control.ForeColor = Theme.Colors.TextActive;
                    if (control is TextBox tb) tb.BorderStyle = BorderStyle.FixedSingle;
                    if (control is RichTextBox rtb) rtb.BorderStyle = BorderStyle.None;
                }
                else if (control is CheckBox or RadioButton)
                {
                    control.ForeColor = Theme.Colors.TextActive;
                }
                else if (control is UserControl or TabPage or SplitContainer or SplitterPanel or Panel or FlowLayoutPanel or TableLayoutPanel)
                {
                    control.BackColor = Theme.Colors.Background;
                    control.ForeColor = Theme.Colors.TextInactive;
                }

                // Recursively check children
                if (control.HasChildren)
                {
                    RefreshAllThemedControls(control);
                }
            }
        }

        private void UpdateIconColumnVisibility()
        {
            rulesControl1.UpdateIconColumnVisibility();
            dashboardControl1.SetIconColumnVisibility(_appSettings.ShowAppIcons);
            liveConnectionsControl1.UpdateIconColumnVisibility();
        }
        #endregion

        #region Core Logic and Backend Event Handlers
        private void PendingConnections_CollectionChanged(object? sender, System.Collections.Specialized.NotifyCollectionChangedEventArgs e)
        {
            SafeInvoke(() =>
            {
                if (_mainViewModel.PendingConnections.Count > 0 && MainViewModel.IsLockedDown)
                {
                    if (_trayBlinkTimer == null)
                    {
                        _trayBlinkTimer = new System.Windows.Forms.Timer { Interval = 500 };
                        _trayBlinkTimer.Tick += TrayBlinkTimer_Tick;
                    }
                    if (!_trayBlinkTimer.Enabled)
                    {
                        _trayBlinkTimer.Start();
                    }
                }
                else
                {
                    if (_trayBlinkTimer != null && _trayBlinkTimer.Enabled)
                    {
                        _trayBlinkTimer.Stop();
                        UpdateTrayStatus();
                        // Reverts to the static correct icon
                    }
                }
            });
        }

        private void TrayBlinkTimer_Tick(object? sender, EventArgs e)
        {
            _trayBlinkState = !_trayBlinkState;
            // alternate icons to flash
            _trayIconController?.SetIcon(_trayBlinkState ? _unlockedTrayIcon : _defaultTrayIcon);
        }

        private void UpdateTrayStatus()
        {
            bool locked = MainViewModel.IsLockedDown;
            logoPictureBox.Visible = !locked;
            dashboardControl1.Visible = locked;

            lockdownButton.Invalidate();

            // flash based on status
            if (!locked && _trayBlinkTimer != null && _trayBlinkTimer.Enabled)
            {
                _trayBlinkTimer.Stop();
            }
            else if (locked && _mainViewModel.PendingConnections.Count > 0)
            {
                if (_trayBlinkTimer == null)
                {
                    _trayBlinkTimer = new System.Windows.Forms.Timer { Interval = 500 };
                    _trayBlinkTimer.Tick += TrayBlinkTimer_Tick;
                }
                if (!_trayBlinkTimer.Enabled)
                {
                    _trayBlinkTimer.Start();
                }
            }

            Icon? trayIcon = locked
                ? _defaultTrayIcon
                : _appSettings.AlertOnForeignRules && _mainViewModel.UnseenSystemChangesCount > 0
                    ? _alertTrayIcon
                    : _unlockedTrayIcon;
            _trayIconController?.SetIcon(trayIcon);
        }

        private void UpdateUiWithChangesCount()
        {
            SafeInvoke(() =>
            {
                if (_appSettings.AlertOnForeignRules && _mainViewModel.UnseenSystemChangesCount > 0)
                {
                    systemChangesTabPage.Text = $"Audit ({_mainViewModel.UnseenSystemChangesCount})";
                }
                else
                {
                    systemChangesTabPage.Text = "Audit";
                }
                UpdateTrayStatus();
            });
        }

        private void AppSettings_PropertyChanged(object? sender, PropertyChangedEventArgs e)
        {
            if (e.PropertyName == nameof(AppSettings.IsPopupsEnabled) && !_appSettings.IsPopupsEnabled)
            {
                SafeInvoke(DismissAllPopups);
            }

            if (e.PropertyName == nameof(AppSettings.DnsRefreshIntervalMinutes))
            {
                _mainViewModel?.UpdateDnsTimerInterval();
            }
        }

        private void OnPopupRequired(PendingConnectionViewModel pending)
        {
            SafeInvoke(() =>
            {
                if (!_appSettings.IsPopupsEnabled || pending is null)
                {
                    return;
                }

                // Check and enqueue under one lock, so two events for the same app cannot both pass the check.
                lock (_popupLock)
                {
                    bool alreadyQueued = _popupQueue.Any(p =>
                        string.Equals(p.AppPath, pending.AppPath, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(p.Direction, pending.Direction, StringComparison.OrdinalIgnoreCase));

                    if (alreadyQueued)
                    {
                        _activityLogger.LogDebug($"Ignoring duplicate pending connection for {pending.AppPath} (in popup queue)");
                        return;
                    }

                    _popupQueue.Enqueue(pending);
                }

                BeginInvoke(new Action(ProcessNextPopup));
            });
        }

        private void OnRulePopupRequired(FirewallRuleChange rule)
        {
            SafeInvoke(() =>
            {
                if (_appSettings.IsPopupsEnabled)
                {
                    lock (_popupLock)
                    {
                        _rulePopupQueue.Enqueue(rule);
                    }
                    BeginInvoke(new Action(ProcessNextRulePopup));
                }
            });
        }

        private void ProcessNextRulePopup()
        {
            lock (_popupLock)
            {
                if (!_appSettings.IsPopupsEnabled)
                {
                    _rulePopupQueue.Clear();
                    _isRulePopupVisible = false;
                    return;
                }

                if (_isRulePopupVisible || _rulePopupQueue.Count == 0)
                {
                    return;
                }

                _isRulePopupVisible = true;

                var rule = _rulePopupQueue.Dequeue();
                bool isDark = IsDarkModeEnabled;
                var notifier = new NotifierForm(rule, isDark);
                notifier.FormClosed += RuleNotifier_FormClosed;
                notifier.TopMost = true;
                notifier.Show();
            }
        }

        private void RuleNotifier_FormClosed(object? sender, FormClosedEventArgs e)
        {
            try
            {
                if (sender is not NotifierForm notifier)
                {
                    return;
                }

                notifier.FormClosed -= RuleNotifier_FormClosed;

                if (IsDisposed || Disposing)
                {
                    return;
                }

                var rule = notifier.RuleChange;
                var result = notifier.Result;

                if (rule != null)
                {
                    if (result == NotifierForm.NotifierResult.Allow)
                    {
                        // User chose to Allow (Keep it enabled)
                        _mainViewModel.EnableForeignRule(rule);
                    }
                    else if (result == NotifierForm.NotifierResult.Block)
                    {
                        // User chose to Block: Disable for history and prevent app from recreating. 
                        _mainViewModel.DisableForeignRule(rule);
                    }
                    // Ignore leaves in audit tab. 
                }

                lock (_popupLock)
                {
                    _isRulePopupVisible = false;
                }
                BeginInvoke(new Action(ProcessNextRulePopup));
            }
            catch (Exception ex)
            {
                _activityLogger.LogException("RuleNotifier_FormClosed", ex);
            }
            finally
            {
                if (sender is IDisposable disposable)
                {
                    disposable.Dispose();
                }
            }
        }

        private void ProcessNextPopup()
        {
            lock (_popupLock)
            {
                if (!_appSettings.IsPopupsEnabled)
                {
                    _popupQueue.Clear();
                    _isPopupVisible = false;
                    return;
                }

                if (_isPopupVisible || _popupQueue.Count == 0)
                {
                    return;
                }

                _isPopupVisible = true;
                var pending = _popupQueue.Dequeue();

                bool isDark = IsDarkModeEnabled;
                var notifier = new NotifierForm(pending, isDark);
                notifier.SearchEngine = _appSettings.SearchEngine;
                notifier.FormClosed += Notifier_FormClosed;
                notifier.TopMost = true;
                notifier.Show();
            }
        }

        private void Notifier_FormClosed(object? sender, FormClosedEventArgs e)
        {
            try
            {
                if (sender is not NotifierForm notifier)
                {
                    return;
                }

                notifier.FormClosed -= Notifier_FormClosed;

                if (IsDisposed || Disposing)
                {
                    return;
                }

                var pending = notifier.PendingConnection;
                var result = notifier.Result;

                if (pending == null)
                {
                    return;
                }

                _mainViewModel.PendingConnections.Remove(pending);
                if (result == NotifierForm.NotifierResult.CreateWildcard)
                {
                    BeginInvoke(new Action(async () => await CreateWildcardFromPopupAsync(pending)));
                }
                else
                {
                    var payload = new ProcessPendingConnectionPayload
                    {
                        PendingConnection = pending,
                        Decision = result.ToString(),
                        Duration = (result is NotifierForm.NotifierResult.TemporaryAllow or NotifierForm.NotifierResult.Ignore) ?
                                   notifier.TemporaryDuration : default,
                        TrustPublisher = notifier.TrustPublisher
                    };
                    _ = _mainViewModel.ApplyDecisionAsync(payload, $"Processing: {payload.Decision} {pending.FileName}");

                    lock (_popupLock)
                    {
                        _isPopupVisible = false;
                    }
                    BeginInvoke(new Action(ProcessNextPopup));
                }
            }
            catch (Exception ex)
            {
                _activityLogger.LogException("Notifier_FormClosed", ex);
            }
            finally
            {
                if (sender is IDisposable disposable)
                {
                    disposable.Dispose();
                }
            }
        }

        private async Task CreateWildcardFromPopupAsync(PendingConnectionViewModel pending)
        {
            try
            {
                Task<bool>? applying = null;
                using (var wildcardDialog = new WildcardCreatorForm(_wildcardRuleService, pending.AppPath, _appSettings))
                {
                    if (wildcardDialog.ShowDialog(this) == DialogResult.OK)
                    {
                        // The rules come from the wildcard itself, so its port, protocol and address
                        // limits also hold for the program that raised the popup.
                        applying = _mainViewModel.CreateWildcardRuleAsync(pending, wildcardDialog.NewRule);
                    }
                }

                if (applying == null)
                {
                    // Cancelled: let the next blocked connection of this app raise a popup again.
                    _eventListenerService.ClearPendingNotification(pending.AppPath, pending.Direction);
                }
                else if (!await applying && !IsDisposed && !Disposing)
                {
                    Messenger.MessageBox(MFWConstants.WildcardNotAppliedMessage, "Wildcard Rule Not Applied", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            }
            catch (Exception ex)
            {
                _activityLogger.LogException("CreateWildcardFromPopupAsync", ex);
            }
            finally
            {
                lock (_popupLock)
                {
                    _isPopupVisible = false;
                }

                if (!IsDisposed && !Disposing && IsHandleCreated)
                {
                    BeginInvoke(new Action(ProcessNextPopup));
                }
            }
        }

        // Posted, not sent: the message box must not hold up the worker that applies firewall changes.
        private void OnUserChangeFailed(string message)
        {
            if (_isWindowsShuttingDown || IsDisposed || Disposing || !IsHandleCreated)
            {
                return;
            }

            try
            {
                BeginInvoke(new Action(() =>
                {
                    if (!IsDisposed && !Disposing)
                    {
                        Messenger.MessageBox(message, "Firewall Rule Not Changed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                }));
            }
            catch (InvalidOperationException)
            {
                // The window closed in the meantime; the failure is in the log.
            }
        }

        private void OnDashboardActionProcessed(PendingConnectionViewModel processedConnection)
        {
            SafeInvoke(() =>
            {
                NotifierForm? notifierToClose = null;
                lock (_popupLock)
                {
                    var newQueue = new Queue<PendingConnectionViewModel>(
                        _popupQueue.Where(p =>
                            !(string.Equals(p.AppPath, processedConnection?.AppPath, StringComparison.OrdinalIgnoreCase) &&
                              string.Equals(p.Direction, processedConnection?.Direction, StringComparison.OrdinalIgnoreCase))
                        )
                    );
                    _popupQueue.Clear();
                    foreach (var item in newQueue)
                    {
                        _popupQueue.Enqueue(item);
                    }

                    if (_isPopupVisible)
                    {
                        var activeNotifier = Application.OpenForms.OfType<NotifierForm>().FirstOrDefault();
                        if (activeNotifier != null)
                        {
                            var pendingInPopup = activeNotifier.PendingConnection;
                            if (string.Equals(pendingInPopup?.AppPath, processedConnection?.AppPath, StringComparison.OrdinalIgnoreCase) &&
                                string.Equals(pendingInPopup?.Direction, processedConnection?.Direction, StringComparison.OrdinalIgnoreCase))
                            {
                                notifierToClose = activeNotifier;
                            }
                        }
                    }
                }

                if (notifierToClose != null)
                {
                    notifierToClose.Result = NotifierForm.NotifierResult.Ignore;
                    notifierToClose.Close();
                }
            });
        }
        #endregion

        #region System Tray & Lifecycle
        private void SetupTrayIcon()
        {
            notifyIcon = new NotifyIcon(components);
            _trayIconController = new TrayIconController(
                notifyIcon,
                Icon,
                ToggleLockdownTrayMenuItem_Click,
                ToggleBlockAllTrayMenuItem_Click,
                ShowWindow,
                ExitApplication,
                TrayContextMenu_Opening,
                AllowAllOutboundTrayMenuItem_Click);
            lockdownTrayMenuItem = _trayIconController.LockdownMenuItem;
        }

        // Upstream PR #189, for installers and updaters: the temporary rule removes itself,
        // so Lockdown comes back on its own.
        private void AllowAllOutboundTrayMenuItem_Click(object? sender, EventArgs e)
        {
            if (_actionsService.CreateTemporaryAllowAllOutbound(TimeSpan.FromMinutes(5)))
            {
                notifyIcon?.ShowBalloonTip(
                    5000,
                    "Allow All Outbound",
                    "All outbound traffic is allowed for 5 minutes. Explicit block rules still apply.",
                    ToolTipIcon.Info);
            }
        }

        private void ToggleLockdownTrayMenuItem_Click(object? sender, EventArgs e)
        {
            _mainViewModel.ToggleLockdownMode();
            // Refresh either way: a failed toggle must not leave the tray showing a state it never reached.
            UpdateTrayStatus();
        }

        private void TrayContextMenu_Opening(object? sender, System.ComponentModel.CancelEventArgs e)
        {
            lockdownTrayMenuItem?.Text = MainViewModel.IsLockedDown ? "Disable Lockdown" : "Enable Lockdown";
            // Without Lockdown nothing is blocked by default, so a temporary allow-all would do nothing.
            if (_trayIconController?.AllowAllOutboundMenuItem is { } allowAllItem)
            {
                allowAllItem.Enabled = MainViewModel.IsLockedDown;
                allowAllItem.ToolTipText = MainViewModel.IsLockedDown
                    ? "Temporarily allows outbound traffic; explicit block rules stay in effect."
                    : "Lockdown is already disabled.";
            }
            UpdateBlockAllTrayState();
        }

        private void ToggleBlockAllTrayMenuItem_Click(object? sender, EventArgs e)
        {
            // The toggle already read the rules back; show that state rather than read again.
            _trayIconController?.SetBlockAllState(_mainViewModel.ToggleBlockAllTraffic());
        }

        // Reads the live rules so the tray stays correct after a restart or an external change.
        private void UpdateBlockAllTrayState()
        {
            if (_mainViewModel is null)
            {
                return;
            }

            _trayIconController?.SetBlockAllState(_mainViewModel.GetBlockAllTrafficState());
        }

        private void SetupAutoRefreshTimer()
            => _windowLifecycleController?.SetupAutoRefreshTimer();

        private void ApplyLastWindowState()
            => _windowLifecycleController?.ApplyLastWindowState();

        private async void ShowWindow(object? sender, EventArgs e)
        {
            Opacity = 1;
            ShowInTaskbar = true;

            ApplyLastWindowState();
            Show();
            Activate();
            if (MainViewModel.IsLockedDown)
            {
                _eventListenerService.Start();
            }
            if (_isSentryServiceStarted)
            {
                _firewallSentryService.Start();
            }

            SetupAutoRefreshTimer();
            await DisplayCurrentTabData();
            await RefreshRulesListAsync();
        }

        private bool _lockdownHealthPromptOpen;

        private void OnLockdownHealthProblem(LockdownHealthReport report)
        {
            if (_lockdownHealthPromptOpen || IsDisposed || _isWindowsShuttingDown || !MainViewModel.IsLockedDown)
            {
                return;
            }

            _lockdownHealthPromptOpen = true;
            try
            {
                _activityLogger.LogChange("Lockdown check", report.Describe().Replace('\n', ' '));
                var answer = Messenger.MessageBox(
                    "Lockdown Mode is on, but the check afterwards found a problem:\n\n" +
                    report.Describe() + "\n\n" +
                    "Programs may have no network access. Turn Lockdown off now?\n\n" +
                    "Yes: turn Lockdown off.\nNo: keep Lockdown on (you can turn it off from the tray or the Lockdown button).",
                    "Lockdown check",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning);

                if (answer == DialogResult.Yes && MainViewModel.IsLockedDown)
                {
                    _mainViewModel.ToggleLockdownMode();
                    UpdateTrayStatus();
                    DismissAllPopups();
                }
            }
            finally
            {
                _lockdownHealthPromptOpen = false;
            }
        }

        private void ExitApplication(object? sender, EventArgs e)
        {
            Application.Exit();
        }

        /// <summary>
        /// The logon task starts this executable elevated and without a UAC prompt. Older versions
        /// created it wherever the exe was, including folders any program can write to. If this
        /// copy is such a target, remove the task and say why.
        /// </summary>
        private void EnforceProtectedStartupLocation()
        {
            var location = _startupService.CheckExecutableLocation();
            if (location.IsSecure)
            {
                _startupService.VerifyAndCorrectStartupTaskPath();
                return;
            }

            // The settings tab is filled later in OnShown and will show the switch off.
            _appSettings.StartOnSystemStartup = false;

            // Another (installed) copy may own the task; leave it alone.
            if (!_startupService.StartupTaskTargetsThisExecutable())
            {
                return;
            }

            _startupService.SetStartup(false);
            _activityLogger.LogChange("Start with Windows", $"Disabled: the executable's location is not protected. {location.Problem}");
            Messenger.MessageBox(
                "\"Start with Windows\" was turned off.\n\n" +
                "It ran Minimal Firewall with administrator rights at every sign-in, but other programs can change the executable:\n" +
                location.Problem + "\n\n" +
                "Use Settings \u2192 Protection \u2192 Install to Program Files, then turn \"Start with Windows\" on again.",
                "Start with Windows",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
        }

        /// <summary>
        /// Settings and wildcard rules in the ProgramData folder are skipped once other programs can
        /// change them. Without a message they would just seem to have disappeared.
        /// </summary>
        private void WarnAboutIgnoredProtectedData()
        {
            var ignored = ConfigPathManager.GetIgnoredProtectedData();
            if (ignored == null || IsDisposed || _isWindowsShuttingDown)
            {
                return;
            }

            _activityLogger.LogChange("Settings folder", $"{ignored.Directory} was not used: it is not protected. {ignored.Problem} Using {ignored.ActiveRoot}.");
            Messenger.MessageBox(
                SettingsFolderAccess.DescribeIgnoredData(ignored),
                "Settings not used",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
        }

        private void RestartFromInstalledCopy(string installedExePath)
        {
            try
            {
                Process.Start(new ProcessStartInfo(installedExePath, Program.WaitForPreviousInstanceArgument)
                {
                    UseShellExecute = false,
                    WorkingDirectory = Path.GetDirectoryName(installedExePath) ?? string.Empty,
                });
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
            {
                _activityLogger.LogException("RestartFromInstalledCopy", ex);
                Messenger.MessageBox($"The installed copy could not be started:\n{ex.Message}\n\nStart it from {installedExePath}.",
                    "Install to Program Files", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            // The installed copy takes over Lockdown; do not ask to turn it off on the way out.
            _lockdownExitConfirmed = true;
            Application.Exit();
        }

        private bool _lockdownExitConfirmed;

        // Lockdown sets Windows' default outbound action to Block, which persists after exit.
        // Without the app no prompt appears, so unknown apps lose network access silently (upstream #212).
        private bool ConfirmExitWithLockdown(CloseReason reason)
        {
            if (_lockdownExitConfirmed ||
                (reason != CloseReason.UserClosing && reason != CloseReason.ApplicationExitCall) ||
                !MainViewModel.IsLockedDown)
            {
                return true;
            }

            var result = Messenger.MessageBox(
                "Lockdown Mode is still active.\n\n" +
                "After exit, Windows keeps blocking outbound connections for apps without an allow rule, " +
                "and no prompt will appear.\n\n" +
                "Yes: disable Lockdown and exit.\nNo: keep Lockdown and exit.\nCancel: keep Minimal Firewall running.",
                "Exit Minimal Firewall",
                MessageBoxButtons.YesNoCancel,
                MessageBoxIcon.Warning);

            if (result == DialogResult.Cancel)
            {
                return false;
            }

            if (result == DialogResult.Yes &&
                !_mainViewModel.ToggleLockdownMode())
            {
                return false;
            }

            _lockdownExitConfirmed = true;
            return true;
        }

        private void MainForm_FormClosing(object? sender, FormClosingEventArgs e)
        {
            WindowCloseAction closeAction = _windowLifecycleController?.DecideCloseAction(e.CloseReason)
                ?? WindowLifecycleController.DecideCloseAction(closeToTray: false, e.CloseReason);

            if (closeAction == WindowCloseAction.AllowWindowsShutdown)
            {
                // Never interrupt or delay a Windows shutdown (upstream PR #226).
                // Queued UI callbacks are dropped until WM_ENDSESSION says otherwise.
                _isWindowsShuttingDown = true;
                e.Cancel = false;
                return;
            }

            _windowLifecycleController?.SaveWindowState();

            settingsControl1.SaveSettingsFromUI();

            if (closeAction == WindowCloseAction.HideToTray)
            {
                e.Cancel = true;
                Hide();
                _trayIconController?.SetVisible(true);
                _ = PrepareForTrayAsync();
            }
            else
            {
                if (!ConfirmExitWithLockdown(e.CloseReason))
                {
                    e.Cancel = true;
                    return;
                }

                // The allow-all rule's removal timer only runs while the app does.
                _actionsService.RemoveTemporaryAllowAllRules();

                _scanCts?.Cancel();
                foreach (var timer in _tabUnloadTimers.Values)
                {
                    timer.Dispose();
                }
                _tabUnloadTimers.Clear();
                _mainViewModel.PendingConnections.CollectionChanged -= PendingConnections_CollectionChanged;
                _mainViewModel.PopupRequired -= OnPopupRequired;
                _mainViewModel.RulePopupRequired -= OnRulePopupRequired;
                _mainViewModel.LockdownHealthProblem -= OnLockdownHealthProblem;
                _backgroundTaskService.QueueCountChanged -= OnQueueCountChanged;
                _backgroundTaskService.WildcardRulesChanged -= OnWildcardRulesChanged;
                _backgroundTaskService.UserChangeFailed -= OnUserChangeFailed;
                Application.Exit();
            }
        }

        private async void OnTrafficMonitorSettingChanged()
        {
            liveConnectionsControl1.UpdateEnabledState();
            if (_appSettings.IsTrafficMonitorEnabled && mainTabControl.SelectedTab == liveConnectionsTabPage)
            {
                await LoadLiveConnectionsAsync();
            }
        }

        public async Task PrepareForTrayAsync()
        {
            _scanCts?.Cancel();
            _firewallSentryService.Stop();
            _mainViewModel.TrafficMonitorViewModel.StopMonitoring();
            _windowLifecycleController?.StopAutoRefreshTimer();

            _mainViewModel.ClearRulesData();

            // The listener remembers what is pending; forget it too, or those apps would never alert again.
            foreach (var pending in _mainViewModel.PendingConnections.ToList())
            {
                _eventListenerService.ClearPendingNotification(pending.AppPath, pending.Direction);
            }

            _mainViewModel.PendingConnections.Clear();
            _mainViewModel.SystemChanges.Clear();
            auditControl1.ApplySearchFilter();
            groupsControl1.ClearGroups();
            wildcardRulesControl1.ClearRules();

            _dataService.ClearCaches();
            _iconService.ClearCache();
            await Task.Run(() =>
            {
                GC.Collect(GC.MaxGeneration, GCCollectionMode.Forced, true);
                GC.WaitForPendingFinalizers();
                if (Environment.OSVersion.Platform == PlatformID.Win32NT)
                {
                    SetProcessWorkingSetSize(Process.GetCurrentProcess().Handle, -1, -1);
                }
            });
        }
        #endregion

        #region Tab Loading and Filtering
        private async Task DisplayCurrentTabData()
        {
            if (mainTabControl is null)
            {
                return;
            }

            var selectedTab = mainTabControl.SelectedTab;
            if (selectedTab == null)
            {
                return;
            }

            SuspendLayout();
            if (selectedTab != liveConnectionsTabPage)
            {
                liveConnectionsControl1.OnTabDeselected();
            }

            try
            {
                switch (selectedTab.Name)
                {
                    case "dashboardTabPage":
                        break;
                    case "rulesTabPage":
                        await ForceDataRefreshAsync(true);
                        break;
                    case "wildcardRulesTabPage":
                        wildcardRulesControl1.LoadRules();
                        break;
                    case "systemChangesTabPage":
                        if (!_isSentryServiceStarted)
                        {
                            _firewallSentryService.Start();
                            _isSentryServiceStarted = true;
                        }
                        await ScanForSystemChangesAsync(true);
                        break;
                    case "groupsTabPage":
                        await groupsControl1.OnTabSelectedAsync();
                        break;
                    case "applicationsTabPage":
                        await applicationsControl1.ReloadRulesAsync();
                        break;
                    case "liveConnectionsTabPage":
                        liveConnectionsControl1.UpdateEnabledState();
                        await LoadLiveConnectionsAsync();
                        break;
                }
            }
            catch (OperationCanceledException) { }
            ResumeLayout(true);
        }

        public async Task ForceDataRefreshAsync(bool forceUwpScan = false, bool showStatus = true, StatusForm? statusFormInstance = null)
        {
            if (_isRefreshingData)
            {
                return;
            }

            var token = ResetScanToken();

            StatusForm? statusForm = null;
            try
            {
                _isRefreshingData = true;
                statusForm = statusFormInstance;
                if (showStatus && statusForm == null && Visible)
                {
                    statusForm = new StatusForm("Scanning firewall rules...", _appSettings);
                    statusForm.Show(this);
                }

                var progress = new Progress<int>(p => statusForm?.UpdateProgress(p));
                UpdateUIForRefresh();
                _iconService.ClearCache();

                await rulesControl1.RefreshDataAsync(forceUwpScan, progress, token);

                if (token.IsCancellationRequested)
                {
                    _mainViewModel.ClearRulesData();
                    GC.Collect();
                    return;
                }
            }
            finally
            {
                if (statusForm != null && statusFormInstance == null && !statusForm.IsDisposed)
                {
                    statusForm.Close();
                }
                _isRefreshingData = false;
                UpdateUIAfterRefresh();
            }
        }


        private async Task RefreshRulesListAsync()
        {
            try
            {
                await rulesControl1.RefreshDataAsync();
                if (Visible)
                {
                    await DisplayCurrentTabData();
                }
            }
            catch (OperationCanceledException) { }
        }

        private void UpdateUIForRefresh()
        {
            SafeInvoke(() =>
            {
                rescanButton.Text = "Refreshing...";
                rescanButton.Enabled = false;
                lockdownButton.Enabled = false;
            });
        }

        private void UpdateUIAfterRefresh()
        {
            SafeInvoke(() =>
            {
                rescanButton.Text = "";
                rescanButton.Enabled = true;
                lockdownButton.Enabled = true;
            });
        }

        private async Task ScanForSystemChangesAsync(bool showStatusWindow = false, IProgress<int>? progress = null, CancellationToken token = default)
        {
            if (token == default)
            {
                token = ResetScanToken();
            }

            try
            {
                if (showStatusWindow && Visible)
                {
                    _auditStatusForm = new StatusForm("Scanning for system changes...", _appSettings);
                    var progressIndicator = new Progress<int>(p => _auditStatusForm?.UpdateProgress(p));
                    _auditStatusForm.Show(this);
                    progress = progressIndicator;
                }
                await _mainViewModel.ScanForSystemChangesAsync(token, progress);
            }
            finally
            {
                if (token.IsCancellationRequested)
                {
                    _mainViewModel.SystemChanges.Clear();
                    auditControl1.ApplySearchFilter();
                    GC.Collect();
                }
                if (_auditStatusForm?.IsDisposed == false)
                {
                    _auditStatusForm?.Close();
                }

                _auditStatusForm = null;
            }
        }

        private async Task LoadLiveConnectionsAsync(StatusForm? statusFormInstance = null)
        {
            if (!_appSettings.IsTrafficMonitorEnabled)
            {
                _mainViewModel.TrafficMonitorViewModel.StopMonitoring();
                liveConnectionsControl1.UpdateLiveConnectionsView();
                return;
            }

            if (_isRefreshingData)
            {
                return;
            }

            var token = ResetScanToken();

            StatusForm? statusForm = null;
            try
            {
                _isRefreshingData = true;
                statusForm = statusFormInstance;
                if (statusForm == null && Visible)
                {
                    statusForm = new StatusForm("Scanning live connections...", _appSettings);
                    statusForm.Show(this);
                }

                var progress = new Progress<int>(p => statusForm?.UpdateProgress(p));
                UpdateUIForRefresh();

                await _mainViewModel.RefreshLiveConnectionsAsync(token, progress);
                liveConnectionsControl1.UpdateLiveConnectionsView();
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                if (statusForm != null && statusFormInstance == null && !statusForm.IsDisposed)
                {
                    statusForm.Close();
                }
                _isRefreshingData = false;
                UpdateUIAfterRefresh();
            }
        }
        #endregion

        #region UI Event Handlers
        private async void MainTabControl_SelectedIndexChanged(object? sender, EventArgs e)
        {
            var selectedTab = mainTabControl.SelectedTab;
            if (selectedTab == null)
            {
                return;
            }

            if (_tabUnloadTimers.TryGetValue(selectedTab.Name, out var timer))
            {
                timer.Dispose();
                _tabUnloadTimers.Remove(selectedTab.Name);
            }

            await DisplayCurrentTabData();
        }

        private void MainTabControl_Deselecting(object sender, TabControlCancelEventArgs e)
        {
            if (e.TabPage == null)
            {
                return;
            }

            _scanCts?.Cancel();

            string[] tabsToUnload = ["rulesTabPage", "systemChangesTabPage", "groupsTabPage", "liveConnectionsTabPage", "wildcardRulesTabPage"];
            if (tabsToUnload.Contains(e.TabPage.Name))
            {
                if (_tabUnloadTimers.TryGetValue(e.TabPage.Name, out var existingTimer))
                {
                    existingTimer.Dispose();
                }

                var timer = new System.Threading.Timer(UnloadTabData, e.TabPage.Name, 30000, Timeout.Infinite);
                _tabUnloadTimers[e.TabPage.Name] = timer;
            }
        }

        private void UnloadTabData(object? state)
        {
            if (state is not string tabName)
            {
                return;
            }

            // Threadpool timer callback: the form can be disposed between the
            // timer firing and this call (e.g. app exit), so guard like the
            // auto-refresh timer does.
            if (IsDisposed || !IsHandleCreated)
            {
                return;
            }

            try
            {
                BeginInvokeIfAlive(new Action(() =>
                {
                    if (IsDisposed)
                    {
                        return;
                    }
                    if (mainTabControl.SelectedTab != null && mainTabControl.SelectedTab.Name == tabName)
                    {
                        return;
                    }

                    switch (tabName)
                    {
                        case "rulesTabPage":
                            _mainViewModel.ClearRulesData();
                            break;
                        case "wildcardRulesTabPage":
                            wildcardRulesControl1.ClearRules();
                            break;
                        case "systemChangesTabPage":
                            if (_auditStatusForm?.IsDisposed == false)
                            {
                                _auditStatusForm?.Close();
                            }

                            _auditStatusForm = null;
                            _mainViewModel.SystemChanges.Clear();
                            auditControl1.ApplySearchFilter();
                            UpdateUiWithChangesCount();
                            _firewallSentryService.Stop();
                            _isSentryServiceStarted = false;
                            break;
                        case "groupsTabPage":
                            groupsControl1.ClearGroups();
                            break;
                        case "liveConnectionsTabPage":
                            liveConnectionsControl1.OnTabDeselected();
                            break;
                    }

                    if (_tabUnloadTimers.TryGetValue(tabName, out var timer))
                    {
                        timer.Dispose();
                        _tabUnloadTimers.Remove(tabName);
                    }
                }));
            }
            catch (Exception ex) when (ex is ObjectDisposedException or InvalidOperationException)
            {
                // Form was torn down between the guard and the BeginInvoke.
            }
        }


        // Called from thread-pool timers: the form may be closing or already disposed.
        private void BeginInvokeIfAlive(Action action)
        {
            if (_isWindowsShuttingDown || Disposing || IsDisposed || !IsHandleCreated)
            {
                return;
            }

            try
            {
                BeginInvoke(new Action(() =>
                {
                    if (_isWindowsShuttingDown || Disposing || IsDisposed || !IsHandleCreated)
                    {
                        return;
                    }

                    action();
                }));
            }
            catch (InvalidOperationException)
            {
                // Handle destroyed between the check and the call (includes ObjectDisposedException).
            }
        }

        private async void RescanButton_Click(object? sender, EventArgs e)
        {
            if (mainTabControl.SelectedTab != null)
            {
                _activityLogger.LogDebug($"Rescan triggered for tab: {mainTabControl.SelectedTab.Text}");
            }

            try
            {
                if (mainTabControl.SelectedTab == systemChangesTabPage)
                {
                    await ScanForSystemChangesAsync(true);
                }
                else if (mainTabControl.SelectedTab == liveConnectionsTabPage)
                {
                    await LoadLiveConnectionsAsync();
                }
                else if (mainTabControl.SelectedTab == applicationsTabPage)
                {
                    await applicationsControl1.ReloadRulesAsync();
                }
                else
                {
                    _mainViewModel.ClearRulesCache();
                    await ForceDataRefreshAsync(true);
                }
            }
            catch (OperationCanceledException) { }
        }

        private void ToggleLockdownButton_Click(object sender, EventArgs e)
        {
            bool wasLocked = MainViewModel.IsLockedDown;

            _mainViewModel.ToggleLockdownMode();

            UpdateTrayStatus();

            bool isNowLocked = MainViewModel.IsLockedDown;
            if (wasLocked && !isNowLocked)
            {
                DismissAllPopups();
            }
        }

        private void OnSystemChangesUpdated()
        {
            SafeInvoke(UpdateUiWithChangesCount);
        }

        private void DetachEventHandlers()
        {
            if (_mainViewModel is not null)
            {
                _mainViewModel.DashboardActionProcessed -= OnDashboardActionProcessed;
                _mainViewModel.SystemChangesUpdated -= OnSystemChangesUpdated;
            }

            if (_eventListenerService is not null)
            {
                _eventListenerService.StartupFailed -= OnEventListenerStartupFailed;
            }
        }

        private void OnEventListenerStartupFailed(string message)
        {
            EventListenerFailureDiagnostics.LogStartupFailure(AppLog.Current, message);
            _activityLogger?.LogDebug($"Event listener startup failed: {message}");

            SafeBeginInvoke(() =>
            {
                if (IsTeardownInProgress())
                {
                    return;
                }

                MessageBox.Show(
                    this,
                    message,
                    "Firewall Event Listener",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
            });
        }

        private void DismissAllPopups()
        {
            foreach (var form in Application.OpenForms.OfType<NotifierForm>().ToList())
            {
                // Detach handlers to keep pending connections on dashboard. 
                form.FormClosed -= Notifier_FormClosed;
                form.FormClosed -= RuleNotifier_FormClosed;

                if (!form.IsDisposed)
                {
                    form.Close();
                }
            }

            lock (_popupLock)
            {
                _popupQueue.Clear();
                _rulePopupQueue.Clear();

                _isPopupVisible = false;
                _isRulePopupVisible = false;
            }
        }

        private void ArrowPictureBox_Paint(object sender, PaintEventArgs e)
        {
            if (_cachedArrowPen == null)
            {
                _ = IsDarkModeEnabled;
                _cachedArrowPen = new Pen(Theme.Colors.GraphicAccent, 2.5f) { EndCap = LineCap.ArrowAnchor };
            }

            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;

            Point startPoint = new(arrowPictureBox.Width - 1, 0);
            Point endPoint = new(5, arrowPictureBox.Height - 5);
            Point controlPoint1 = new(arrowPictureBox.Width - 5, arrowPictureBox.Height / 2);
            Point controlPoint2 = new(arrowPictureBox.Width / 2, arrowPictureBox.Height);

            e.Graphics.DrawBezier(_cachedArrowPen, startPoint, controlPoint1, controlPoint2, endPoint);
        }

        private void OwnerDrawnButton_MouseEnterLeave(object? sender, EventArgs e)
        {
            (sender as Control)?.Invalidate();
        }

        private static Bitmap RecolorImage(Image sourceImage, Color newColor)
        {
            var newBitmap = new Bitmap(sourceImage.Width, sourceImage.Height);
            using (var g = Graphics.FromImage(newBitmap))
            {
                float r = newColor.R / 255f;
                float g_ = newColor.G / 255f;
                float b = newColor.B / 255f;
                var colorMatrix = new ColorMatrix(
                [
                    [0, 0, 0, 0, 0],
                    [0, 0, 0, 0, 0],
                    [0, 0, 0, 0, 0],
                    [0, 0, 0, 1, 0],
                    [r, g_, b, 0, 1]
                ]);
                using var attributes = new ImageAttributes();
                attributes.SetColorMatrix(colorMatrix, ColorMatrixFlag.Default, ColorAdjustType.Bitmap);
                g.DrawImage(sourceImage, new Rectangle(0, 0, sourceImage.Width, sourceImage.Height),
              0, 0, sourceImage.Width, sourceImage.Height, GraphicsUnit.Pixel, attributes);
            }
            return newBitmap;
        }

        private void OwnerDrawnButton_Paint(object? sender, PaintEventArgs e)
        {
            if (sender is not Button button)
            {
                return;
            }

            e.Graphics.Clear(BackColor);
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            e.Graphics.InterpolationMode = InterpolationMode.HighQualityBicubic;

            Image? imageToDraw = null;
            bool isDark = IsDarkModeEnabled;
            if (button.Name == "lockdownButton")
            {
                imageToDraw = MainViewModel.IsLockedDown ?
                    _lockedGreenIcon : (isDark ? _unlockedWhiteIcon : appImageList.Images["unlocked.png"]);
            }
            else if (button.Name == "rescanButton")
            {
                if (_isRefreshingData)
                {
                    TextRenderer.DrawText(e.Graphics, "...", button.Font, button.ClientRectangle, button.ForeColor, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
                    return;
                }
                imageToDraw = isDark ? _refreshWhiteIcon : appImageList.Images["refresh.png"];
            }

            if (imageToDraw != null)
            {
                int imgX = (button.ClientSize.Width - imageToDraw.Width) / 2;
                int imgY = (button.ClientSize.Height - imageToDraw.Height) / 2;
                e.Graphics.DrawImage(imageToDraw, imgX, imgY, imageToDraw.Width, imageToDraw.Height);
            }

            if (button.ClientRectangle.Contains(button.PointToClient(Cursor.Position)))
            {
                using var p = new Pen(Theme.Colors.Accent, 2);
                e.Graphics.DrawRectangle(p, 0, 0, button.Width - 1, button.Height - 1);
            }
        }
        #endregion

        #region Helpers

        private CancellationToken ResetScanToken()
        {
            if (_scanCts != null)
            {
                _scanCts.Cancel();
                _scanCts.Dispose();
            }
            _scanCts = new CancellationTokenSource();
            return _scanCts.Token;
        }

        private bool IsDarkModeEnabled => _appSettings.IsEffectiveDarkTheme;

        internal static bool ShouldSkipUiInvoke(bool teardownInProgress, bool handleCreated)
            => teardownInProgress || !handleCreated;

        private bool IsTeardownInProgress()
            => ShouldSkipUiInvoke(
                _isWindowsShuttingDown || Volatile.Read(ref _disposed) != 0 || Disposing || IsDisposed,
                IsHandleCreated);

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WM_ENDSESSION && !WindowLifecycleController.IsSessionEnding(m.WParam))
            {
                // Another application cancelled the shutdown: resume normal UI updates.
                _isWindowsShuttingDown = false;
            }

            base.WndProc(ref m);
        }

        private bool SafeInvoke(Action action)
        {
            ArgumentNullException.ThrowIfNull(action);

            if (IsTeardownInProgress() || !IsHandleCreated)
            {
                return false;
            }

            if (!InvokeRequired)
            {
                if (IsTeardownInProgress())
                {
                    return false;
                }

                action();
                return true;
            }

            try
            {
                Invoke(new Action(() =>
                {
                    if (IsTeardownInProgress())
                    {
                        return;
                    }

                    action();
                }));
                return true;
            }
            catch (ObjectDisposedException)
            {
                return false;
            }
            catch (InvalidOperationException) when (
                IsTeardownInProgress() || !IsHandleCreated)
            {
                return false;
            }
        }

        private bool SafeBeginInvoke(Action action)
        {
            ArgumentNullException.ThrowIfNull(action);

            if (IsTeardownInProgress() || !IsHandleCreated)
            {
                return false;
            }

            try
            {
                BeginInvoke(new Action(() =>
                {
                    if (IsTeardownInProgress())
                    {
                        return;
                    }

                    action();
                }));
                return true;
            }
            catch (ObjectDisposedException)
            {
                return false;
            }
            catch (InvalidOperationException) when (
                IsTeardownInProgress() || !IsHandleCreated)
            {
                return false;
            }
        }
        #endregion 
    }
}
