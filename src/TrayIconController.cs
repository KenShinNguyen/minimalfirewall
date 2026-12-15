using System;
using System.ComponentModel;
using System.Drawing;
using System.Windows.Forms;

namespace MinimalFirewall
{
    /// <summary>
    /// Phase 5C UI seam for system-tray wiring. MainForm retains lifecycle policy
    /// while this controller owns tray menu construction and event hookups.
    /// </summary>
    internal sealed class TrayIconController : IDisposable
    {
        private readonly NotifyIcon _notifyIcon;
        private readonly ContextMenuStrip _contextMenu;
        private bool _disposed;
        private readonly EventHandler _showWindowHandler;

        internal const string DefaultToolTip = "Minimal Firewall";
        internal const string BlockAllToolTip = "Minimal Firewall - All traffic blocked";
        internal const string BlockAllPartialToolTip = "Minimal Firewall - Block All not fully off";

        internal ToolStripMenuItem LockdownMenuItem { get; }
        internal ToolStripMenuItem BlockAllMenuItem { get; }
        internal ToolStripMenuItem? AllowAllOutboundMenuItem { get; }
        internal const string AllowAllOutboundText = "Allow All Outbound for 5 Minutes";

        internal TrayIconController(
            NotifyIcon notifyIcon,
            Icon? icon,
            EventHandler toggleLockdown,
            EventHandler toggleBlockAll,
            EventHandler showWindow,
            EventHandler exitApplication,
            CancelEventHandler menuOpening,
            EventHandler? allowAllOutbound = null)
        {
            ArgumentNullException.ThrowIfNull(notifyIcon);
            ArgumentNullException.ThrowIfNull(toggleLockdown);
            ArgumentNullException.ThrowIfNull(toggleBlockAll);
            ArgumentNullException.ThrowIfNull(showWindow);
            ArgumentNullException.ThrowIfNull(exitApplication);
            ArgumentNullException.ThrowIfNull(menuOpening);

            _notifyIcon = notifyIcon;
            _showWindowHandler = showWindow;
            LockdownMenuItem = new ToolStripMenuItem("Toggle Lockdown", null, toggleLockdown);
            BlockAllMenuItem = new ToolStripMenuItem("Block All Traffic", null, toggleBlockAll);

            _contextMenu = new ContextMenuStrip();
            _contextMenu.Items.Add(LockdownMenuItem);
            _contextMenu.Items.Add(BlockAllMenuItem);
            if (allowAllOutbound != null)
            {
                AllowAllOutboundMenuItem = new ToolStripMenuItem(AllowAllOutboundText, null, allowAllOutbound);
                _contextMenu.Items.Add(AllowAllOutboundMenuItem);
            }

            _contextMenu.Items.Add(new ToolStripMenuItem("Show", null, showWindow));
            _contextMenu.Items.Add(new ToolStripMenuItem("Exit", null, exitApplication));
            _contextMenu.Opening += menuOpening;

            _notifyIcon.Icon = icon;
            _notifyIcon.Text = DefaultToolTip;
            _notifyIcon.Visible = true;
            _notifyIcon.ContextMenuStrip = _contextMenu;
            _notifyIcon.DoubleClick += _showWindowHandler;
        }

        internal void SetIcon(Icon? icon)
        {
            if (!_disposed && icon is not null)
            {
                _notifyIcon.Icon = icon;
            }
        }

        /// <summary>Shows whether Block All Traffic is on, in the menu check mark and the tooltip.</summary>
        internal void SetBlockAllState(bool active)
            => SetBlockAllState(active ? BlockAllTrafficState.On : BlockAllTrafficState.Off);

        // Partial shows an indeterminate check: one Block All rule may still block traffic.
        internal void SetBlockAllState(BlockAllTrafficState state)
        {
            if (_disposed)
            {
                return;
            }

            BlockAllMenuItem.CheckState = state switch
            {
                BlockAllTrafficState.On => CheckState.Checked,
                BlockAllTrafficState.Partial => CheckState.Indeterminate,
                _ => CheckState.Unchecked,
            };
            _notifyIcon.Text = state switch
            {
                BlockAllTrafficState.On => BlockAllToolTip,
                BlockAllTrafficState.Partial => BlockAllPartialToolTip,
                _ => DefaultToolTip,
            };
        }

        internal void SetVisible(bool visible)
        {
            if (!_disposed)
            {
                _notifyIcon.Visible = visible;
            }
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _notifyIcon.Visible = false;
            _notifyIcon.DoubleClick -= _showWindowHandler;
            _notifyIcon.ContextMenuStrip = null;
            _contextMenu.Dispose();
        }
    }
}
