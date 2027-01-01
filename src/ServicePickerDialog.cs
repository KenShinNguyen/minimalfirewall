using DarkModeForms;

namespace MinimalFirewall
{
    /// <summary>
    /// Asks which services of a shared svchost.exe a decision is for. Nothing is ticked at start:
    /// the user chooses deliberately, and an empty choice cannot be confirmed.
    /// </summary>
    public sealed class ServicePickerDialog : Form
    {
        private readonly CheckedListBox _list = new() { CheckOnClick = true, Dock = DockStyle.Fill, IntegralHeight = false };
        private readonly Button _ok = new() { Text = "OK", DialogResult = DialogResult.OK, Enabled = false, AutoSize = true };
        private readonly Button _cancel = new() { Text = "Cancel", DialogResult = DialogResult.Cancel, AutoSize = true };

        public IReadOnlyList<string> SelectedServices =>
            _list.CheckedItems.Cast<string>().ToArray();

        public ServicePickerDialog(IReadOnlyList<string> choices, string decisionText)
        {
            Text = "Minimal Firewall - Choose services";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            AutoScaleMode = AutoScaleMode.Dpi;
            ClientSize = new Size(420, 380);
            AcceptButton = _ok;
            CancelButton = _cancel;

            bool accountOffered = choices.Contains(SharedServiceHost.AccountChoice);
            var info = new Label
            {
                Dock = DockStyle.Top,
                AutoSize = false,
                Height = accountOffered ? 142 : 78,
                UseMnemonic = false,
                Padding = new Padding(10, 10, 10, 4),
                Text = accountOffered
                    ? "Windows blocked this although a rule allows one of these services. Windows ignores such a rule " +
                      "while the service acts for your account.\n" +
                      $"Tick \"My Windows account\" to {decisionText} every service that acts for you, on this port only. " +
                      "Services that run as the system are not included."
                    : $"This svchost.exe runs {choices.Count} Windows services, and Windows does not say which one " +
                      $"connected. Tick only the services to {decisionText}.\nThe others keep asking.",
            };

            foreach (var choice in choices)
            {
                _list.Items.Add(choice, false);
            }

            _list.ItemCheck += (_, e) =>
                _ok.Enabled = _list.CheckedItems.Count + (e.NewValue == CheckState.Checked ? 1 : -1) > 0;

            var listHost = new Panel { Dock = DockStyle.Fill, Padding = new Padding(10, 0, 10, 0) };
            listHost.Controls.Add(_list);

            var buttons = new FlowLayoutPanel
            {
                Dock = DockStyle.Bottom,
                FlowDirection = FlowDirection.RightToLeft,
                AutoSize = true,
                Padding = new Padding(10),
            };
            buttons.Controls.Add(_cancel);
            buttons.Controls.Add(_ok);

            Controls.Add(listHost);
            Controls.Add(buttons);
            Controls.Add(info);

            BackColor = Theme.Colors.Background;
            ForeColor = Theme.Colors.TextActive;
            MainForm.RefreshAllThemedControls(this);
        }

        /// <summary>
        /// Shows the picker when the connection comes from a shared host. Returns false when the
        /// user cancelled or chose nothing; then no decision may be applied.
        /// </summary>
        public static bool ConfirmServices(IWin32Window? owner, PendingConnectionViewModel pending, string decisionText, bool offerAccount = true)
        {
            var choices = SharedServiceHost.Choices(pending, offerAccount);
            if (choices.Count == 0)
            {
                return true;
            }

            using var dialog = new ServicePickerDialog(choices, decisionText);
            if (dialog.ShowDialog(owner) != DialogResult.OK)
            {
                return false;
            }

            return SharedServiceHost.ApplyChoice(pending, dialog.SelectedServices.ToArray());
        }
    }
}
