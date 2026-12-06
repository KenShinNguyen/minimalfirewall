using System.Collections.Generic;
using MinimalFirewall;
using Xunit;

namespace MinimalFirewall.Tests
{
    public class ColumnSettingsTests
    {
        [Fact]
        public void ColumnState_DefaultsToVisible()
        {
            Assert.True(new ColumnState().Visible);
        }

        [Fact]
        public void IsColumnVisible_UnknownOrNullSettings_IsVisible()
        {
            Assert.True(DataGridViewHelper.IsColumnVisible(null, "a"));
            Assert.True(DataGridViewHelper.IsColumnVisible(new Dictionary<string, ColumnState>(), "a"));
        }

        [Fact]
        public void IsColumnVisible_HiddenColumn_IsHidden()
        {
            var settings = new Dictionary<string, ColumnState> { ["a"] = new ColumnState { Visible = false } };
            Assert.False(DataGridViewHelper.IsColumnVisible(settings, "a"));
        }

        [Fact]
        public void IsIconColumnVisible_RequiresShowAppIcons()
        {
            var app = new AppSettings { ShowAppIcons = false };
            Assert.False(DataGridViewHelper.IsIconColumnVisible(app, null, "Icon"));
            app.ShowAppIcons = true;
            Assert.True(DataGridViewHelper.IsIconColumnVisible(app, null, "Icon"));
        }
    }
}
