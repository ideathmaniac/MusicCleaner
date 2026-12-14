using System;
using System.IO;
using System.Linq;
using System.Drawing;
using System.Collections.Generic;
using System.Windows.Forms;

namespace MusicCleaner {
class DriveSelectionForm : Form {
    readonly ListView drives = new ListView { Dock = DockStyle.Fill, View = View.Details, CheckBoxes = true, FullRowSelect = true, HideSelection = false };
    readonly Label message = new Label { Dock = DockStyle.Bottom, Height = 48, Padding = new Padding(8) };
    public string[] SelectedRoots { get; private set; }
    class Choice { public string Root; public bool Ready; }
    public DriveSelectionForm(string[] previous) {
        Text = "Диски для поиска"; Width = 790; Height = 440; MinimumSize = new Size(640, 350);
        StartPosition = FormStartPosition.CenterParent; Font = new Font("Segoe UI", 9);
        MinimizeBox = false; MaximizeBox = false;
        drives.Columns.Add("Диск", 85); drives.Columns.Add("Название", 200); drives.Columns.Add("Тип", 145);
        drives.Columns.Add("Свободно / всего", 185); drives.Columns.Add("Состояние", 120);
        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6) };
        var all = new Button { Text = "Выбрать все доступные", AutoSize = true };
        var none = new Button { Text = "Снять выбор", AutoSize = true };
        var refresh = new Button { Text = "Обновить список", AutoSize = true };
        top.Controls.AddRange(new Control[] { all, none, refresh });
        var bottom = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(6), FlowDirection = FlowDirection.RightToLeft };
        var cancel = new Button { Text = "Отмена", AutoSize = true, DialogResult = DialogResult.Cancel };
        var start = new Button { Text = "Искать на выбранных", AutoSize = true };
        bottom.Controls.AddRange(new Control[] { cancel, start });
        message.Text = "Выберите один или несколько дисков. Недоступные диски выбрать нельзя.\nСписок программ и проверка реестра относятся ко всему компьютеру.";
        Controls.Add(drives); Controls.Add(top); Controls.Add(message); Controls.Add(bottom);
        CancelButton = cancel; AcceptButton = start;
        drives.ItemCheck += delegate(object sender, ItemCheckEventArgs e) {
            var choice = (Choice)drives.Items[e.Index].Tag;
            if (!choice.Ready) e.NewValue = CheckState.Unchecked;
        };
        all.Click += delegate { foreach (ListViewItem row in drives.Items) row.Checked = ((Choice)row.Tag).Ready; };
        none.Click += delegate { foreach (ListViewItem row in drives.Items) row.Checked = false; };
        refresh.Click += delegate { LoadDrives(CheckedRoots()); };
        start.Click += delegate {
            string[] roots = CheckedRoots();
            if (roots.Length == 0) { MessageBox.Show(this, "Выберите хотя бы один доступный диск.", "Диски для поиска"); return; }
            foreach (string root in roots) {
                try { if (!new DriveInfo(root).IsReady || !Directory.Exists(root)) throw new IOException(); }
                catch { MessageBox.Show(this, "Диск " + root + " больше недоступен. Обновите список и повторите выбор."); LoadDrives(roots); return; }
            }
            SelectedRoots = roots; DialogResult = DialogResult.OK; Close();
        };
        LoadDrives(previous);
    }
    string[] CheckedRoots() { return drives.CheckedItems.Cast<ListViewItem>().Select(row => ((Choice)row.Tag).Root).ToArray(); }
    static string Kind(DriveType type) {
        switch (type) {
            case DriveType.Fixed: return "Локальный";
            case DriveType.Removable: return "Съёмный / USB";
            case DriveType.Network: return "Сетевой";
            case DriveType.CDRom: return "CD / DVD";
            case DriveType.Ram: return "RAM-диск";
            default: return "Другой";
        }
    }
    static string FormatSize(long bytes) { return (bytes / (1024d * 1024d * 1024d)).ToString("N1") + " ГБ"; }
    void LoadDrives(string[] previous) {
        var checkedPaths = previous == null ? null : new HashSet<string>(previous, StringComparer.OrdinalIgnoreCase);
        drives.BeginUpdate();
        try {
            drives.Items.Clear();
            foreach (var drive in DriveInfo.GetDrives().OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase)) {
                string label = "", size = "", state = "Недоступен"; bool ready = false; DriveType type = DriveType.Unknown;
                try {
                    type = drive.DriveType; ready = drive.IsReady;
                    if (ready) { label = drive.VolumeLabel; size = FormatSize(drive.AvailableFreeSpace) + " / " + FormatSize(drive.TotalSize); state = "Доступен"; }
                } catch { ready = false; state = "Нет доступа"; }
                var row = new ListViewItem(new[] { drive.Name, label, Kind(type), size, state }) {
                    Tag = new Choice { Root = drive.Name, Ready = ready }, ForeColor = ready ? SystemColors.WindowText : SystemColors.GrayText
                };
                drives.Items.Add(row);
                row.Checked = ready && (checkedPaths == null ? type == DriveType.Fixed : checkedPaths.Contains(drive.Name));
            }
        } catch (Exception ex) { message.Text = "Не удалось прочитать список дисков: " + ex.Message; }
        finally { drives.EndUpdate(); }
    }
}
}
