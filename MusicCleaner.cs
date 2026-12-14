using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace MusicCleaner {
class Entry {
    public string Category, Kind, Path, Evidence, Name, Command;
    public RegistryTarget Registry;
    public bool Directory;
    public long Length, Modified;
    public static Entry FileEntry(string path, string category, string kind, string evidence) {
        bool dir = System.IO.Directory.Exists(path);
        return new Entry { Path = System.IO.Path.GetFullPath(path), Name = System.IO.Path.GetFileName(path),
            Category = category, Kind = kind, Evidence = evidence, Directory = dir,
            Length = dir ? 0 : new FileInfo(path).Length, Modified = File.GetLastWriteTimeUtc(path).Ticks };
    }
}

static class Detect {
    public static readonly string[] LibraryExtensions = { ".nki", ".nkm", ".nkx", ".nkr", ".nicnt", ".sf2", ".sfz", ".gig", ".ufs", ".vstsound", ".soundset", ".mse" };
    // Read the PE export directory; never load or execute a discovered DLL.
    public static bool HasExport(string path, string name) {
        try {
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var b = new BinaryReader(stream)) {
                if (b.ReadUInt16() != 0x5a4d) return false;
                stream.Position = 0x3c; uint pe = b.ReadUInt32();
                if (pe > stream.Length - 24) return false;
                stream.Position = pe; if (b.ReadUInt32() != 0x4550) return false;
                b.ReadUInt16(); int count = b.ReadUInt16(); stream.Position += 12;
                int optSize = b.ReadUInt16(); b.ReadUInt16(); long opt = stream.Position;
                ushort magic = b.ReadUInt16();
                int offset = magic == 0x10b ? 96 : magic == 0x20b ? 112 : -1;
                if (offset < 0 || optSize < offset + 8 || count > 96) return false;
                stream.Position = opt + offset - 4; if (b.ReadUInt32() < 1) return false;
                uint export = b.ReadUInt32(); if (export == 0) return false;
                var sections = new List<uint[]>(); stream.Position = opt + optSize;
                for (int i = 0; i < count; i++) {
                    stream.Position += 8;
                    uint vs = b.ReadUInt32(), va = b.ReadUInt32(), rawSize = b.ReadUInt32(), raw = b.ReadUInt32();
                    sections.Add(new uint[] { va, vs, raw, rawSize }); stream.Position += 16;
                }
                Func<uint, long> map = delegate(uint rva) {
                    foreach (var s in sections) {
                        if (rva >= s[0] && (ulong)rva - s[0] < s[3]) {
                            long result = (long)s[2] + rva - s[0];
                            if (result < stream.Length) return result;
                        }
                    }
                    throw new InvalidDataException("Invalid RVA");
                };
                stream.Position = map(export) + 24; uint names = b.ReadUInt32();
                b.ReadUInt32(); uint tableRva = b.ReadUInt32();
                if (names > 65536) return false;
                long table = map(tableRva);
                for (uint i = 0; i < names; i++) {
                    stream.Position = table + i * 4; uint rva = b.ReadUInt32(); stream.Position = map(rva);
                    var text = new StringBuilder();
                    for (int j = 0; j < 256; j++) { byte ch = b.ReadByte(); if (ch == 0) break; text.Append((char)ch); }
                    if (text.ToString() == name) return true;
                }
            }
        } catch (IOException) {} catch (UnauthorizedAccessException) {} catch (ArgumentException) {}
        return false;
    }
    public static string Plugin(string path, bool directory) {
        string ext = System.IO.Path.GetExtension(path).ToLowerInvariant();
        if (ext == ".vst3") return "VST3";
        if (ext == ".aaxplugin") return "AAX";
        if (!directory && ext == ".clap") return "CLAP";
        if (!directory && ext == ".dll" && HasExport(path, "VSTPluginMain")) return "VST2";
        return null;
    }
    public static bool MusicProgram(string text) {
        return Regex.IsMatch(text, @"(?i)\b(VST[23]?|CLAP|AAX|DAW|Ableton|Cubase|Nuendo|REAPER|FL Studio|Studio One|Bitwig|Pro Tools|Reason|Cakewalk|Kontakt|Komplete|Native Instruments|Steinberg|Arturia|iZotope|Waves|FabFilter|Spitfire|Toontrack|Spectrasonics|Valhalla|MeldaProduction|Plugin Alliance|Universal Audio|UAD|Softube|Soundtoys|XLN Audio|IK Multimedia|EastWest|UVI|Serum|Vital|u-he|Nexus|reFX|Addictive Drums|BFD|Vienna Symphonic|Orchestral Tools)\b");
    }
    public static List<Entry> Programs(Action<string> error) {
        var result = new List<Entry>();
        foreach (var hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 }) {
            try {
                using (var root = RegistryKey.OpenBaseKey(hive, view))
                using (var key = root.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")) {
                    if (key == null) continue;
                    foreach (string sub in key.GetSubKeyNames()) {
                        try {
                            using (var k = key.OpenSubKey(sub)) {
                                if (k == null) continue;
                                string name = k.GetValue("DisplayName") as string, cmd = k.GetValue("UninstallString") as string;
                                if (String.IsNullOrWhiteSpace(name) || String.IsNullOrWhiteSpace(cmd)) continue;
                                string publisher = k.GetValue("Publisher") as string ?? "";
                                if (result.Any(e => e.Command == cmd && e.Name == name)) continue;
                                result.Add(new Entry { Category = "Программы", Kind = "Деинсталлятор", Name = name, Command = cmd,
                                    Path = k.GetValue("InstallLocation") as string ?? "", Evidence = publisher });
                            }
                        } catch (Exception ex) { error("Реестр: " + sub + ": " + ex.Message); }
                    }
                }
            } catch (Exception ex) { error("Реестр: " + ex.Message); }
        }
        return result;
    }
    public static void SplitCommand(string cmd, out string exe, out string args) {
        if (!TrySplitCommand(cmd, out exe, out args)) throw new InvalidOperationException("Не удалось разобрать команду. Откройте «Установленные приложения» Windows.");
        if (!System.IO.Path.IsPathRooted(exe)) {
            if (!exe.Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("У деинсталлятора нет полного пути. Используйте настройки Windows.");
            exe = System.IO.Path.Combine(Environment.SystemDirectory, "msiexec.exe");
        }
        if (!File.Exists(exe)) throw new FileNotFoundException("Деинсталлятор отсутствует", exe);
    }
    public static bool TrySplitCommand(string cmd, out string exe, out string args) {
        cmd = Environment.ExpandEnvironmentVariables(cmd.Trim());
        Match m = Regex.Match(cmd, "^\"([^\"]+\\.exe)\"(?:\\s+(.*))?$", RegexOptions.IgnoreCase);
        if (!m.Success) m = Regex.Match(cmd, @"^(.+?\.exe)(?:\s+(.*))?$", RegexOptions.IgnoreCase);
        if (!m.Success) { exe = args = ""; return false; }
        exe = m.Groups[1].Value; args = m.Groups[2].Value;
        return true;
    }
}

static class Safety {
    public static void CheckPath(string path) {
        string full = System.IO.Path.GetFullPath(path);
        string root = System.IO.Path.GetPathRoot(full);
        if (full.TrimEnd('\\') == root.TrimEnd('\\')) throw new IOException("Корень диска запрещён.");
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\');
        if (full.Equals(windows, StringComparison.OrdinalIgnoreCase) || full.StartsWith(windows + "\\", StringComparison.OrdinalIgnoreCase))
            throw new IOException("Удаление из папки Windows запрещено.");
        foreach (string p in new[] { Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) })
            if (!String.IsNullOrEmpty(p) && full.TrimEnd('\\').Equals(p.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                throw new IOException("Удаление системной или пользовательской корневой папки запрещено.");
        string current = full;
        while (!String.IsNullOrEmpty(current)) {
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0) throw new IOException("Ссылки, junction и облачные placeholders пропускаются.");
            current = System.IO.Path.GetDirectoryName(current);
        }
    }
    public static void Validate(Entry entry) {
        CheckPath(entry.Path);
        if (entry.Directory != System.IO.Directory.Exists(entry.Path) || File.GetLastWriteTimeUtc(entry.Path).Ticks != entry.Modified ||
            (!entry.Directory && new FileInfo(entry.Path).Length != entry.Length))
            throw new IOException("Объект изменился после поиска. Выполните поиск заново.");
        if (entry.Directory) {
            var pending = new Stack<string>(); pending.Push(entry.Path);
            while (pending.Count > 0) foreach (string child in System.IO.Directory.EnumerateFileSystemEntries(pending.Pop())) {
                var attrs = File.GetAttributes(child);
                if ((attrs & FileAttributes.ReparsePoint) != 0) throw new IOException("В папке обнаружена ссылка или облачный placeholder. Удаление отменено.");
                if ((attrs & FileAttributes.Directory) != 0) pending.Push(child);
            }
        }
    }
}

class Scanner {
    public long Visited, Skipped;
    public string Current = "";
    public void Scan(IEnumerable<string> roots, Action<Entry> found, Action<string> error, CancellationToken token) {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var pending = new Stack<string>(roots);
        while (pending.Count > 0) {
            token.ThrowIfCancellationRequested();
            string dir = pending.Pop(); Current = dir;
            try {
                if (!seen.Add(System.IO.Path.GetFullPath(dir))) continue;
                if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0) { Skipped++; continue; }
                string rootPlugin = Detect.Plugin(dir, true);
                if (rootPlugin != null) { found(Entry.FileEntry(dir, "Плагины", rootPlugin, "Папка-пакет " + System.IO.Path.GetExtension(dir))); continue; }
                int audioFiles = 0; bool libraryMarker = false;
                foreach (string path in System.IO.Directory.EnumerateFileSystemEntries(dir)) {
                    token.ThrowIfCancellationRequested(); Interlocked.Increment(ref Visited);
                    try {
                        var attr = File.GetAttributes(path);
                        if ((attr & FileAttributes.ReparsePoint) != 0) { Skipped++; continue; }
                        bool folder = (attr & FileAttributes.Directory) != 0;
                        string name = System.IO.Path.GetFileName(path);
                        if (name.Equals("$Recycle.Bin", StringComparison.OrdinalIgnoreCase) || name.Equals("System Volume Information", StringComparison.OrdinalIgnoreCase)) continue;
                        string plugin = Detect.Plugin(path, folder);
                        if (plugin != null) {
                            found(Entry.FileEntry(path, "Плагины", plugin, plugin == "VST2" ? "PE export: VSTPluginMain" : "Расширение " + System.IO.Path.GetExtension(path)));
                            if (folder) continue;
                        }
                        if (folder) pending.Push(path);
                        else {
                            string ext = System.IO.Path.GetExtension(path).ToLowerInvariant();
                            if (ext == ".nicnt") libraryMarker = true;
                            else if (Detect.LibraryExtensions.Contains(ext))
                                found(Entry.FileEntry(path, "Библиотеки", "Файл библиотеки", "Формат " + ext + "; проверьте содержимое папки"));
                            if (new[] { ".wav", ".aif", ".aiff", ".flac", ".rx2" }.Contains(ext)) audioFiles++;
                        }
                    } catch (IOException ex) { Skipped++; error(path + ": " + ex.Message); }
                      catch (UnauthorizedAccessException ex) { Skipped++; error(path + ": " + ex.Message); }
                }
                if (libraryMarker || (audioFiles >= 8 && Regex.IsMatch(System.IO.Path.GetFileName(dir), @"(?i)(sample|loop|sound|drum|percussion|сэмпл|семпл|луп)"))) {
                    Safety.CheckPath(dir);
                    found(Entry.FileEntry(dir, "Библиотеки", "Папка-кандидат", libraryMarker ? "Маркер Kontakt .nicnt; проверить ВСЁ содержимое" : "Имя папки и 8+ аудиофайлов; может содержать ваши записи"));
                }
            } catch (IOException ex) { Skipped++; error(dir + ": " + ex.Message); }
              catch (UnauthorizedAccessException ex) { Skipped++; error(dir + ": " + ex.Message); }
        }
    }
}

// Windows Shell COM ABI. Unused methods retain their vtable slots.
[ComImport, Guid("947AAB5F-0A5C-4C13-B4D6-4BF7836FC9F8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IFileOperation {
    void Advise(IntPtr sink, out uint cookie); void Unadvise(uint cookie);
    void SetOperationFlags(uint flags); void SetProgressMessage([MarshalAs(UnmanagedType.LPWStr)] string msg);
    void SetProgressDialog(IntPtr dialog); void SetProperties(IntPtr props); void SetOwnerWindow(uint owner);
    void ApplyPropertiesToItem(IntPtr item); void ApplyPropertiesToItems(IntPtr items);
    void RenameItem(IntPtr item, [MarshalAs(UnmanagedType.LPWStr)] string name, IntPtr sink); void RenameItems(IntPtr items, [MarshalAs(UnmanagedType.LPWStr)] string name);
    void MoveItem(IntPtr item, IntPtr destination, [MarshalAs(UnmanagedType.LPWStr)] string name, IntPtr sink); void MoveItems(IntPtr items, IntPtr destination);
    void CopyItem(IntPtr item, IntPtr destination, [MarshalAs(UnmanagedType.LPWStr)] string name, IntPtr sink); void CopyItems(IntPtr items, IntPtr destination);
    void DeleteItem(IntPtr item, IntPtr sink); void DeleteItems(IntPtr items);
    void NewItem(IntPtr destination, uint attr, [MarshalAs(UnmanagedType.LPWStr)] string name, [MarshalAs(UnmanagedType.LPWStr)] string template, IntPtr sink);
    [PreserveSig] int PerformOperations(); void GetAnyOperationsAborted([MarshalAs(UnmanagedType.Bool)] out bool aborted);
}
static class Recycle {
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = false)]
    static extern void SHCreateItemFromParsingName(string path, IntPtr bind, ref Guid iid, out IntPtr item);
    public static void Send(Entry entry, IntPtr window) {
        Safety.Validate(entry);
        IFileOperation op = null; IntPtr item = IntPtr.Zero;
        try {
            op = (IFileOperation)Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("3AD05575-8857-4850-9277-11B85BDB8E09")));
            // RECYCLEONDELETE + EARLYFAILURE + NOERRORUI + SILENT + NOCONFIRMATION + ALLOWUNDO.
            op.SetOperationFlags(0x00080000 | 0x00100000 | 0x400 | 0x4 | 0x10 | 0x40);
            op.SetOwnerWindow(unchecked((uint)window.ToInt64()));
            Guid iid = new Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE");
            SHCreateItemFromParsingName(entry.Path, IntPtr.Zero, ref iid, out item);
            op.DeleteItem(item, IntPtr.Zero);
            int hr = op.PerformOperations(); bool aborted; op.GetAnyOperationsAborted(out aborted);
            Marshal.ThrowExceptionForHR(hr);
            if (aborted || File.Exists(entry.Path) || System.IO.Directory.Exists(entry.Path))
                throw new IOException("Windows не переместила объект в Корзину. Возможно, нет прав или файл занят.");
        } finally { if (item != IntPtr.Zero) Marshal.Release(item); if (op != null) Marshal.FinalReleaseComObject(op); }
    }
}

class MainForm : Form {
    readonly TabControl tabs = new TabControl { Dock = DockStyle.Fill };
    readonly Dictionary<string, ListView> views = new Dictionary<string, ListView>();
    readonly Dictionary<string, Label> emptyMessages = new Dictionary<string, Label>();
    readonly Label resultSummary = new Label { Dock = DockStyle.Top, Height = 44, Padding = new Padding(8, 2, 8, 2) };
    readonly List<Entry> entries = new List<Entry>();
    readonly ConcurrentQueue<Entry> incoming = new ConcurrentQueue<Entry>();
    readonly ConcurrentQueue<string> errors = new ConcurrentQueue<string>();
    readonly TextBox filter = new TextBox { Width = 190 };
    readonly CheckBox allApps = new CheckBox { Text = "Все программы", AutoSize = true };
    readonly Label status = new Label { Dock = DockStyle.Bottom, Height = 42, Padding = new Padding(8) };
    readonly Button scan = new Button { Text = "Все диски", AutoSize = true };
    readonly Button chooseDrives = new Button { Text = "Выбрать диски…", AutoSize = true };
    readonly Button folder = new Button { Text = "Выбрать папку…", AutoSize = true };
    readonly Button stop = new Button { Text = "Стоп", Enabled = false, AutoSize = true };
    readonly Button remove = new Button { Text = "В Корзину…", AutoSize = true };
    readonly Button uninstall = new Button { Text = "Деинсталлятор…", AutoSize = true };
    readonly Button library = new Button { Text = "Добавить папку библиотеки…", AutoSize = true };
    readonly Button registryScan = new Button { Text = "Проверить реестр", AutoSize = true };
    readonly Button registryRemove = new Button { Text = "Очистить выбранные записи…", AutoSize = true };
    readonly TimerHolder timer = new TimerHolder();
    CancellationTokenSource cancellation;
    Scanner scanner;
    Task work;
    bool busy;
    bool scanning;
    bool hasSearch;
    string lastLog;
    string[] selectedDrives;
    public MainForm() {
        Text = "Music Cleaner 1.3 — плагины, библиотеки, программы, реестр"; Width = 1400; Height = 730; MinimumSize = new Size(950, 500);
        Font = new Font("Segoe UI", 9); StartPosition = FormStartPosition.CenterScreen;
        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6), WrapContents = true };
        var selectAll = new Button { Text = "Выбрать видимые", AutoSize = true };
        var clearChecks = new Button { Text = "Снять выбор", AutoSize = true };
        top.Controls.AddRange(new Control[] { chooseDrives, scan, folder, registryScan, stop, new Label { Text = "Фильтр:", AutoSize = true, Padding = new Padding(0, 6, 0, 0) }, filter, allApps, selectAll, clearChecks });
        var bottom = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, Padding = new Padding(6) };
        var open = new Button { Text = "Показать папку", AutoSize = true };
        var export = new Button { Text = "Сохранить отчёт…", AutoSize = true };
        var settings = new Button { Text = "Приложения Windows", AutoSize = true };
        bottom.Controls.AddRange(new Control[] { remove, uninstall, registryRemove, library, open, export, settings });
        foreach (string category in new[] { "Плагины", "Библиотеки", "Программы", "Реестр" }) {
            var view = new ListView { Dock = DockStyle.Fill, View = View.Details, CheckBoxes = true, FullRowSelect = true, GridLines = true, HideSelection = false };
            view.Columns.Add("Название", 230); view.Columns.Add("Тип", 115); view.Columns.Add("Путь", 450); view.Columns.Add("Основание / издатель", 320);
            var empty = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleCenter, BackColor = SystemColors.Window };
            var page = new TabPage(category) { Tag = category }; page.Controls.Add(view); page.Controls.Add(empty);
            tabs.TabPages.Add(page); views[category] = view; emptyMessages[category] = empty;
        }
        var note = new Label { Dock = DockStyle.Top, Height = 48, Padding = new Padding(8), Text = "Ничего не выбрано автоматически. Закройте DAW перед удалением.\nБиблиотеки: файл инструмента может ссылаться на отдельную папку сэмплов. Проверьте её и добавьте вручную." };
        Controls.Add(tabs); Controls.Add(resultSummary); Controls.Add(note); Controls.Add(top); Controls.Add(bottom); Controls.Add(status);
        scan.Click += delegate { StartScan(DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed).Select(d => d.RootDirectory.FullName).ToArray()); };
        chooseDrives.Click += delegate {
            using (var dialog = new DriveSelectionForm(selectedDrives)) {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                selectedDrives = dialog.SelectedRoots;
                StartScan(selectedDrives);
            }
        };
        folder.Click += delegate { using (var d = new FolderBrowserDialog { Description = "Где искать плагины и библиотеки?" }) if (d.ShowDialog() == DialogResult.OK) StartScan(new[] { d.SelectedPath }); };
        stop.Click += delegate { if (cancellation != null) cancellation.Cancel(); };
        registryScan.Click += delegate { tabs.SelectedIndex = 3; StartScan(new string[0], true); };
        registryRemove.Click += delegate { CleanRegistry(); };
        filter.TextChanged += delegate { RefreshViews(); }; allApps.CheckedChanged += delegate { RefreshViews(); };
        selectAll.Click += delegate { foreach (ListViewItem row in CurrentView().Items) row.Checked = true; };
        clearChecks.Click += delegate { foreach (ListViewItem row in CurrentView().Items) row.Checked = false; };
        tabs.SelectedIndexChanged += delegate { UpdateButtons(); UpdateResults(); };
        remove.Click += delegate { RemoveChecked(); }; uninstall.Click += delegate { Uninstall(); };
        library.Click += delegate { AddLibrary(); };
        open.Click += delegate { var v = CurrentView(); if (v.SelectedItems.Count > 0) { var e = (Entry)v.SelectedItems[0].Tag; if (!String.IsNullOrEmpty(e.Path) && (File.Exists(e.Path) || System.IO.Directory.Exists(e.Path))) Launch("explorer.exe", "/select,\"" + e.Path + "\""); } };
        export.Click += delegate { Export(); }; settings.Click += delegate { Launch("ms-settings:appsfeatures", ""); };
        timer.Value.Interval = 250; timer.Value.Tick += delegate { Drain(); }; timer.Value.Start();
        FormClosing += delegate(object sender, FormClosingEventArgs e) { if (busy) { if (cancellation != null) cancellation.Cancel(); e.Cancel = true; status.Text = "Останавливаем поиск. После остановки закройте окно."; } };
        status.Text = "Готово. Выберите диски для поиска или нажмите «Все диски». Поиск ничего не удаляет.";
        UpdateButtons();
        UpdateResults();
    }
    class TimerHolder { public System.Windows.Forms.Timer Value = new System.Windows.Forms.Timer(); }
    public void VerifyRegistryUi() {
        tabs.SelectedIndex = 3; Application.DoEvents();
        if (!registryRemove.Visible || remove.Visible || uninstall.Visible) throw new Exception("Неверные кнопки на вкладке реестра.");
    }
    public void VerifyResultDisplay() {
        hasSearch = true;
        for (int i = 0; i < 88; i++) entries.Add(new Entry { Category = "Программы", Name = "Unrelated Test App " + i, Path = "", Evidence = "Test", Kind = "Деинсталлятор" });
        RefreshViews();
        if (views["Плагины"].Items.Count != 0 || views["Программы"].Items.Count != 0 || !resultSummary.Text.Contains("Программы: 0") || !emptyMessages["Программы"].Text.Contains("88"))
            throw new Exception("Скрытые программы ошибочно учтены как найденные плагины.");
        allApps.Checked = true;
        if (views["Программы"].Items.Count != 88) throw new Exception("Все программы не отображаются.");
        entries.Add(new Entry { Category = "Плагины", Name = "Fixture Synth", Path = @"C:\fixture.vst3", Kind = "VST3", Evidence = "Test" });
        RefreshViews(); filter.Text = "no-match-for-fixture";
        if (tabs.TabPages[0].Text != "Плагины (0/1)" || !emptyMessages["Плагины"].Text.Contains("фильтром")) throw new Exception("Нет пояснения текстового фильтра.");
        filter.Clear();
        if (views["Плагины"].Items.Count != 1 || tabs.TabPages[0].Text != "Плагины (1)") throw new Exception("Счётчик плагинов не обновился.");
        entries.Clear(); allApps.Checked = false; hasSearch = false; RefreshViews();
    }
    string Category() { return tabs.SelectedTab == null ? "Плагины" : (string)tabs.SelectedTab.Tag; }
    ListView CurrentView() { return views[Category()]; }
    void UpdateButtons() {
        remove.Visible = Category() == "Плагины" || Category() == "Библиотеки";
        uninstall.Visible = Category() == "Программы"; registryRemove.Visible = Category() == "Реестр";
        remove.Enabled = uninstall.Enabled = registryRemove.Enabled = library.Enabled = !busy;
    }
    void SetBusy(bool value) { busy = value; scan.Enabled = chooseDrives.Enabled = folder.Enabled = registryScan.Enabled = !value; stop.Enabled = value; UpdateButtons(); }
    void StartScan(string[] roots, bool registryOnly = false) {
        errors.Enqueue("ПОИСК " + DateTime.Now.ToString("s") + ": " + (registryOnly ? "только программы и реестр" : String.Join(", ", roots)));
        if (registryOnly) entries.RemoveAll(e => e.Category == "Программы" || e.Category == "Реестр"); else entries.Clear();
        RefreshViews();
        scanner = new Scanner(); cancellation = new CancellationTokenSource(); scanning = true; SetBusy(true);
        hasSearch = true; UpdateResults();
        work = Task.Run(delegate {
            try {
                foreach (var app in Detect.Programs(s => errors.Enqueue(s))) incoming.Enqueue(app);
                RegistryCleaner.Scan(e => incoming.Enqueue(e), s => errors.Enqueue(s), cancellation.Token);
                scanner.Scan(roots, e => incoming.Enqueue(e), s => errors.Enqueue(s), cancellation.Token);
            } catch (OperationCanceledException) {} catch (Exception ex) { errors.Enqueue("Ошибка поиска: " + ex.Message); }
        });
    }
    bool VisibleEntry(Entry e) {
        if (e.Category == "Программы" && !allApps.Checked && !Detect.MusicProgram(e.Name + " " + e.Evidence)) return false;
        string q = filter.Text.Trim(); return q.Length == 0 || (e.Name + " " + e.Path + " " + e.Evidence).IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0;
    }
    void UpdateResults() {
        if (views.Count != 4) return;
        var counts = new Dictionary<string, int>();
        foreach (TabPage page in tabs.TabPages) {
            string category = (string)page.Tag;
            int raw = entries.Count(e => e.Category == category);
            int eligible = entries.Count(e => e.Category == category && (category != "Программы" || allApps.Checked || Detect.MusicProgram(e.Name + " " + e.Evidence)));
            int shown = views[category].Items.Count;
            counts[category] = eligible;
            page.Text = category + " (" + shown + (shown == eligible ? "" : "/" + eligible) + ")";
            string text;
            if (shown > 0) text = "";
            else if (!hasSearch && raw == 0) text = "Нажмите «Выбрать диски…» или «Все диски», чтобы начать поиск.";
            else if (eligible > 0) text = "Результаты скрыты текстовым фильтром. Очистите поле «Фильтр».";
            else if (category == "Программы" && raw > 0 && !allApps.Checked)
                text = "Зарегистрировано программ: " + raw + ". Музыкальный фильтр не нашёл совпадений.\nВключите «Все программы», чтобы просмотреть полный список.";
            else text = scanning ? "Поиск ещё идёт. В этой вкладке пока нет результатов." : "В категории «" + category + "» ничего не найдено.\nРезультаты других категорий находятся в соседних вкладках.";
            emptyMessages[category].Text = text;
            emptyMessages[category].Visible = shown == 0;
            views[category].Visible = shown > 0;
        }
        int registered = entries.Count(e => e.Category == "Программы");
        resultSummary.Text = String.Join("   |   ", counts.Select(p => p.Key + ": " + p.Value)) +
            "\nТекущая вкладка: показано " + views[Category()].Items.Count + " из " + counts[Category()] +
            ". Зарегистрировано программ всего: " + registered + (allApps.Checked ? "." : " (в списке — только музыкальные совпадения).");
    }
    void AddRow(Entry e) { if (!VisibleEntry(e)) return; var row = new ListViewItem(new[] { e.Name, e.Kind, e.Path, e.Evidence }) { Tag = e }; views[e.Category].Items.Add(row); }
    void RefreshViews() {
        var checkedEntries = new HashSet<Entry>();
        foreach (var v in views.Values) foreach (ListViewItem row in v.CheckedItems) checkedEntries.Add((Entry)row.Tag);
        foreach (var v in views.Values) { v.BeginUpdate(); v.Items.Clear(); }
        foreach (var e in entries) AddRow(e);
        foreach (var v in views.Values) { foreach (ListViewItem row in v.Items) row.Checked = checkedEntries.Contains((Entry)row.Tag); v.EndUpdate(); }
        UpdateResults();
    }
    void Drain() {
        Entry entry; int batch = 0; bool changed = false;
        foreach (var v in views.Values) v.BeginUpdate();
        while (batch++ < 250 && incoming.TryDequeue(out entry)) { entries.Add(entry); AddRow(entry); changed = true; }
        foreach (var v in views.Values) v.EndUpdate();
        if (changed) UpdateResults();
        if (!scanning) return;
        status.Text = String.Format("Проверено объектов: {0:N0} | Пропущено: {1:N0}\n{2}", Interlocked.Read(ref scanner.Visited), Interlocked.Read(ref scanner.Skipped), scanner.Current);
        if (work.IsCompleted && incoming.IsEmpty) {
            scanning = false; SetBusy(false);
            status.Text = String.Format("{0}. Пропущено: {1}. Недоступные папки и ссылки не проверены. Результаты — по категориям выше.", cancellation.IsCancellationRequested ? "Поиск остановлен; результаты неполные" : "Поиск завершён", scanner.Skipped);
            UpdateResults();
        }
    }
    void AddLibrary() {
        using (var d = new FolderBrowserDialog { Description = "Выберите именно папку библиотеки, не папку проектов. Она попадёт в список без отметки на удаление." }) {
            if (d.ShowDialog() != DialogResult.OK) return;
            try {
                Safety.CheckPath(d.SelectedPath);
                if (entries.Any(e => e.Path.Equals(d.SelectedPath, StringComparison.OrdinalIgnoreCase) && e.Directory)) return;
                var entry = Entry.FileEntry(d.SelectedPath, "Библиотеки", "Папка целиком", "Добавлена вручную; включает ВСЁ содержимое");
                entries.Add(entry); filter.Clear(); tabs.SelectedIndex = 1; RefreshViews();
            } catch (Exception ex) { MessageBox.Show(this, ex.Message, "Папка не добавлена"); }
        }
    }
    bool Confirm(string title, string text) {
        using (var dialog = new Form { Text = title, Width = 820, Height = 520, StartPosition = FormStartPosition.CenterParent, MinimizeBox = false, MaximizeBox = false }) {
            var preview = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = false, Dock = DockStyle.Fill, Text = text };
            var panel = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 45, FlowDirection = FlowDirection.RightToLeft };
            var cancel = new Button { Text = "Отмена", DialogResult = DialogResult.Cancel, AutoSize = true };
            var accept = new Button { Text = "Подтвердить", DialogResult = DialogResult.OK, AutoSize = true };
            panel.Controls.Add(cancel); panel.Controls.Add(accept); dialog.Controls.Add(preview); dialog.Controls.Add(panel);
            dialog.CancelButton = cancel; dialog.AcceptButton = cancel;
            return dialog.ShowDialog(this) == DialogResult.OK;
        }
    }
    void RemoveChecked() {
        var selected = CurrentView().CheckedItems.Cast<ListViewItem>().Select(r => (Entry)r.Tag).Where(e => e.Category == "Плагины" || e.Category == "Библиотеки").ToList();
        if (selected.Count == 0) { MessageBox.Show(this, "Поставьте галочки у нужных файлов или папок."); return; }
        selected = selected.Where(e => !selected.Any(p => p != e && p.Directory && e.Path.StartsWith(p.Path.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))).ToList();
        string preview = "Будут перемещены в Корзину выбранные объекты.\r\nПапки перемещаются СО ВСЕМ содержимым. Закройте музыкальные программы.\r\nВосстановление — через Корзину Windows.\r\n\r\n" + String.Join("\r\n", selected.Select(e => (e.Directory ? "[ПАПКА ЦЕЛИКОМ] " : "[ФАЙЛ] ") + e.Path));
        if (!Confirm("Проверьте список удаления", preview)) return;
        SetBusy(true); UseWaitCursor = true; int ok = 0; var failures = new List<string>();
        try {
            foreach (var e in selected) {
                try {
                    Recycle.Send(e, Handle); ok++; errors.Enqueue("КОРЗИНА: " + e.Path);
                    entries.RemoveAll(x => x == e || (e.Directory && x.Path.StartsWith(e.Path.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase)));
                } catch (Exception ex) { failures.Add(e.Path + ": " + ex.Message); errors.Enqueue("НЕ УДАЛЕНО: " + e.Path + ": " + ex.Message); }
            }
        } finally { UseWaitCursor = false; SetBusy(false); RefreshViews(); }
        status.Text = "В Корзину: " + ok + ". Ошибок: " + failures.Count + ". Сохраните отчёт для журнала операций.";
        if (failures.Count > 0) MessageBox.Show(this, String.Join("\r\n", failures.Take(8)) + "\r\n\r\nПри отказе в доступе можно запустить утилиту от администратора и повторить поиск.", "Часть объектов не перемещена");
    }
    void Uninstall() {
        var checkedRows = views["Программы"].CheckedItems;
        if (checkedRows.Count != 1) { MessageBox.Show(this, "Выберите галочкой одну программу. Деинсталляторы запускаются по одному."); return; }
        var e = (Entry)checkedRows[0].Tag;
        try {
            string exe, args; Detect.SplitCommand(e.Command, out exe, out args);
            if (!Confirm("Штатный деинсталлятор", e.Name + "\r\nИздатель: " + e.Evidence + "\r\n\r\nБудет запущена зарегистрированная команда:\r\n" + exe + "\r\n" + args + "\r\n\r\nСледуйте указаниям деинсталлятора. Он может удалить данные без Корзины.\r\nПосле завершения повторите поиск оставшихся файлов.")) return;
            Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = true });
            errors.Enqueue("ЗАПУЩЕН ДЕИНСТАЛЛЯТОР (результат не проверен): " + e.Name + " | " + e.Command);
            status.Text = "Запущен деинсталлятор: " + e.Name + ". Завершите его работу, затем повторите поиск.";
        } catch (Exception ex) { MessageBox.Show(this, ex.Message, "Деинсталлятор не запущен"); }
    }
    void CleanRegistry() {
        var selected = views["Реестр"].CheckedItems.Cast<ListViewItem>().Select(row => (Entry)row.Tag).ToList();
        if (selected.Count == 0) { MessageBox.Show(this, "Поставьте галочки у записей реестра, которые нужно удалить."); return; }
        string destination;
        using (var d = new FolderBrowserDialog { Description = "Где сохранить обязательные резервные копии .reg? Выберите постоянную папку, не удаляемую библиотеку." }) {
            if (d.ShowDialog() != DialogResult.OK) return; destination = d.SelectedPath;
        }
        string preview = "Будут удалены только перечисленные записи реестра.\r\nПрограммы и их файлы эта операция не удаляет.\r\nДля каждого объекта сначала сохраняется и проверяется копия .reg.\r\nПапка копий: " + destination + "\r\n\r\nВосстановление: импорт соответствующего .reg в редакторе реестра Windows.\r\nПосле импорта может потребоваться перезапуск программы.\r\n\r\n" + String.Join("\r\n\r\n", selected.Select(e => e.Name + "\r\n" + e.Path + "\r\n" + e.Evidence));
        if (!Confirm("Очистка реестра с резервной копией", preview)) return;
        SetBusy(true); UseWaitCursor = true; int ok = 0; var failures = new List<string>();
        try {
            foreach (var e in selected) try {
                string backup = RegistryCleaner.BackupAndRemove(e.Registry, destination);
                entries.Remove(e); ok++; errors.Enqueue("РЕЕСТР УДАЛЕНО: " + e.Path + " | Копия: " + backup);
            } catch (Exception ex) { failures.Add(e.Path + ": " + ex.Message); errors.Enqueue("РЕЕСТР НЕ УДАЛЕНО: " + e.Path + ": " + ex.Message); }
        } finally { UseWaitCursor = false; SetBusy(false); RefreshViews(); }
        status.Text = "Реестр: удалено " + ok + ", ошибок " + failures.Count + ". Копии: " + destination;
        if (failures.Count > 0) MessageBox.Show(this, String.Join("\r\n", failures.Take(6)) + "\r\nПри отказе в доступе: запуск от администратора и повторная проверка.", "Часть записей не удалена");
    }
    void Launch(string exe, string args) { try { Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = true }); } catch (Exception ex) { MessageBox.Show(this, ex.Message); } }
    void Export() {
        using (var d = new SaveFileDialog { Filter = "CSV (*.csv)|*.csv", FileName = "MusicCleaner-report.csv" }) {
            if (d.ShowDialog() != DialogResult.OK) return;
            try {
                Func<string, string> csv = s => { s = s ?? ""; if (s.Length > 0 && "=+-@\t\r".IndexOf(s[0]) >= 0) s = "'" + s; return "\"" + s.Replace("\"", "\"\"") + "\""; };
                File.WriteAllLines(d.FileName, new[] { "Категория,Название,Тип,Путь,Основание" }.Concat(entries.Select(e => String.Join(",", new[] { e.Category, e.Name, e.Kind, e.Path, e.Evidence }.Select(csv)))), new UTF8Encoding(true));
                lastLog = d.FileName + ".log.txt";
                File.WriteAllLines(lastLog, new[] { DateTime.Now.ToString("s"), status.Text }.Concat(errors.ToArray()), new UTF8Encoding(true));
                status.Text = "Сохранены отчёт и журнал: " + d.FileName;
            } catch (Exception ex) { MessageBox.Show(this, ex.Message, "Не удалось сохранить отчёт"); }
        }
    }
}

static class Program {
    [STAThread] static void Main(string[] args) {
        if (args.Contains("--self-test-registry")) { Environment.Exit(RegistryTests.Run()); return; }
        if (args.Contains("--self-test") || args.Contains("--self-test-recycle")) { Environment.Exit(SelfTests.Run(args.Contains("--self-test-recycle"))); return; }
        try {
            Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
            if (args.Contains("--ui-smoke")) {
                using (var form = new MainForm()) {
                    form.Show(); Application.DoEvents();
                    form.VerifyResultDisplay();
                    form.VerifyRegistryUi();
                    using (var bitmap = new Bitmap(form.Width, form.Height)) {
                        form.DrawToBitmap(bitmap, new Rectangle(0, 0, form.Width, form.Height));
                        bitmap.Save(System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ui-smoke.png"));
                    }
                    using (var drivesDialog = new DriveSelectionForm(null)) {
                        drivesDialog.Show(form); Application.DoEvents();
                        using (var bitmap = new Bitmap(drivesDialog.Width, drivesDialog.Height)) {
                            drivesDialog.DrawToBitmap(bitmap, new Rectangle(0, 0, drivesDialog.Width, drivesDialog.Height));
                            bitmap.Save(System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ui-drives.png"));
                        }
                        drivesDialog.Close();
                    }
                    form.Close();
                }
            } else Application.Run(new MainForm());
        } catch (Exception ex) {
            File.WriteAllText(System.IO.Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "startup-error.txt"), ex.ToString());
            if (!args.Contains("--ui-smoke")) MessageBox.Show("Не удалось запустить Music Cleaner.\r\n" + ex.Message + "\r\nПодробности: startup-error.txt рядом с EXE.", "Music Cleaner");
            Environment.ExitCode = 1;
        }
    }
}
}
