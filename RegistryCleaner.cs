using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Threading;
using Microsoft.Win32;

namespace MusicCleaner {
class RegistryTarget {
    public RegistryHive Hive;
    public RegistryView View;
    public string Key, ValueName, Snapshot;
    public string DisplayPath {
        get { return (Hive == RegistryHive.LocalMachine ? "HKEY_LOCAL_MACHINE" : "HKEY_CURRENT_USER") + "\\" + Key + " [" + (View == RegistryView.Registry32 ? "32" : "64") + "]" + (ValueName == null ? "" : " → " + ValueName); }
    }
    public string ExportPath {
        get {
            string key = Key;
            if (Environment.Is64BitOperatingSystem && Hive == RegistryHive.LocalMachine && View == RegistryView.Registry32)
                key = "SOFTWARE\\Wow6432Node\\" + Key.Substring("SOFTWARE\\".Length);
            return (Hive == RegistryHive.LocalMachine ? "HKEY_LOCAL_MACHINE" : "HKEY_CURRENT_USER") + "\\" + key;
        }
    }
}
static class RegistryCleaner {
    public const string UninstallRoot = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    public const string Header = "Windows Registry Editor Version 5.00\r\n\r\n";
    public static bool MissingLocalPath(string raw) {
        if (String.IsNullOrWhiteSpace(raw)) return false;
        try {
            string p = Environment.ExpandEnvironmentVariables(raw.Trim().Trim('"'));
            if (p.IndexOf('%') >= 0 || !System.Text.RegularExpressions.Regex.IsMatch(p, @"^[A-Za-z]:\\") || p.IndexOfAny(new[] { ';', '*', '?' }) >= 0) return false;
            p = Path.GetFullPath(p);
            var drive = new DriveInfo(Path.GetPathRoot(p));
            if (drive.DriveType != DriveType.Fixed || !drive.IsReady) return false;
            try { File.GetAttributes(p); return false; }
            catch (FileNotFoundException) { return true; }
            catch (DirectoryNotFoundException) { return true; }
        } catch { return false; }
    }
    public static bool Orphan(RegistryKey key) {
        string name = key.GetValue("DisplayName") as string ?? "";
        string publisher = key.GetValue("Publisher") as string ?? "";
        if (!Detect.MusicProgram(name + " " + publisher)) return false;
        if (Convert.ToString(key.GetValue("WindowsInstaller")) == "1" || Convert.ToString(key.GetValue("SystemComponent")) == "1" || key.GetValue("ParentKeyName") != null) return false;
        if (!MissingLocalPath(key.GetValue("InstallLocation", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string)) return false;
        string cmd = key.GetValue("UninstallString", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string ?? "";
        string exe, args;
        if (!Detect.TrySplitCommand(cmd, out exe, out args)) return false;
        if (Path.GetFileName(exe).Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase)) return false;
        return MissingLocalPath(exe);
    }
    public static void CheckAllowed(RegistryTarget target) {
        if (target.Hive != RegistryHive.CurrentUser && target.Hive != RegistryHive.LocalMachine) throw new IOException("Эта ветка реестра запрещена.");
        if (target.View != RegistryView.Registry32 && target.View != RegistryView.Registry64) throw new IOException("Не указана разрядность реестра.");
        string prefix = UninstallRoot + "\\";
        bool uninstall = target.ValueName == null && target.Key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) && target.Key.Length > prefix.Length && target.Key.Substring(prefix.Length).IndexOf('\\') < 0;
        bool vst = target.Key.Equals(@"SOFTWARE\VST", StringComparison.OrdinalIgnoreCase) && new[] { "VSTPluginsPath", "VSTPluginsPath32", "VSTPluginsPath64" }.Contains(target.ValueName, StringComparer.OrdinalIgnoreCase);
        if (!uninstall && !vst) throw new IOException("Разрешены только устаревшие записи Uninstall и отдельные пути VST.");
    }
    static void CheckName(string name) { if (name.Any(c => c < 32) || name.IndexOf(']') >= 0) throw new IOException("Имя записи не поддерживается для безопасного экспорта."); }
    public static string ValueLine(string name, RegistryValueKind kind, object value) {
        CheckName(name);
        string label = name.Length == 0 ? "@" : "\"" + name.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
        byte[] bytes; string type;
        switch (kind) {
            case RegistryValueKind.String: type = "hex(1):"; bytes = Encoding.Unicode.GetBytes((string)value + "\0"); break;
            case RegistryValueKind.ExpandString: type = "hex(2):"; bytes = Encoding.Unicode.GetBytes((string)value + "\0"); break;
            case RegistryValueKind.MultiString: type = "hex(7):"; bytes = Encoding.Unicode.GetBytes(String.Join("\0", (string[])value) + "\0\0"); break;
            case RegistryValueKind.DWord: return label + "=dword:" + unchecked((uint)(int)value).ToString("x8") + "\r\n";
            case RegistryValueKind.QWord: type = "hex(b):"; bytes = BitConverter.GetBytes((long)value); break;
            case RegistryValueKind.Binary: type = "hex:"; bytes = (byte[])value; break;
            case RegistryValueKind.None: type = "hex(0):"; bytes = (byte[])value; break;
            default: throw new IOException("Тип значения не поддерживается; запись не будет удалена.");
        }
        var text = new StringBuilder(label + "=" + type);
        for (int i = 0; i < bytes.Length; i++) {
            if (i > 0) { text.Append(','); if (i % 24 == 0) text.Append("\\\r\n  "); }
            text.Append(bytes[i].ToString("x2"));
        }
        return text + "\r\n";
    }
    static void ExportTree(RegistryKey key, string path, StringBuilder text, int depth, ref int count) {
        if (depth > 24 || ++count > 2048 || text.Length > 4 * 1024 * 1024) throw new IOException("Слишком большая запись; используйте штатный деинсталлятор.");
        CheckName(path); text.Append("[" + path + "]\r\n");
        foreach (string name in key.GetValueNames().OrderBy(s => s, StringComparer.Ordinal)) {
            object value = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (value == null) throw new IOException("Запись изменилась во время чтения.");
            text.Append(ValueLine(name, key.GetValueKind(name), value));
        }
        text.Append("\r\n");
        foreach (string child in key.GetSubKeyNames().OrderBy(s => s, StringComparer.Ordinal))
            using (var sub = key.OpenSubKey(child)) { if (sub == null) throw new IOException("Подраздел исчез."); ExportTree(sub, path + "\\" + child, text, depth + 1, ref count); }
    }
    public static string Snapshot(RegistryKey key, RegistryTarget target) {
        CheckAllowed(target);
        if (target.ValueName != null) {
            object value = key.GetValue(target.ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (value == null) throw new IOException("Параметр исчез.");
            return "[" + target.ExportPath + "]\r\n" + ValueLine(target.ValueName, key.GetValueKind(target.ValueName), value) + "\r\n";
        }
        int count = 0; var text = new StringBuilder(); ExportTree(key, target.ExportPath, text, 0, ref count); return text.ToString();
    }
    static void Add(RegistryKey key, RegistryTarget target, string name, string evidence, Action<Entry> found) {
        target.Snapshot = Snapshot(key, target);
        found(new Entry { Category = "Реестр", Kind = target.ValueName == null ? "Раздел Uninstall" : "Параметр VST", Name = name, Path = target.DisplayPath, Evidence = evidence, Registry = target });
    }
    public static void Scan(Action<Entry> found, Action<string> error, CancellationToken token) {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 }) {
            token.ThrowIfCancellationRequested();
            if (!Environment.Is64BitOperatingSystem && view == RegistryView.Registry64) continue;
            // HKCU\Software is shared between the two views on supported Windows versions.
            if (hive == RegistryHive.CurrentUser && view == RegistryView.Registry32) continue;
            try {
                using (var root = RegistryKey.OpenBaseKey(hive, view)) {
                    using (var uninstall = root.OpenSubKey(UninstallRoot)) {
                        if (uninstall != null) foreach (string name in uninstall.GetSubKeyNames()) {
                            token.ThrowIfCancellationRequested();
                            try { using (var key = uninstall.OpenSubKey(name)) {
                                if (key == null || !Orphan(key)) continue;
                                var t = new RegistryTarget { Hive = hive, View = view, Key = UninstallRoot + "\\" + name };
                                if (seen.Add(t.ExportPath)) Add(key, t, key.GetValue("DisplayName") as string ?? name, "Кандидат: отсутствуют папка установки и EXE деинсталлятора", found);
                            }} catch (Exception ex) { error("Реестр " + name + ": " + ex.Message); }
                        }
                    }
                    using (var vst = root.OpenSubKey(@"SOFTWARE\VST")) {
                        if (vst != null) foreach (string value in new[] { "VSTPluginsPath", "VSTPluginsPath32", "VSTPluginsPath64" }) {
                            token.ThrowIfCancellationRequested();
                            try {
                                var kind = vst.GetValueNames().Contains(value, StringComparer.OrdinalIgnoreCase) ? vst.GetValueKind(value) : RegistryValueKind.Unknown;
                                if (kind != RegistryValueKind.String && kind != RegistryValueKind.ExpandString) continue;
                                string path = vst.GetValue(value, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                                if (!MissingLocalPath(path)) continue;
                                var t = new RegistryTarget { Hive = hive, View = view, Key = @"SOFTWARE\VST", ValueName = value };
                                if (seen.Add(t.ExportPath + "|" + value)) Add(vst, t, value, "Папка VST отсутствует: " + path, found);
                            } catch (Exception ex) { error("Реестр VST: " + ex.Message); }
                        }
                    }
                }
            } catch (Exception ex) { error("Реестр: " + ex.Message); }
        }
    }
    static void Revalidate(RegistryKey key, RegistryTarget target) {
        if (target.Snapshot != Snapshot(key, target)) throw new IOException("Запись изменилась после поиска. Повторите проверку реестра.");
        if (target.ValueName == null ? !Orphan(key) : !MissingLocalPath(key.GetValue(target.ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string))
            throw new IOException("Запись больше не соответствует условиям очистки.");
    }
    public static string BackupAndRemove(RegistryTarget target, string backupDirectory) {
        CheckAllowed(target);
        using (var root = RegistryKey.OpenBaseKey(target.Hive, target.View))
        using (var key = root.OpenSubKey(target.Key, target.ValueName != null)) {
            if (key == null) throw new IOException("Раздел уже отсутствует.");
            Revalidate(key, target);
            Directory.CreateDirectory(backupDirectory);
            string file = Path.Combine(backupDirectory, "MusicCleaner-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N") + ".reg");
            string content = Header + target.Snapshot;
            using (var stream = new FileStream(file, FileMode.CreateNew, FileAccess.Write, FileShare.None)) {
                byte[] preamble = Encoding.Unicode.GetPreamble(), bytes = Encoding.Unicode.GetBytes(content);
                stream.Write(preamble, 0, preamble.Length); stream.Write(bytes, 0, bytes.Length); stream.Flush(true);
            }
            if (File.ReadAllText(file, Encoding.Unicode) != content) throw new IOException("Проверка резервной копии не прошла; очистка отменена.");
            Revalidate(key, target);
            if (target.ValueName != null) key.DeleteValue(target.ValueName, true);
            else using (var parent = root.OpenSubKey(UninstallRoot, true)) {
                if (parent == null) throw new IOException("Нет доступа к Uninstall.");
                parent.DeleteSubKeyTree(target.Key.Substring(UninstallRoot.Length + 1), true);
            }
            return file;
        }
    }
}
}
