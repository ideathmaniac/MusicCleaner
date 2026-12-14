using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Diagnostics;
using Microsoft.Win32;

namespace MusicCleaner {
static class RegistryTests {
    static int checks;
    static void Check(bool value, string message) { checks++; if (!value) throw new Exception(message); }
    static void Reject(Action action, string message) { bool fail = false; try { action(); } catch { fail = true; } Check(fail, message); }
    public static int Run() {
        string id = "MusicCleaner-TEST-" + Guid.NewGuid().ToString("N");
        string path = RegistryCleaner.UninstallRoot + "\\" + id;
        string folder = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, id);
        bool owned = false;
        try {
            Directory.CreateDirectory(folder);
            var target = new RegistryTarget { Hive = RegistryHive.CurrentUser, View = RegistryView.Registry64, Key = path };
            Check(!RegistryCleaner.MissingLocalPath(@"\\server\offline\samples"), "Offline network path counted as orphan");
            Check(!RegistryCleaner.MissingLocalPath(@"Z:\not-mounted\samples"), "Missing drive counted as orphan");
            Check(!RegistryCleaner.MissingLocalPath(folder), "Existing folder counted as orphan");
            Check(!RegistryCleaner.MissingLocalPath(@"relative\folder"), "Relative path counted as orphan");
            Check(!RegistryCleaner.MissingLocalPath(@"C:\one;C:\two"), "Multiple VST paths accepted");
            Reject(() => RegistryCleaner.CheckAllowed(new RegistryTarget { Hive = RegistryHive.LocalMachine, View = RegistryView.Registry64, Key = @"SYSTEM\CurrentControlSet\Services\Audio" }), "Services deletion accepted");
            Reject(() => RegistryCleaner.CheckAllowed(new RegistryTarget { Hive = RegistryHive.CurrentUser, View = RegistryView.Registry64, Key = RegistryCleaner.UninstallRoot }), "Uninstall root deletion accepted");
            Reject(() => RegistryCleaner.CheckAllowed(new RegistryTarget { Hive = RegistryHive.CurrentUser, View = RegistryView.Registry64, Key = @"SOFTWARE\VST" }), "Entire VST key deletion accepted");
            Reject(() => RegistryCleaner.CheckAllowed(new RegistryTarget { Hive = RegistryHive.CurrentUser, View = RegistryView.Registry64, Key = @"SOFTWARE\VST", ValueName = "License" }), "License parameter deletion accepted");
            Reject(() => RegistryCleaner.ValueLine("bad\nname", RegistryValueKind.String, "test"), "Invalid value name accepted");
            using (var root = RegistryKey.OpenBaseKey(target.Hive, target.View)) {
                using (var existing = root.OpenSubKey(path)) if (existing != null) throw new Exception("Fixture already exists");
                using (var key = root.CreateSubKey(path)) {
                    owned = true;
                    key.SetValue("DisplayName", "VST MusicCleaner disposable TEST");
                    key.SetValue("InstallLocation", Path.Combine(folder, "missing-install"));
                    key.SetValue("UninstallString", "\"" + Path.Combine(folder, "missing-uninstaller.exe") + "\" /remove");
                    key.SetValue("", "default строка");
                    key.SetValue("Escaped\\\"Name", "quoted \" value\r\nрусский текст");
                    key.SetValue("Expand", @"%LOCALAPPDATA%\Музыка", RegistryValueKind.ExpandString);
                    key.SetValue("Multi", new[] { "one", "два" }, RegistryValueKind.MultiString);
                    key.SetValue("EmptyMulti", new string[0], RegistryValueKind.MultiString);
                    key.SetValue("Binary", Enumerable.Range(0, 100).Select(i => (byte)i).ToArray(), RegistryValueKind.Binary);
                    key.SetValue("DWord", unchecked((int)0xffffffff), RegistryValueKind.DWord);
                    key.SetValue("QWord", unchecked((long)0xffffffffffffffff), RegistryValueKind.QWord);
                    using (var child = key.CreateSubKey("Child")) child.SetValue("Unicode", "тест");
                    Check(RegistryCleaner.Orphan(key), "Orphan not detected");
                    key.SetValue("WindowsInstaller", 1, RegistryValueKind.DWord);
                    Check(!RegistryCleaner.Orphan(key), "MSI entry accepted"); key.DeleteValue("WindowsInstaller");
                    key.SetValue("InstallLocation", folder);
                    Check(!RegistryCleaner.Orphan(key), "Installed app accepted");
                    key.SetValue("InstallLocation", Path.Combine(folder, "missing-install"));
                    target.Snapshot = RegistryCleaner.Snapshot(key, target);
                    key.SetValue("Changed", "after scan");
                }
                Reject(() => RegistryCleaner.BackupAndRemove(target, folder), "Changed record deleted");
                using (var key = root.OpenSubKey(path, true)) { key.DeleteValue("Changed"); target.Snapshot = RegistryCleaner.Snapshot(key, target); }
                string blocker = Path.Combine(folder, "not-a-folder"); File.WriteAllText(blocker, "fixture");
                Reject(() => RegistryCleaner.BackupAndRemove(target, blocker), "Deletion without backup accepted");
                using (var key = root.OpenSubKey(path)) Check(key != null, "Entry lost after failed backup");
                string backup = RegistryCleaner.BackupAndRemove(target, folder);
                using (var key = root.OpenSubKey(path)) Check(key == null, "Orphan not removed");
                Check(File.ReadAllText(backup, Encoding.Unicode) == RegistryCleaner.Header + target.Snapshot, "Backup content mismatch");
                // Import only the .reg we just generated for our uniquely named disposable fixture.
                using (var process = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "reg.exe"), "import \"" + backup + "\" /reg:64") {
                    UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true })) {
                    string stdout = process.StandardOutput.ReadToEnd(), stderr = process.StandardError.ReadToEnd();
                    process.WaitForExit(); Check(process.ExitCode == 0, "Backup import failed: " + stdout + stderr);
                }
                using (var key = root.OpenSubKey(path)) {
                    Check(key != null, "Backup did not restore key");
                    // Registry Editor normalizes empty MULTI_SZ to one double-null terminator.
                    Check(RegistryCleaner.Snapshot(key, target) == target.Snapshot, "Round-trip lost values, types or child keys");
                }
                var candidates = new System.Collections.Generic.List<Entry>();
                RegistryCleaner.Scan(candidates.Add, s => {}, System.Threading.CancellationToken.None);
                Check(candidates.Any(e => e.Registry.Hive == target.Hive && e.Registry.Key == path), "Registry scan missed the orphan fixture");
                var parameter = new RegistryTarget { Hive = RegistryHive.CurrentUser, View = RegistryView.Registry64, Key = @"SOFTWARE\VST", ValueName = "VSTPluginsPath" };
                RegistryCleaner.CheckAllowed(parameter); Check(true, "VST parameter allowlist");
                if (Environment.Is64BitOperatingSystem) {
                    var x86 = new RegistryTarget { Hive = RegistryHive.LocalMachine, View = RegistryView.Registry32, Key = RegistryCleaner.UninstallRoot + "\\" + id };
                    Check(x86.ExportPath.StartsWith(@"HKEY_LOCAL_MACHINE\SOFTWARE\Wow6432Node\"), "32-bit backup path incorrect");
                    Check(!target.ExportPath.Contains("Wow6432Node"), "Shared HKCU view incorrectly redirected");
                }
            }
            File.WriteAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "registry-test-results.txt"), "PASS: " + checks + " registry checks, including backup / removal / reg.exe restore of a disposable HKCU test key. No user entries removed.\r\n");
            return 0;
        } catch (Exception ex) {
            File.WriteAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "registry-test-results.txt"), "FAIL: " + ex.ToString()); return 1;
        } finally {
            if (owned && path == RegistryCleaner.UninstallRoot + "\\" + id && id.StartsWith("MusicCleaner-TEST-", StringComparison.Ordinal))
                using (var root = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64)) root.DeleteSubKeyTree(path, false);
            string basePath = Path.GetFullPath(AppDomain.CurrentDomain.BaseDirectory).TrimEnd('\\') + "\\";
            if (Path.GetFullPath(folder).StartsWith(basePath, StringComparison.OrdinalIgnoreCase) && Path.GetFileName(folder) == id && Directory.Exists(folder)) Directory.Delete(folder, true);
        }
    }
}
}
