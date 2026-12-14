using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Threading;
using System.Runtime.InteropServices;

namespace MusicCleaner {
static class SelfTests {
    static int checks;
    static void Check(bool value, string message) { checks++; if (!value) throw new Exception(message); }
    static void Reject(Action action, string message) { bool rejected = false; try { action(); } catch { rejected = true; } Check(rejected, message); }
    // A minimal PE fixture with one named export. Not executable and never loaded.
    static void WritePe(string path, bool x64, string export) {
        using (var stream = new FileStream(path, FileMode.Create)) using (var w = new BinaryWriter(stream)) {
            stream.SetLength(2048); w.Write((ushort)0x5a4d); stream.Position = 0x3c; w.Write(0x80);
            stream.Position = 0x80; w.Write(0x4550); w.Write((ushort)(x64 ? 0x8664 : 0x14c)); w.Write((ushort)1);
            stream.Position = 0x94; w.Write((ushort)(x64 ? 240 : 224)); w.Write((ushort)0x2000);
            long opt = 0x98; stream.Position = opt; w.Write((ushort)(x64 ? 0x20b : 0x10b));
            stream.Position = opt + (x64 ? 108 : 92); w.Write(16); w.Write(0x1000); w.Write(100);
            stream.Position = opt + (x64 ? 240 : 224) + 8;
            w.Write(0x400); w.Write(0x1000); w.Write(0x400); w.Write(0x200);
            stream.Position = 0x200 + 24; w.Write(1); w.Write(0x1030); w.Write(0x1040);
            stream.Position = 0x240; w.Write(0x1060); stream.Position = 0x260;
            w.Write(Encoding.ASCII.GetBytes(export)); w.Write((byte)0);
        }
    }
    [StructLayout(LayoutKind.Sequential)] struct BinInfo { public uint Size; public long Bytes, Items; }
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern int SHQueryRecycleBin(string root, ref BinInfo info);
    static long BinCount(string path) {
        var info = new BinInfo { Size = (uint)Marshal.SizeOf(typeof(BinInfo)) };
        Marshal.ThrowExceptionForHR(SHQueryRecycleBin(Path.GetPathRoot(path), ref info)); return info.Items;
    }
    public static int Run(bool recycle) {
        string root = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "test-fixtures-" + Guid.NewGuid().ToString("N"));
        try {
            Directory.CreateDirectory(root);
            string vst = Path.Combine(root, "synth.dll"), normal = Path.Combine(root, "normal.dll"), vst64 = Path.Combine(root, "synth64.dll");
            WritePe(vst, false, "VSTPluginMain"); WritePe(vst64, true, "VSTPluginMain"); WritePe(normal, true, "main");
            Check(Detect.HasExport(vst, "VSTPluginMain"), "VST2 32-bit not detected");
            Check(Detect.HasExport(vst64, "VSTPluginMain"), "VST2 64-bit not detected");
            Check(!Detect.HasExport(normal, "VSTPluginMain"), "Ordinary DLL false positive");
            File.WriteAllText(Path.Combine(root, "broken.dll"), "VSTPluginMain");
            Check(!Detect.HasExport(Path.Combine(root, "broken.dll"), "VSTPluginMain"), "Text masquerading as DLL");
            File.WriteAllText(Path.Combine(root, "plugin.clap"), "fixture");
            File.WriteAllText(Path.Combine(root, "library.sf2"), "fixture");
            string bundle = Path.Combine(root, "Synth.vst3"); Directory.CreateDirectory(bundle); File.Copy(vst, Path.Combine(bundle, "internal.dll"));
            string aax = Path.Combine(root, "Effect.aaxplugin"); Directory.CreateDirectory(aax);
            string kontakt = Path.Combine(root, "Kontakt Library"); Directory.CreateDirectory(kontakt); File.WriteAllText(Path.Combine(kontakt, "test.nicnt"), "fixture");
            string loops = Path.Combine(root, "Drum Loops"); Directory.CreateDirectory(loops);
            for (int i = 0; i < 8; i++) File.WriteAllText(Path.Combine(loops, i + ".wav"), "fixture");
            var found = new List<Entry>(); var errors = new List<string>();
            new Scanner().Scan(new[] { root }, found.Add, errors.Add, CancellationToken.None);
            Check(errors.Count == 0, "Scanner errors: " + String.Join(";", errors));
            Check(found.Count(e => e.Kind == "VST2") == 2, "VST2 count or nested bundle traversal");
            Check(found.Any(e => e.Kind == "VST3" && e.Directory), "VST3 bundle missing");
            Check(found.Any(e => e.Kind == "AAX"), "AAX missing");
            Check(found.Any(e => e.Kind == "CLAP"), "CLAP missing");
            Check(found.Any(e => e.Path == kontakt && e.Directory), "Kontakt library root missing");
            Check(found.Any(e => e.Path == loops && e.Directory), "Sample pack missing");
            Check(found.Any(e => e.Kind == "Файл библиотеки"), "Sound bank missing");
            var one = new List<Entry>(); new Scanner().Scan(new[] { bundle }, one.Add, errors.Add, CancellationToken.None);
            Check(one.Count == 1 && one[0].Kind == "VST3", "Scanning a bundle root");
            using (var cts = new CancellationTokenSource()) {
                cts.Cancel(); Reject(() => new Scanner().Scan(new[] { root }, e => {}, s => {}, cts.Token), "Cancellation ignored");
            }
            Reject(() => Safety.CheckPath(Path.GetPathRoot(root)), "Drive root accepted");
            Reject(() => Safety.CheckPath(Environment.GetFolderPath(Environment.SpecialFolder.Windows)), "Windows root accepted");
            var snapshot = Entry.FileEntry(vst, "Плагины", "VST2", "fixture"); Safety.Validate(snapshot);
            File.AppendAllText(vst, "changed"); Reject(() => Safety.Validate(snapshot), "Changed file accepted");
            string exe, args; Detect.SplitCommand("msiexec.exe /I{11111111-1111-1111-1111-111111111111}", out exe, out args);
            Check(Path.IsPathRooted(exe) && args.StartsWith("/I"), "MSI command parsing");
            Detect.SplitCommand("\"" + typeof(SelfTests).Assembly.Location + "\" /uninstall", out exe, out args);
            Check(args == "/uninstall", "Quoted command parsing");
            Detect.SplitCommand(typeof(SelfTests).Assembly.Location + " /remove", out exe, out args);
            Check(args == "/remove", "Unquoted path with spaces");
            Reject(() => { string x, y; Detect.SplitCommand("cmd.exe /c anything", out x, out y); }, "Unresolved command accepted");
            Check(Detect.MusicProgram("Ableton Live 12 Suite"), "DAW filter");
            Check(!Detect.MusicProgram("Microsoft Visual C++ Redistributable"), "Unrelated program filter");
            if (recycle) {
                long before = BinCount(root);
                string dummy = Path.Combine(root, "MusicCleaner-TEST-only.txt"); File.WriteAllText(dummy, "Generated disposable test file.");
                Recycle.Send(Entry.FileEntry(dummy, "Библиотеки", "test", "fixture"), IntPtr.Zero);
                Check(!File.Exists(dummy), "Recycle file failed");
                string dummyDir = Path.Combine(root, "MusicCleaner-TEST-only-folder"); Directory.CreateDirectory(dummyDir);
                File.WriteAllText(Path.Combine(dummyDir, "test.txt"), "Generated disposable test file.");
                Recycle.Send(Entry.FileEntry(dummyDir, "Библиотеки", "test", "fixture"), IntPtr.Zero);
                Check(!Directory.Exists(dummyDir), "Recycle folder failed");
                Check(BinCount(root) >= before + 2, "Recycle bin did not gain the two test items");
            }
            File.WriteAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "test-results.txt"), "PASS: " + checks + " checks. No user files deleted or programs uninstalled. " + (recycle ? "Two generated dummy items sent to Recycle Bin." : "Recycle operation not invoked.") + "\r\n");
            return 0;
        } catch (Exception ex) {
            File.WriteAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "test-results.txt"), "FAIL: " + ex.ToString()); return 1;
        } finally {
            // Only our uniquely named fixture directory, under the executable directory.
            string basePath = Path.GetFullPath(AppDomain.CurrentDomain.BaseDirectory).TrimEnd('\\') + "\\";
            string target = Path.GetFullPath(root);
            if (target.StartsWith(basePath, StringComparison.OrdinalIgnoreCase) && Path.GetFileName(target).StartsWith("test-fixtures-", StringComparison.Ordinal) && Directory.Exists(target))
                Directory.Delete(target, true);
        }
    }
}
}
