using System;
using System.IO;
using System.ServiceProcess;
using System.Threading;
using System.Windows.Forms;
using ObCompanion.Core.Ipc;
using ObCompanion.Windows;

namespace ObCompanion.App
{
    /// <summary>
    /// Bitta ObOvoz.exe, ikki rejim:
    ///   --service        Windows xizmati ObOvozSvc (LocalSystem; MSI o'rnatadi va ishga tushiradi)
    ///   --tray / (yo'q)  foydalanuvchi sessiyasidagi tray belgisi (HKLM Run); oyna yo'q
    /// Yordamchi (MSI):
    ///   --quit-tray      barcha sessiyalardagi tray'larni to'xtatish (yangilash/o'chirish)
    ///   --prepare-data   (SYSTEM, MSI deferred) %ProgramData%\ObOvoz ni qat'iy ACL bilan yaratish (W-05)
    ///   --uninstall      (SYSTEM, MSI deferred) tray'larni to'xtatish, %ProgramData%\ObOvoz va TPM kalit bloblarini o'chirish
    ///   --status         xizmat holatini pipe orqali o'qib konsolga chiqarish (faqat o'qish)
    ///   --url URL        (yoki --link) obvote://link OS handler'i: URL xizmatga pipe orqali uzatiladi, oyna ochilmaydi, darhol chiqadi
    /// Faqat dev build (OB_DEBUG): --console (xizmat mantig'i oldingi planda), --diag [--tpm] [--out FILE], --dump-ek-cert FILE.
    /// </summary>
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            try { DevInstance.Init(EngineFactory.LoadBootstrap().DevAllowSelfSigned); }
            catch (Exception e) when (!(e is OutOfMemoryException)) { }
            string mode = args.Length > 0 ? args[0].ToLowerInvariant() : "--tray";
            try
            {
                switch (mode)
                {
                    case "--service":
                        ServiceBase.Run(new ObOvozService());
                        return 0;
                    case "--url":
                    case "--link":
                        // URL ishonchsiz: xizmat o'zi tekshiradi (LOCAL-PORT §8.3) va faqat WSS link_claim qiladi; bu jarayon hech narsa ko'rsatmaydi
                        if (args.Length > 1 && args[1].Length <= 256) PipeClient.Link(args[1]);
                        return 0;
                    case "--quit-tray":
                        TrayQuitSignal.Signal();
                        return 0;
                    case "--prepare-data":
                        // W-05: MSI (SYSTEM, deferred, InstallFiles'dan keyin): %ProgramData%\ObOvoz ni qat'iy ACL bilan yaratish/tuzatish
                        if (!SecureDirectory.IsSystem()) return 1;
                        try { SecureDirectory.Ensure(AppPaths.DataDirPath); return 0; }
                        catch (IOException) { return 1; }
                        catch (UnauthorizedAccessException) { return 1; }
                    case "--uninstall":
                        TrayQuitSignal.Signal();
                        Cleanup();
                        return 0;
                    case "--status":
                        var st = PipeClient.Call("status");
                        Console(st == null ? "{\"ok\":false,\"error\":\"service_unreachable\"}" : Core.Json.JsonWriter.Write(st.ToJson()));
                        return st == null ? 1 : 0;
#if OB_DEBUG
                    case "--console": return RunConsole();
                    case "--diag": return Diag.Run(args);
                    case "--dump-ek-cert": return Diag.DumpEkCert(args);
#endif
                    case "--tray":
                        break;
                    default:
                        return 2;
                }
            }
            catch (Exception e) when (!(e is OutOfMemoryException))
            {
                return 2;
            }

            using (var single = new SingleInstance("ObOvoz-tray-7f3c1e2a"))
            {
                if (!single.IsFirst) return 0;
                try { Hardening.RestrictProcessDacl(service: false); }
                catch (Exception e) when (!(e is OutOfMemoryException)) { }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                using (var ctx = new TrayApp()) Application.Run(ctx);
            }
            return 0;
        }

        private static void Console(string line)
        {
            if (!Native.AttachConsole(Native.AttachParentProcess)) return;
            using (var o = new StreamWriter(System.Console.OpenStandardOutput()) { AutoFlush = true }) o.WriteLine(line);
        }

#if OB_DEBUG
        private static int RunConsole()
        {
            using (var core = new ServiceCore())
            {
                core.Start();
                Console("xizmat mantig'i ishlayapti (Enter = to'xtatish)");
                System.Console.ReadLine();
            }
            return 0;
        }
#endif

        /// <summary>Toza o'chirish (SYSTEM): ma'lumot papkasi (holat + TPM kalit bloblari). EK tegilmaydi (TPM ga tegishli).</summary>
        private static void Cleanup()
        {
            // brauzer siyosatidagi bizning yozuvlar (rasmiy sayt Origin'lari) ham olib tashlanadi; boshqa egalarniki qoladi
            try { BrowserPolicy.Remove(ObCompanion.Core.Platform.NullLog.Instance); }
            catch (Exception e) when (e is UnauthorizedAccessException || e is System.Security.SecurityException || e is IOException) { }
            string dir = AppPaths.DataDirPath;
            for (int i = 0; i < 5 && (Directory.Exists(dir) || File.Exists(dir)); i++)
            {
                try { SecureDirectory.DeleteTree(dir); } // W-05: junction/symlink kuzatilmaydi
                catch (IOException) { Thread.Sleep(500); }
                catch (UnauthorizedAccessException) { Thread.Sleep(500); }
            }
            // eski per-user versiyadan qolgan PCP kalitlari (shu kontekstda bo'lsa)
            try
            {
                var att = new PcpAttestor();
                foreach (var name in new[] { "ObOvoz-AK-v1", "ObOvoz-DSK-v1" }) { try { att.DeleteKey(name); } catch (Exception e) when (!(e is OutOfMemoryException)) { } }
            }
            catch (Exception e) when (!(e is OutOfMemoryException)) { }
        }
    }
}
