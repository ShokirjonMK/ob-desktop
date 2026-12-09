using System;
using System.Collections.Generic;
using System.ServiceProcess;
using System.Threading;
using ObCompanion.Core.Engine;
using ObCompanion.Core.Platform;
using ObCompanion.Windows;

namespace ObCompanion.App
{
    /// <summary>
    /// ObOvozSvc (LocalSystem, avtomatik start, crash'da qayta tiklash): TPM, server REST + doimiy WS, mahalliy port (127.0.0.1:0),
    /// oynasiz vote-intent, tamper signallari. Tray bilan faqat named pipe (holat, "qayta ulash"). Release'da jurnal fayli yo'q (xotira halqasi).
    /// </summary>
    internal sealed class ObOvozService : ServiceBase
    {
        private ServiceCore? _core;

        public ObOvozService()
        {
            ServiceName = ServiceRecovery.ServiceName;
            CanStop = true;
            CanShutdown = true;
            CanPauseAndContinue = false;
            AutoLog = false; // Windows hodisalar jurnaliga ham yozilmaydi
        }

        protected override void OnStart(string[] args)
        {
            _core = new ServiceCore();
            _core.Start();
        }

        protected override void OnStop() { _core?.Dispose(); _core = null; }
        protected override void OnShutdown() => OnStop();
    }

    /// <summary>Xizmat mantig'i (dev build'da --console bilan ham ishlaydi).</summary>
    internal sealed class ServiceCore : IDisposable
    {
        private readonly RingLog _log;
        private readonly IDisposable? _fileLog;
        private RawAttestorAdapter? _attestor;
        private CompanionEngine? _engine;
        private PipeHost? _pipe;
        private EventWaitHandle? _trayQuit;
        private volatile bool _stopping;

        public ServiceCore()
        {
            FileLog? fl = null;
            // Fayl jurnali: OB_DEBUG (local) yoki DEMO build (bootstrap key_channel=dev; test muhiti, SYSTEM/Administrators ACL papkasi, 7 kun). Haqiqiy prod va lan: fayl jurnali YO'Q.
            bool wantFile = false;
#if OB_DEBUG
            wantFile = true;
#endif
            if (!wantFile) { try { var bs = EngineFactory.LoadBootstrap(); wantFile = ObCompanion.Core.Ipc.LogPolicy.FileLogWanted(false, bs.Prod, bs.DevKeys); } catch (Exception e) when (!(e is OutOfMemoryException)) { } }
            if (wantFile)
            {
                try { fl = new FileLog(AppPaths.LogDir); }
                catch (System.IO.IOException) { }
                catch (UnauthorizedAccessException) { }
            }
            _fileLog = fl;
            _log = new RingLog(512, fl);
        }

        public RingLog Log => _log;

        public void Start()
        {
            bool system = SecureDirectory.IsSystem();
            _log.Write(LogLevel.Info, "xizmat: start v" + EngineFactory.AppVersionString + (system ? " (LocalSystem)" : " (SYSTEM emas: faqat dev)"));
            Safe("wer", () => _log.Write(LogLevel.Info, "wer: " + Hardening.DisableCrashDumps()));
            Safe("dir", () => _log.Write(LogLevel.Info, "data: " + AppPaths.DataDir));
            if (system) Safe("recovery", () => _log.Write(LogLevel.Info, "recovery: " + ServiceRecovery.Configure()));
            Safe("dacl", () => _log.Write(LogLevel.Info, "dacl: " + Hardening.RestrictProcessDacl(service: true)));
            // mitigation'dan oldin kerakli assemblylar yuklanadi (keyin faqat Microsoft imzoli DLL)
            Safe("preload", () => Hardening.Preload(typeof(System.Management.ManagementObjectSearcher), typeof(System.Net.Http.HttpClient),
                typeof(System.Security.Cryptography.ProtectedData), typeof(System.IO.Pipes.NamedPipeServerStream), typeof(System.Numerics.BigInteger),
                typeof(System.Security.AccessControl.DirectorySecurity), typeof(System.Net.Sockets.TcpListener)));
            Safe("mitigation", () => _log.Write(LogLevel.Info, "mitigation: " + string.Join(",", Hardening.ApplyMitigations(Hardening.SignedDllOnlyEnabled()))));
            Safe("trayquit", () => _trayQuit = TrayQuitSignal.CreateForService());
            _attestor = EngineFactory.CreateAttestor();
            _engine = EngineFactory.Create(_log, _attestor);
            _pipe = new PipeHost(_engine, _log);
            _pipe.Start();
            _engine.Start();
            _log.Write(LogLevel.Info, "yangilanish: " + (_engine.AutoUpdateEnabled ? "avtomatik" : "brauzer orqali"));
            // egasi qarori: fuqaro hech qanday brauzer oynasini ko'rmasin (siyosat; ro'yxat = imzolangan config Origin'lari)
            if (system)
            {
                _engine.OriginsAccepted += o => Safe("policy", () => _log.Write(LogLevel.Info, "policy: " + BrowserPolicy.Sync(o, _log)));
                var now = _engine.LocalOriginsNow;
                if (now.Count > 0) Safe("policy0", () => _log.Write(LogLevel.Info, "policy: " + BrowserPolicy.Sync(now, _log)));
            }
            // K4: o'rnatish/yangilashdan keyin tray o'zi paydo bo'lsin (faol sessiyalarda, foydalanuvchi nomidan)
            if (system)
                System.Threading.Tasks.Task.Run(async () =>
                {
                    await System.Threading.Tasks.Task.Delay(3000).ConfigureAwait(false);
                    // nazoratchi: har 30 s da har faol sessiyada tray bormi (o'chib qolgan / eski kod bilan chiqib ketgan bo'lsa qayta ishga tushadi)
                    while (!_stopping)
                    {
                        Safe("tray", () => { int n = TrayLauncher.EnsureInActiveSessions(System.Reflection.Assembly.GetExecutingAssembly().Location, _log); if (n > 0) _log.Write(LogLevel.Info, "tray: " + n + " sessiyada ishga tushirildi"); });
                        await System.Threading.Tasks.Task.Delay(30000).ConfigureAwait(false);
                    }
                });
        }

        private void Safe(string what, Action a)
        {
            try { a(); }
            catch (Exception e) when (!(e is OutOfMemoryException)) { _log.Write(LogLevel.Warn, what + ": " + e.GetType().Name); }
        }

        public List<string> Snapshot() => _log.Snapshot();

        public void Dispose()
        {
            _stopping = true;
            _log.Write(LogLevel.Info, "xizmat: stop");
            _pipe?.Dispose();
            _engine?.Dispose();
            _attestor?.Dispose();
            _trayQuit?.Dispose();
            _fileLog?.Dispose();
        }
    }
}
