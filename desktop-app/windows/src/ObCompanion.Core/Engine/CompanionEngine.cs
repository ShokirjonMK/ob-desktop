using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using ObCompanion.Core.Crypto;
using ObCompanion.Core.Inventory;
using ObCompanion.Core.Ipc;
using ObCompanion.Core.Json;
using ObCompanion.Core.Local;
using ObCompanion.Core.Net;
using ObCompanion.Core.Platform;
using ObCompanion.Core.Protocol;
using ObCompanion.Core.State;
using ObCompanion.Core.Tamper;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Engine
{
    /// <summary>Dvigatel sozlamalari (platforma qatlami to'ldiradi).</summary>
    public sealed class EngineOptions
    {
        public Bootstrap Bootstrap { get; set; } = null!;
        public string AppVersion { get; set; } = "1.0.0";
        public string Build { get; set; } = "dev";
        public string Platform { get; set; } = "windows";
        public string Arch { get; set; } = "x64";
        /// <summary>OS build (masalan 26100.2314): versiya manifesti so'rovida yuboriladi (panel OS bo'yicha siyosat).</summary>
        public string OsBuild { get; set; } = "";
        /// <summary>TPM qatlami (Windows: hozircha PcpAttestor; xom TBS attestor tayyor bo'lgach almashtiriladi).</summary>
        public IAttestor Attestor { get; set; } = null!;
        /// <summary>TPM tekshiruvi taym-auti (TBS/PCP osilib qolsa "TPM tekshirilmoqda" cheksiz bo'lmasin).</summary>
        public int TpmProbeTimeoutMs { get; set; } = 20_000;
        public IInventoryProvider Inventory { get; set; } = null!;
        public ISecureStore Store { get; set; } = null!;
        public ILog Log { get; set; } = NullLog.Instance;
        /// <summary>Buzishga qarshi signallar (TAMPER.md). null = hisobot yuborilmaydi (server report_missing qo'llaydi).</summary>
        public ITamperProbe? Tamper { get; set; }
        public Func<long>? LocalNowMs { get; set; }
        public bool EnableLocalPort { get; set; } = true;
        /// <summary>W-01: mahalliy portga ulangan jarayonni aniqlovchi (Windows: TCP jadvali + Authenticode). null = hamma ulanish rad.</summary>
        public ILocalCallerVerifier? LocalCallers { get; set; }
        public string AkKeyName { get; set; } = "ObOvoz-AK-v1";
        public string DskKeyName { get; set; } = "ObOvoz-DSK-v1";
        /// <summary>Testlar uchun qisqa backoff (ms).</summary>
        public long BackoffBaseMs { get; set; } = 1000;
        public long BackoffCapMs { get; set; } = 60000;
        /// <summary>Yangi base sinovi muvaffaqiyatsiz bo'lsa qayta urinish oralig'i (E-BASE-3).</summary>
        public long BaseProbeRetryMs { get; set; } = 10 * 60_000L;
        /// <summary>Tizim proksisi (K9; Windows: WinHTTP/IE sozlamasi). null = to'g'ridan-to'g'ri.</summary>
        public IProxyResolver? Proxy { get; set; }
        /// <summary>Avtomatik yangilanish platformasi (K7). null yoki bootstrap update.enabled = false: o'chiq (brauzer yo'li).</summary>
        public IUpdatePlatform? Update { get; set; }
        public long UpdateFirstDelayMs { get; set; } = 60_000;
        /// <summary>Avtomatik update/check'lar orasidagi eng kam oraliq (dublikat uyg'otishlar: har update_required/versiya javobi).</summary>
        public long UpdateMinGapMs { get; set; } = 60_000;
        public long UpdateCheckIntervalMs { get; set; } = 1 * 3_600_000L;
        /// <summary>NoTpm / UpdateRequired holatida holat qayta tekshiriladigan oraliq (ms): TBS boot paytida kech ishga tushishi yoki yangi versiya chiqishi mumkin.</summary>
        public long RecheckMs { get; set; } = 45 * 60_000L;
        /// <summary>Imzolangan config muddati tugashiga shuncha qolganda ilova uni o'zi so'raydi (ms) va tekshiruv oralig'i.</summary>
        public long ConfigRefreshAheadMs { get; set; } = 3 * 3_600_000L;
        public long ConfigRefreshCheckMs { get; set; } = 5 * 60_000L;
        /// <summary>Ro'yxatdan o'tishda server rad etgach (4xx) keyingi urinishgacha eng kam kutish (ms).</summary>
        public long RegistrationRefusalMinMs { get; set; } = 5 * 60_000L;
        public long UpdateRetryMs { get; set; } = 3_600_000L;
    }

    /// <summary>
    /// Ilova dvigateli (xizmat ichida; spec/PROTOCOL.md): TPM -&gt; versiya/vaqt -&gt; ro'yxat -&gt; config -&gt; inventar -&gt; WS kanal
    /// (hello{local_port}/ready/imzolangan hb zanjiri) -&gt; ovoz taklifi -&gt; OYNASIZ intent (DSK + AK quote + tamper). Mahalliy port
    /// (127.0.0.1:0) faqat sayt challenge'ini DSK bilan imzolaydi. Bitta base_url va uni almashtirish qoidalari §2.4.
    /// Rozilik oynasi, juftlash, telefon, raqam moslash, ovoz tasdiq oynasi YO'Q. Qoidalar imzolangan config'dan; config yo'q = eng qattiq.
    /// </summary>
    public sealed partial class CompanionEngine : ICompanion, ILocalHost, IPipeTarget, ILinkDecisionTarget, IUpdateTarget, IDisposable
    {
        private const string StoreName = "state";
        private readonly EngineOptions _o;
        private readonly StateMachine _sm = new StateMachine();
        private readonly ApiClient _api;
        private readonly ServerDocVerifier _verifier;
        private readonly ConfigStore _config;
        private readonly Backoff _backoff;
        private readonly LocalServer? _local;
        private readonly SemaphoreSlim _wake = new SemaphoreSlim(0, int.MaxValue);
        private readonly object _lock = new object();
        private readonly BaseTarget _boot;
        private readonly string _appHeader;
        private CancellationTokenSource? _cts;
        private Task? _loop;
        private JsonObject _st = new JsonObject();
        private string? _fpAll;
        private WsConnection? _ws;
        private string? _challengeN;
        private VoteRequest? _openOffer;
        private string? _cancelledOffer;
        private int _consecutive4401;
        private long _nextInventoryMs;
        private readonly Random _hbRand = new Random();
        private readonly object _stLock = new object();
        private long _holdUntilMs;
        private int _badSig;
        private volatile bool _invOk;

        /// <summary>Server rad etgach (4xx) ro'yxatdan o'tish uchun qolgan majburiy kutish (ms); har urinish serverda kunlik/soatlik limitni yeydi.</summary>
        public long HoldRemainingMs { get { long r = _holdUntilMs - Now(); return r > 0 ? r : 0; } }

        /// <summary>Kompyuterlar bir vaqtda urinmasligi uchun +0..20% (Retry-After ustiga). Manfiy (cheksiz) qiymat o'zgarmaydi.</summary>
        private long Jitter(long ms)
        {
            double u;
            lock (_hbRand) u = _hbRand.NextDouble();
            return ClientRules.Jitter(ms, u);
        }
        private volatile bool _tamperRefresh;
        private VoteBlockInfo? _voteBlock;
        private bool? _tpmUsable;
        private int _announcedPort;
        // base_url (PROTOCOL §2.4)
        private BaseTarget _held;
        private int _baseFailures;
        private BaseTarget? _pendingBase;
        private long _pendingBaseNextMs;
        private long _fallbackLockSeq = -1;
        // url_scheme ulash (PROTOCOL §4.4): kutayotgan da'vo (faqat oxirgisi), yuborilgan da'vo, mahalliy 3 s cheklov
        private readonly object _claimLock = new object();
        private readonly SemaphoreSlim _claimWake = new SemaphoreSlim(0, 1);
        private (string linkId, string challenge, long atMs)? _pendingClaim;
        private bool _claimApproved; // W5: foydalanuvchi tray menyuda tasdiqlamaguncha link_claim yuborilmaydi
        private int _linkAskSeq;
        // W5 2-bosqich (link_preview): faqat xotirada; hech qayerga (jurnal/diag/disk/lokal port) yozilmaydi, qaror/muddatdan keyin o'chiriladi
        private string _acctHint = "";
        private bool _previewSent, _previewResolved;
        private long _previewSentMs, _askTtlMs = ClaimTtlMs;
        public const long PreviewWaitMs = 2000;
        private (string linkId, long sentMs)? _claimInFlight;
        private long _lastClaimSentMs = long.MinValue / 2;
        public const long ClaimMinIntervalMs = 3000, ClaimAckTimeoutMs = 10_000, ClaimTtlMs = 60_000;

        public CompanionEngine(EngineOptions o)
        {
            _o = o;
            _boot = o.Bootstrap.BaseTarget;
            _held = _boot;
            _appHeader = o.Platform + "/" + o.Arch + "/" + o.AppVersion;
            _verifier = new ServerDocVerifier(o.Bootstrap);
            _config = new ConfigStore(_verifier, allowHttpOrigins: o.Bootstrap.DevAllowHttp);
            _api = new ApiClient(_boot.Url, null, _appHeader, o.LocalNowMs, o.Proxy);
            _backoff = new Backoff(o.BackoffBaseMs, o.BackoffCapMs);
            if (o.EnableLocalPort) _local = new LocalServer(this, o.Log, o.LocalCallers);
            _sm.Changed += (a, b) =>
            {
                Log(LogLevel.Info, "holat: " + StateMachine.Code(a) + " -> " + StateMachine.Code(b));
                if (b != CompanionState.Starting) Phase = "";
                StateChanged?.Invoke(b);
            };
            LoadState();
            ApplyBaseTransport();
        }

        // ------------------------------------------------------------------ ICompanion
        public CompanionState State => _sm.Current;
        public string? RegNumber => _st.StrOrNull("reg_number");
        public string AppVersion => _o.AppVersion;
        public string? LastError { get; private set; }
        public string Phase { get; private set; } = "";
        public Uri? UpdatePage { get; private set; }
        public string? DeviceId => _st.StrOrNull("device_id");
        public Settings Settings => _config.Effective(_api.ServerNowMs);
        public long ServerNowMs => _api.ServerNowMs;
        public int LocalPort => _local?.Port ?? 0;
        /// <summary>Joriy base (diagnostika, testlar).</summary>
        public string BaseUrlInUse => _held.Url;

        public event Action<CompanionState>? StateChanged;
        public event Action? InfoChanged;
        /// <summary>Imzolangan config qabul qilindi: Origin allowlist (xizmat brauzer siyosatini shundan yuritadi).</summary>
        public event Action<IReadOnlyList<string>>? OriginsAccepted;
        /// <summary>Hozirgi (serverdan kelgan) Origin ro'yxati; config hali kelmagan bo'lsa bo'sh.</summary>
        public IReadOnlyList<string> LocalOriginsNow => _config.Current.FromServer ? _config.Current.LocalOrigins : new List<string>();

        /// <summary>Faol ovoz bloki (server vaqti bo'yicha muddati o'tmagan) yoki null.</summary>
        public VoteBlockInfo? VoteBlock
        {
            get
            {
                var b = _voteBlock;
                return b != null && (b.UntilMs == 0 || b.UntilMs > _api.ServerNowMs) ? b : null;
            }
        }

        /// <summary>Oxirgi yuborilgan tamper hisoboti (diagnostika va E2E).</summary>
        public TamperReport? LastTamper { get; private set; }
        /// <summary>Oxirgi link_claim natijasi: "linked" | "failed/&lt;code&gt;" (diagnostika va E2E).</summary>
        public string? LastLinkClaim { get; private set; }
        /// <summary>Oxirgi intent natijasi "status/next" (diagnostika va E2E).</summary>
        public string? LastIntentStatus { get; private set; }
        /// <summary>Tavsiya etilgan yangilash bor (majburiy emas).</summary>
        public bool UpdateAvailable { get; private set; }
        /// <summary>Panelda e'lon qilingan eng so'nggi versiya (imzolangan release_doc dan); hali kelmagan bo'lsa null.</summary>
        public string? LatestVersion { get; private set; }
        /// <summary>Imzolangan release_doc dagi o'rnatgich xeshi va hajmi (faqat ma'lumot; ilova MSI ni o'zi yuklamaydi).</summary>
        public string? ReleaseSha256 { get; private set; }
        public long ReleaseSize { get; private set; }

        private void SetPhase(string code, string? reason = null)
        {
            if (Phase != code) Log(LogLevel.Info, "bosqich: " + (code.Length == 0 ? "-" : code) + (reason != null ? " (" + reason + ")" : ""));
            Phase = code;
            InfoChanged?.Invoke();
        }

        /// <summary>Server manzili sozlanmagan (placeholder, .invalid, example): ulanishga urinmaymiz.</summary>
        internal static bool ServerUnset(string baseUrl)
        {
            string h = new Uri(baseUrl).Host.ToLowerInvariant();
            return h.EndsWith(".invalid", StringComparison.Ordinal) || h == "invalid" || h.EndsWith(".example", StringComparison.Ordinal) || h.StartsWith("gw.example.", StringComparison.Ordinal);
        }

        private void SetVoteBlock(VoteBlockInfo? b)
        {
            var old = _voteBlock;
            _voteBlock = b;
            if ((old == null) != (b == null) || (old != null && b != null && (old.UntilMs != b.UntilMs || old.Signals.Count != b.Signals.Count)))
            {
                if (b != null) Log(LogLevel.Warn, "ovoz bloki: " + string.Join(",", b.Signals));
                InfoChanged?.Invoke();
            }
        }

        /// <summary>Tamper hisobotini yig'adi; probe yo'q yoki xato bo'lsa null (hb/intent maydonsiz ketadi).</summary>
        private TamperReport? CollectTamper()
        {
            var p = _o.Tamper;
            if (p == null) return null;
            bool refresh = _tamperRefresh;
            _tamperRefresh = false;
            try
            {
                var r = p.Collect(refresh);
                LastTamper = r;
                return r;
            }
            catch (Exception e) when (!(e is OutOfMemoryException))
            {
                Log(LogLevel.Warn, "tamper: " + e.GetType().Name);
                return null;
            }
        }

        public void Start()
        {
            lock (_lock)
            {
                if (_loop != null) return;
                _cts = new CancellationTokenSource();
                var ct = _cts.Token;
                _loop = Task.Run(() => RunAsync(ct));
                StartUpdateLoop(ct);
                _ = Task.Run(() => RefreshLoopAsync(ct));
            }
        }

        public void Stop()
        {
            CancellationTokenSource? cts;
            Task? loop, upd;
            lock (_lock) { cts = _cts; loop = _loop; upd = _updLoop; _cts = null; _loop = null; _updLoop = null; }
            if (cts == null) return;
            var ws = _ws;
            if (ws != null)
            {
                try { ws.SendTextAsync(CanonicalJson.Encode(JsonValue.Obj(new JsonObject().Set("t", "bye").Set("reason", "client_exit"))), CancellationToken.None).Wait(1000); }
                catch (AggregateException) { }
                catch (IOException) { }
                catch (ObjectDisposedException) { }
            }
            cts.Cancel();
            ws?.Dispose();
            _local?.Stop();
            try { loop?.Wait(3000); upd?.Wait(1000); }
            catch (AggregateException) { }
            cts.Dispose();
        }

        public void Reconnect()
        {
            // W3: ro'yxatdan o'tish rad etilgan bo'lsa, qo'lda "Qayta ulash" ham kutishni aylanib o'tmaydi (har urinish kunlik kvotani yeydi)
            if (DeviceId == null && HoldRemainingMs > 0) { Log(LogLevel.Info, "qayta ulash: kutish tugamagan (" + HoldRemainingMs / 1000 + " s)"); return; }
            _consecutive4401 = 0;
            _backoff.Reset();
            _o.Proxy?.Invalidate();
            var s = _sm.Current;
            if (s == CompanionState.NoTpm || s == CompanionState.Revoked || s == CompanionState.Unsupported || s == CompanionState.Quarantined || s == CompanionState.UpdateRequired)
                _sm.TryMove(CompanionState.Starting);
            _ws?.Dispose();
            Wake();
        }

        private void Wake() => _wake.Release();

        // ------------------------------------------------------------------ IPipeTarget (tray: faqat holat va "qayta ulash")
        public PipeStatus Status()
        {
            string err = LastError ?? "";
            int c = err.IndexOf(':');
            if (c > 0) err = err.Substring(0, c);
            return new PipeStatus
            {
                State = StateMachine.Code(_sm.Current), Phase = Phase, Error = PipeStatus.Clean(err.ToLowerInvariant()),
                Blocked = VoteBlock != null, Busy = _openOffer != null,
                UpdateUrl = _sm.Current == CompanionState.UpdateRequired || UpdateAvailable ? (UpdatePage ?? new Uri(_held.Url + "/")).AbsoluteUri : "",
                Dk = ReasonCode,
                Version = _o.AppVersion, Latest = LatestVersion ?? "",
                HoldS = (int)Math.Min(86400, HoldRemainingMs / 1000),
                Diag = _diagState,
                BlockHint = BlockHintOf(VoteBlock),
                NetKind = KindOf(_held.Url),
                LinkErr = _linkErr.Length > 0 && Now() - _linkErrAtMs < LinkErrShowMs ? _linkErr : "",
                LinkErrSeq = _linkErrSeq,
                LinkAsk = LinkAsking(),
                LinkAskSeq = _linkAskSeq,
                LinkHint = LinkAsking() ? _acctHint : "",
                RetryS = (_sm.Current == CompanionState.Offline || _sm.Current == CompanionState.Starting) && _retryAtMs > Now() ? (int)Math.Min(86400, (_retryAtMs - Now()) / 1000) : 0,
                Upd = UpdateStatusKind.Of(LastUpdateResult, LatestVersion ?? "", _o.AppVersion, AutoUpdateEnabled, _updChecking).Kind,
                UpdCode = UpdateStatusKind.Of(LastUpdateResult, LatestVersion ?? "", _o.AppVersion, AutoUpdateEnabled, _updChecking).Code,
                BlockS = VoteBlock == null || VoteBlock.UntilMs <= 0 ? 0 : (int)Math.Max(0, Math.Min(86400, (VoteBlock.UntilMs - _api.ServerNowMs) / 1000)),
            };
        }

        /// <summary>Blok signallaridan foydalanuvchiga amaliy maslahat turi (ichki signal nomi tray'ga chiqmaydi).</summary>
        internal static string BlockHintOf(VoteBlockInfo? b)
        {
            if (b == null) return "";
            bool Has(params string[] names) { foreach (var n in names) foreach (var s in b.Signals) if (s == n) return true; return false; }
            // tartib serverdagi OfferService::tamperHint bilan bir xil (integrity > debug > remote > auto): sayt va tray bir xil matn ko'rsatadi
            if (Has("integrity_fail", "bin_unknown", "code_sig", "bin_location")) return "integrity";
            if (Has("debugger", "browser_debug", "hook", "preload", "injected_module")) return "debug";
            if (Has("remote_control", "remote_session")) return "remote";
            if (Has("automation_tool", "injected_input")) return "auto";
            return "other";
        }

        /// <summary>Barqaror sabab kodi (K14, docs/14-SABAB-KODLARI.md): tray, pipe, --status va mahalliy port status uchun.</summary>
        public string ReasonCode => ReasonCodes.From(StateMachine.Code(_sm.Current), Phase, LastError, VoteBlock != null, UpdateAvailable, UpdatePhase);

        // ------------------------------------------------------------------ asosiy sikl
        private async Task RunAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                long delayMs;
                try { delayMs = await StepAsync(ct).ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { return; }
                catch (Tpm.TpmKeyLostException)
                {
                    // TPM tozalangan / SRK almashgan / kalit fayli yo'q: qayta ro'yxat (o'sha EK = o'sha device_id)
                    Fail("tpm_key_lost");
                    _ws?.Dispose();
                    Reregister();
                    delayMs = 1000;
                }
                catch (Exception e) when (!(e is OutOfMemoryException))
                {
                    Fail("internal:" + e.GetType().Name);
                    Log(LogLevel.Error, "sikl: " + e.GetType().Name + ": " + e.Message);
                    if (_sm.Current == CompanionState.Connecting || _sm.Current == CompanionState.Online) _sm.TryMove(CompanionState.Offline);
                    delayMs = _backoff.Next();
                }
                if (delayMs != 0)
                {
                    // W7: NoTpm / UpdateRequired abadiy kutmaydi (TBS boot paytida kech ishga tushishi, yangi versiya chiqishi mumkin): oraliqda qayta tekshiriladi
                    var cur = _sm.Current;
                    bool recheck = delayMs < 0 && (cur == CompanionState.NoTpm || cur == CompanionState.UpdateRequired);
                    bool signaled = await WaitAsync(recheck ? _o.RecheckMs : delayMs, ct).ConfigureAwait(false);
                    if (recheck && !signaled && !ct.IsCancellationRequested) _sm.TryMove(CompanionState.Starting);
                }
            }
        }

        /// <summary>-1 = cheksiz kutish (foydalanuvchi signali), 0 = darhol davom.</summary>
        private async Task<bool> WaitAsync(long ms, CancellationToken ct)
        {
            try { return await _wake.WaitAsync(ms < 0 ? Timeout.Infinite : (int)Math.Min(ms, int.MaxValue), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return true; }
        }

        private async Task<long> StepAsync(CancellationToken ct)
        {
            var s = _sm.Current;
            if (s == CompanionState.Revoked || s == CompanionState.Unsupported || s == CompanionState.UpdateRequired || s == CompanionState.NoTpm)
                return -1;

            if (ServerUnset(_held.Url))
            {
                Fail("server_unset");
                SetPhase("server_unset", new Uri(_held.Url).Host);
                _sm.TryMove(CompanionState.Starting);
                return -1; // "Qayta ulash" bosilguncha
            }

            if (_tpmUsable != true) SetPhase("tpm_check");
            TpmInfo tpm;
            {
                var probe = Task.Run(() => _o.Attestor.Probe());
                if (!probe.Wait(_o.TpmProbeTimeoutMs, ct))
                {
                    Fail("tpm_timeout");
                    SetPhase("tpm_timeout");
                    return 30_000;
                }
                tpm = probe.Result;
            }
            _tpmUsable = tpm.Usable;
            if (!tpm.Usable && tpm.Error == "probe_failed")
            {
                // TPM tekshiruvidagi kutilmagan istisno (masalan, TBS hali ishga tushmagan) "TPM yo'q" emas: tez qayta uriniladi
                Fail("tpm_timeout");
                SetPhase("tpm_timeout");
                return 60_000;
            }
            if (!tpm.Usable)
            {
                Fail("tpm_required:" + (tpm.Error ?? "unknown"));
                _sm.TryMove(CompanionState.NoTpm);
                return -1;
            }

            if (DeviceId == null || _sm.Current == CompanionState.Starting) SetPhase("server_connect");
            var sync = await SyncTimeAndVersionAsync(ct).ConfigureAwait(false);
            if (sync != null) return sync.Value;
            if (Phase != "") SetPhase("");

            await MaybeProbeBaseAsync(ct).ConfigureAwait(false);

            if (DeviceId == null)
            {
                _sm.TryMove(CompanionState.Registering);
                var r = await RegisterAsync(tpm, ct).ConfigureAwait(false);
                if (r != null) return r.Value;
            }

            if (_config.Effective(_api.ServerNowMs).FromServer == false)
            {
                var cr = await FetchConfigAsync(ct).ConfigureAwait(false);
                if (cr != null) return cr.Value;
            }
            EnsureLocal();

            var settings = _config.Effective(_api.ServerNowMs);
            if (settings.KillSwitch && settings.FromServer)
            {
                _sm.TryMove(CompanionState.Disabled);
                var cr = await FetchConfigAsync(ct).ConfigureAwait(false);
                return cr ?? 5 * 60_000L;
            }

            if (_api.ServerNowMs >= _nextInventoryMs || _fpAll == null)
            {
                var ir = await ReportInventoryAsync(tpm, ct).ConfigureAwait(false);
                if (ir != null) return ir.Value;
            }

            if (_sm.Current != CompanionState.Quarantined || s == CompanionState.Starting) _sm.TryMove(CompanionState.Connecting);
            return await RunChannelAsync(ct).ConfigureAwait(false);
        }

        // ------------------------------------------------------------------ vaqt va versiya
        /// <summary>null = davom; aks holda kechikish (ms, -1 = cheksiz).</summary>
        private async Task<long?> SyncTimeAndVersionAsync(CancellationToken ct)
        {
            var t = await _api.GetAsync("/api/desktop/v1/time", ct).ConfigureAwait(false);
            if (!t.Ok)
            {
                Fail(t.ErrorCode);
                if (_api.LastTransportDetail != null && t.Status == 0) Log(LogLevel.Warn, "transport: " + _api.LastTransportDetail);
                // 520..530 = Cloudflare "origin/tunnel yo'q", Retry-After'siz 502/504 = proksi backend'ga yetolmadi (S9): transport xatosi sanaladi
                if (BaseUrl.IsTransportFailure(t.Status, t.RetryAfterS)) NoteBaseFailure();
                _sm.TryMove(DeviceId == null ? CompanionState.Starting : CompanionState.Offline);
                long wait = _backoff.Next(t.RetryAfterS * 1000);
                _retryAtMs = Now() + wait;
                if (_sm.Current == CompanionState.Starting) SetPhase("server_down", t.ErrorCode);
                return wait;
            }
            _baseFailures = 0;
            var v = await _api.GetAsync(VersionQuery(), ct).ConfigureAwait(false);
            if (v.Ok && v.Data != null && ApplyRelease(v.Data)) return -1;
            if (!v.Ok && (v.ErrorCode == "os_unsupported" || v.ErrorCode == "app_version_blocked" || v.ErrorCode == "app_outdated"))
                Log(LogLevel.Warn, "version: " + v.ErrorCode); // qaror register/hello da (server) qayta tekshiriladi
            return null;
        }

        /// <summary>Versiya so'rovi: os, arch, kanal, joriy versiya, OS build (panel har OS/arch/kanal bo'yicha boshqaradi).</summary>
        public string VersionQuery() =>
            "/api/desktop/v1/version?platform=" + Uri.EscapeDataString(_o.Platform) + "&arch=" + Uri.EscapeDataString(_o.Arch)
            + "&channel=" + Uri.EscapeDataString(_o.Bootstrap.Channel) + "&v=" + Uri.EscapeDataString(_o.AppVersion)
            + "&os_build=" + Uri.EscapeDataString(_o.OsBuild);

        /// <summary>Imzolangan release manifestiga amal qiladi (PROTOCOL §4.3). true = yangilash majburiy (ovoz o'chadi).</summary>
        public bool ApplyRelease(JsonObject doc)
        {
            var err = CheckRelease(doc);
            if (err != null) { Log(LogLevel.Warn, "release_doc rad: " + err); return false; }
            var verdict = VersionPolicy.Evaluate(new[] { VersionPolicy.FromRelease(doc, _o.Platform, _o.Arch, _o.Bootstrap.Channel) },
                _o.Platform, _o.Arch, _o.Bootstrap.Channel, null, _o.AppVersion);
            UpdateAvailable = verdict.Result == "update_available";
            if (UpdateAvailable) WakeUpdate();   // tavsiya etilgan yangi versiya: update/check kunlik kutishsiz darhol
            LatestVersion = verdict.Latest;
            if (!verdict.Blocking) return false;
            Fail(verdict.Error ?? "app_outdated");
            _sm.TryMove(CompanionState.UpdateRequired);
            return true;
        }

        /// <summary>release_doc: rel kaliti, platforma/arch, muddat, rasmiy host. Yaroqli bo'lsa UpdatePage o'rnatiladi.</summary>
        private string? CheckRelease(JsonObject doc)
        {
            var e = _verifier.Verify(doc, ServerDocVerifier.LabelRelease, "dk-release-1", _api.ServerNowMs, release: true);
            if (e != null) return e;
            if (doc.Str("platform") != _o.Platform || doc.Str("arch") != _o.Arch) return "platform";
            if (doc.Long("expires_at") <= _api.ServerNowMs) return "expired";
            // O'rnatgich FAQAT tizimga kirgan foydalanuvchiga beriladi (ochiq yuklash yo'li yo'q): ilova MSI ni o'zi yuklamaydi,
            // tray brauzerda saytning rasmiy yuklash sahifasini ochadi (imzolangan manifestdagi download_page yoki base_url).
            UpdatePage = OfficialPage(doc.StrOrNull("download_page"));
            ReleaseSha256 = doc.StrOrNull("sha256");
            ReleaseSize = doc.LongOr("size", 0);
            InfoChanged?.Invoke();
            return null;
        }

        /// <summary>Rasmiy yuklash sahifasi: faqat joriy/bootstrap base host'i yoki rasmiy download_host; aks holda base_url (sayt).</summary>
        private Uri OfficialPage(string? page)
        {
            if (page != null && Uri.TryCreate(page, UriKind.Absolute, out var u) && u.UserInfo.Length == 0
                && (u.Scheme == Uri.UriSchemeHttps || (u.Scheme == Uri.UriSchemeHttp && _o.Bootstrap.DevAllowHttp))
                && (u.Host == new Uri(_held.Url).Host || u.Host == new Uri(_boot.Url).Host || u.Host == _o.Bootstrap.DownloadHost))
                return u;
            return new Uri(_held.Url + "/");
        }

        // ------------------------------------------------------------------ base_url (PROTOCOL §2.4, E-BASE-1..6)
        private TlsPins? PinsFor(BaseTarget b)
        {
            if (b.IsHttp) return null;
            bool boot = b.Url == _boot.Url;
            var set = new List<string>(b.Pins);
            if (boot) set.AddRange(_boot.Pins); // bootstrap pinlari bootstrap base uchun doim saqlanadi
            var p = new TlsPins(set, requireSystemTrust: !_o.Bootstrap.DevAllowSelfSigned);
            if (boot) p.SetConfigPins(_config.Current.TlsPins); // config tls_pins faqat QO'SHADI
            return p;
        }

        private void ApplyBaseTransport() => _api.SetBase(_held.Url, PinsFor(_held));

        private void SaveBase()
        {
            bool isBoot = _held.Url == _boot.Url && _held.Pins.Count == _boot.Pins.Count && _held.Pins.TrueForAll(_boot.Pins.Contains);
            lock (_stLock)
            {
                _st = Without(_st, "base");
                if (!isBoot) _st.Set("base", JsonValue.Obj(_held.ToJson()));
                SaveState();
            }
        }

        /// <summary>Imzosi tekshirilgan config qabul qilingach: pinlar, mahalliy port, base rejasi.</summary>
        private void OnConfigAccepted()
        {
            ApplyBaseTransport();
            EnsureLocal();
            if (_fallbackLockSeq >= 0 && _config.Seq <= _fallbackLockSeq) return; // E-BASE-5: qaytgach yangi config kutiladi
            _fallbackLockSeq = -1;
            var plan = BaseUrl.Plan(_held, true, _config.Current.Base, _api.ServerNowMs, _o.Bootstrap.Prod, _o.Bootstrap.DevAllowHttp);
            switch (plan.Action)
            {
                case "ignore":
                    Log(LogLevel.Warn, "base e'tiborsiz: " + plan.Reason);
                    break;
                case "update_pins":
                    if (!SamePins(_held.Pins, plan.Target!.Pins))
                    {
                        _held = new BaseTarget(_held.Url, plan.Target.Pins);
                        SaveBase();
                        ApplyBaseTransport();
                        Log(LogLevel.Info, "base pinlari yangilandi");
                    }
                    _pendingBase = null;
                    break;
                case "probe":
                    if (_pendingBase == null || _pendingBase.Url != plan.Target!.Url) { _pendingBase = plan.Target; _pendingBaseNextMs = 0; }
                    Log(LogLevel.Info, "base: yangi manzil e'lon qilindi, darhol sinaladi");
                    KickProbe();
                    break;
                default:
                    _pendingBase = null;
                    break;
            }
        }

        private static bool SamePins(List<string> a, List<string> b) => a.Count == b.Count && a.TrueForAll(b.Contains);

        /// <summary>E-BASE-3: yangi manzil AVVAL time + version bilan (o'z pinlari bilan) sinaladi; o'tsa saqlanadi va o'tiladi.</summary>
        private int _probing;

        /// <summary>Yangi manzil e'lon qilinishi bilan darhol sinash; o'tsa joriy WS yopiladi va yangi manzilga qayta ulanadi (server turtkisini kutmaymiz).</summary>
        private void KickProbe()
        {
            CancellationToken ct;
            lock (_lock) { if (_cts == null) return; ct = _cts.Token; }
            _ = Task.Run(async () =>
            {
                try { if (await MaybeProbeBaseAsync(ct).ConfigureAwait(false)) { _ws?.Dispose(); Wake(); } }
                catch (Exception e) when (!(e is OutOfMemoryException)) { Log(LogLevel.Warn, "base sinov: " + e.GetType().Name); }
            });
        }

        private async Task<bool> MaybeProbeBaseAsync(CancellationToken ct)
        {
            var t = _pendingBase;
            if (t == null || Now() < _pendingBaseNextMs) return false;
            if (Interlocked.CompareExchange(ref _probing, 1, 0) != 0) return false;
            try { return await ProbeCoreAsync(t, ct).ConfigureAwait(false); }
            finally { Volatile.Write(ref _probing, 0); }
        }

        private async Task<bool> ProbeCoreAsync(BaseTarget t, CancellationToken ct)
        {
            bool ok;
            using (var probe = new ApiClient(t.Url, PinsFor(t), _appHeader, _o.LocalNowMs, _o.Proxy))
            {
                var a = await probe.GetAsync("/api/desktop/v1/time", ct).ConfigureAwait(false);
                ok = a.Ok && (await probe.GetAsync(VersionQuery(), ct).ConfigureAwait(false)).Ok;
            }
            if (!ok)
            {
                _pendingBaseNextMs = Now() + _o.BaseProbeRetryMs;
                Log(LogLevel.Warn, "base: yangi manzil sinovdan o'tmadi (probe_failed), eskisida qolamiz");
                return false;
            }
            _held = t;
            _pendingBase = null;
            _baseFailures = 0;
            SaveBase();
            ApplyBaseTransport();
            Log(LogLevel.Info, "base: yangi manzilga o'tildi (switch)");
            return true;
        }

        /// <summary>Transport xatosi (TLS/pin/tarmoq). E-BASE-5: ko'chgan base'da 3 marta = bootstrap'ga qaytish.</summary>
        public const int RotateAfter = BaseUrl.RotateAfter;

        /// <summary>Sinaladigan manzillar halqasi (W-A/W-B): bootstrap, uning zaxiralari, oxirgi ishlagan (config'dan kelgan) manzil.</summary>
        internal List<BaseTarget> Ring()
        {
            var r = new List<BaseTarget> { _boot };
            foreach (var a in _o.Bootstrap.Alternates) if (!r.Exists(x => x.Url == a.Url)) r.Add(a);
            var lg = _lastGood;
            if (lg != null && !r.Exists(x => x.Url == lg.Url)) r.Add(lg);
            return r;
        }

        /// <summary>"lan" (xususiy tarmoq/localhost/http) yoki "public" — tray'da qaysi manzil sinalayotgani uchun (host nomi ko'rsatilmaydi).</summary>
        internal static string KindOf(string url)
        {
            if (BaseUrl.IsHttp(url)) return "lan";
            string h = new Uri(url).Host;
            if (h == "localhost" || h.IndexOf('.') < 0 || h.EndsWith(".local", StringComparison.Ordinal) || h.EndsWith(".lan", StringComparison.Ordinal)) return "lan";
            if (System.Net.IPAddress.TryParse(h, out _)) return "lan";
            return "public";
        }

        /// <summary>
        /// Transport xatosi (TLS/pin/tarmoq). E-BASE-5 (kengaytirilgan): RotateAfter ketma-ket xatodan keyin halqadagi KEYINGI manzilga o'tiladi
        /// (bootstrap -> zaxiralar -> oxirgi ishlagan -> yana bootstrap), shunda bitta manzilga yetolmaslik ilovani abadiy oflayn qoldirmaydi.
        /// </summary>
        internal void NoteBaseFailure()
        {
            _baseFailures++;
            if (_baseFailures < RotateAfter) return;
            var ring = Ring();
            int i = ring.FindIndex(x => x.Url == _held.Url);
            _baseFailures = 0;
            string? nu = BaseUrl.NextInRing(ring.ConvertAll(x => x.Url), _held.Url);
            if (nu == null) return;
            var next = ring.Find(x => x.Url == nu)!;
            if (i < 0)
            {
                // config bilan ko'chgan manzil: keyin qaytish uchun eslab qolinadi; config'ning eski base'iga qayta o'tmaslik uchun qulf
                _lastGood = _held;
                SaveLastGood();
                _fallbackLockSeq = _config.Seq;
            }
            Log(LogLevel.Warn, "base: " + RotateAfter + " xato, keyingi manzilga o'tildi (" + KindOf(next.Url) + ")");
            _held = next;
            _pendingBase = null;
            _backoff.Reset();
            SaveBase();
            ApplyBaseTransport();
        }

        public const int TcgRawMax = 262144, TcgGzMax = 96 * 1024;

        /// <summary>W4: har ro'yxatda TCG log (gzip + base64url). Yo'q yoki chegaradan katta = maydon yuborilmaydi (null emas).</summary>
        private JsonValue? TcgLogBlock(IAttestor a)
        {
            try
            {
                var raw = (a as ITcgLogSource)?.GetTcgLog();
                if (raw == null || raw.Length == 0) return null;
                if (raw.Length > TcgRawMax) { Log(LogLevel.Warn, "tcg_log: juda katta, yuborilmaydi"); return null; }
                var gz = DiagEnvelope.Gzip(raw);
                if (gz.Length > TcgGzMax) { Log(LogLevel.Warn, "tcg_log: gzip chegaradan katta, yuborilmaydi"); return null; }
                return new JsonObject().Set("fmt", "wbcl").Set("alg", "sha256").Set("gz", Codec.B64Url(gz)).Set("size", raw.Length).W();
            }
            catch (Exception e) when (!(e is OutOfMemoryException)) { Log(LogLevel.Warn, "tcg_log: " + e.GetType().Name); return null; }
        }

        private BaseTarget? _lastGood;
        private long _retryAtMs;

        private void SaveLastGood()
        {
            lock (_stLock)
            {
                _st = Without(_st, "last_good");
                if (_lastGood != null) _st.Set("last_good", JsonValue.Obj(_lastGood.ToJson()));
                SaveState();
            }
        }

        // ------------------------------------------------------------------ ro'yxat (PROTOCOL §4.1, CRYPTO §6)
        private async Task<long?> RegisterAsync(TpmInfo tpm, CancellationToken ct)
        {
            var a = _o.Attestor;
            var ak = a.EnsureAk(_o.AkKeyName, recreate: true);
            var ekPub = a.GetEkPublic();
            var certs = a.GetEkCertificates(out string certSrc);
            var wire = CollectWire(tpm, InventorySections.FromSettings(null));
            var fp = Fingerprint.Compute(wire);
            if (!_st.Has("install_id")) { _st.Set("install_id", Codec.B64Url(Codec.Random(16))); SaveState(); }
            var certList = new List<JsonValue>();
            foreach (var c in certs) if (certList.Count < 5) certList.Add(JsonValue.Str(Codec.B64Url(c)));
            // rozilik: ilovada oyna YO'Q (rejim site/off: register/begin.consent yuborilmaydi; PROTOCOL §2.5)
            var begin = new JsonObject()
                .Set("proto", 1)
                .Set("install_id", _st.Str("install_id"))
                .Set("app", AppObj())
                .Set("attestation", new JsonObject().Set("kind", "tpm2").Set("tpm2", new JsonObject()
                    .Set("ek_pub", Codec.B64Url(ekPub))
                    .Set("ek_certs", JsonValue.Arr(certList))
                    .Set("ek_cert_source", certList.Count == 0 ? "none" : certSrc)
                    .Set("ak_pub", Codec.B64Url(ak.Public))
                    .Set("tpm_info", TpmInfoObj(tpm)).W()).W())
                .Set("inventory", JsonValue.Obj(wire))
                .Set("fp", JsonValue.Obj(fp.ToFpObject()));
            var b = await _api.PostAsync("/api/desktop/v1/register/begin", begin, ct).ConfigureAwait(false);
            if (!b.Ok) return RegistrationError(b);
            var d = b.Data!;
            string regSession = d.Str("reg_session"), nonce = d.Str("nonce");
            var pcrs = new List<int>();
            foreach (var p in d.ArrOrNull("pcrs")!) pcrs.Add((int)p.AsLong());

            byte[] secret;
            try { secret = a.ActivateCredential(_o.AkKeyName, Registration.ActivationBlob(d.Str("credential_blob"), d.Str("encrypted_secret"))); }
            catch (Exception e) when (!(e is OutOfMemoryException) && !(e is OperationCanceledException))
            {
                if (!_o.Bootstrap.DevAllowSelfSigned)
                {
                    // TPM qatlami EK->AK bog'lashni bajarmadi: ro'yxat shu yerda to'xtaydi (prod server tasodifiy javobni rad etadi)
                    Fail("activate_credential:" + e.GetType().Name);
                    Log(LogLevel.Error, "ActivateCredential bajarilmadi: " + e.GetType().Name + " " + (e.Message.Length > 120 ? e.Message.Substring(0, 120) : e.Message));
                    _sm.TryMove(CompanionState.Starting);
                    SetPhase("tpm_activate");
                    return 10 * 60_000L;
                }
                // FAQAT dev (o'z-imzoli mock) build: tasodifiy "secret" (mock MOCK_ACCEPT_BAD_SECRET=1 qabul qiladi)
                Log(LogLevel.Warn, "dev: ActivateCredential bajarilmadi (" + e.GetType().Name + "), tasodifiy javob yuboriladi");
                secret = Codec.Random(32);
            }
            try
            {
                var dsk = a.EnsureDsk(_o.DskKeyName, recreate: true);
                var cert = a.Certify(_o.DskKeyName, _o.AkKeyName, Registration.CertifyQualifyingData(regSession, nonce));
                if (!Rs256.VerifyTpm(ak.Spki, cert.Attest, cert.Signature, cert.SigHash)) throw new InvalidOperationException("certify imzosi AK ga mos emas");
                var invHash = Registration.InventoryHash(wire);
                var quote = a.Quote(_o.AkKeyName, Registration.RegQualifyingData(regSession, nonce, invHash, dsk.Name, ak.Name), pcrs.ToArray());
                if (!Rs256.VerifyTpm(ak.Spki, quote.Attest, quote.Signature, quote.SigHash)) throw new InvalidOperationException("quote imzosi AK ga mos emas");
                var finish = new JsonObject()
                    .Set("reg_session", regSession)
                    .Set("secret", Codec.B64Url(secret))
                    .Set("dsk", new JsonObject().Set("pub", Codec.B64Url(dsk.Public)).Set("certify", new JsonObject()
                        .Set("attest", Codec.B64Url(cert.Attest)).Set("sig", Codec.B64Url(cert.Signature)).W()).W())
                    .Set("quote", QuoteObj(quote));
                var tcg = TcgLogBlock(a);
                if (tcg != null) finish.Set("tcg_log", tcg);
                var f = await _api.PostAsync("/api/desktop/v1/register/finish", finish, ct).ConfigureAwait(false);
                if (!f.Ok) return RegistrationError(f);
                var fd = f.Data!;
                string deviceId = fd.Str("device_id"), reg = fd.Str("reg_number");
                if (!Rules.RegNumberValid(reg) || deviceId.Length != 32) throw new FormatException("device_id/reg_number");
                _st.Set("device_id", deviceId).Set("reg_number", reg).Set("dsk_spki_sha256", Codec.Sha256Hex(dsk.Spki));
                var cfgErr = _config.Accept(fd.Obj("config"), _api.ServerNowMs, deviceId);
                if (cfgErr == null) _st.Set("config", _config.Canonical!);
                else Log(LogLevel.Warn, "ro'yxat config rad: " + cfgErr);
                SaveState();
                if (cfgErr == null) OnConfigAccepted();
                _fpAll = fp.FpAll;
                _nextInventoryMs = 0; // config kelgach panel yoqqan bo'limlar bilan darhol to'liq inventar (INVENTORY §8)
                Log(LogLevel.Info, "ro'yxat: " + (fd.BoolOr("created", false) ? "yangi" : "mavjud") + " qurilma");
                InfoChanged?.Invoke();
                _holdUntilMs = 0;
                if (fd.StrOrNull("status") == "quarantined") { _sm.TryMove(CompanionState.Quarantined); return -1; }
                _backoff.Reset();
                return null;
            }
            finally { Array.Clear(secret, 0, secret.Length); }
        }

        private long? RegistrationError(ApiResult r)
        {
            if (r.ErrorCode == "bad_schema" && r.ErrorDetails?.StrOrNull("path") == "$.consent")
            {
                // panel rozilikni ilovada so'raydi (app_short/app_full), lekin ilovada rozilik oynasi yo'q (egasi qarori): ro'yxat yo'q
                Fail("consent_required");
                _sm.TryMove(CompanionState.Unsupported);
                return -1;
            }
            Fail(r.ErrorCode);
            if (BaseUrl.IsTransportFailure(r.Status, r.RetryAfterS)) NoteBaseFailure();
            switch (r.ErrorCode)
            {
                case "tpm_required": _sm.TryMove(CompanionState.NoTpm); return -1;
                case "app_outdated": case "app_version_blocked": case "proto_unsupported": _sm.TryMove(CompanionState.UpdateRequired); return -1;
                case "tpm_untrusted": case "ek_invalid": case "vm_detected": case "os_unsupported": case "attestation_kind_unsupported":
                    _sm.TryMove(CompanionState.Unsupported); return -1;
                case "device_revoked": case "device_blocked": _sm.TryMove(CompanionState.Revoked); return -1;
                case "device_quarantined": case "device_clone_suspect": _sm.TryMove(CompanionState.Quarantined); return -1;
                case "desktop_disabled": _sm.TryMove(CompanionState.Disabled); return 5 * 60_000L;
                case "registration_paused":
                    // panelda ro'yxat vaqtincha to'xtatilgan (503 + Retry-After): uzoq kutish, keyin qayta urinish (DK-REG-PAUSED)
                    _sm.TryMove(CompanionState.Starting);
                    return ClientRules.RegistrationPausedWait(r.RetryAfterS);
                case "clock_skew":
                    if (r.ErrorDetails?.Get("server_time") is JsonValue stv) _api.SetServerTime(stv.AsLong(), Now(), Now());
                    return 1000;
                default:
                {
                    _sm.TryMove(CompanionState.Starting);
                    double u;
                    lock (_hbRand) u = _hbRand.NextDouble();
                    var (d, hold) = ClientRules.RegistrationWait(r.Status, r.RetryAfterS, _backoff.Next(r.RetryAfterS * 1000), u, _o.RegistrationRefusalMinMs);
                    // Server HAR begin/finish urinishini sanaydi (kompyuter/kun va manzil/soat limiti, muvaffaqiyatsizlari ham): serverning rad javobi
                    // (4xx, masalan quote_replay) soniyalar ichida takrorlanmasin — 2026-11-30 da 4 urinish 22 soniyada kunlik limitni yeb qo'ygan.
                    if (hold)
                    {
                        _holdUntilMs = Now() + d; // W3: qo'lda "Qayta ulash" ham shu vaqtgacha kutadi
                    }
                    return d;
                }
            }
        }

        private JsonValue AppObj() => new JsonObject().Set("version", _o.AppVersion).Set("build", _o.Build).Set("platform", _o.Platform).Set("arch", _o.Arch).Set("channel", _o.Bootstrap.Channel).W();

        private static JsonValue TpmInfoObj(TpmInfo t)
        {
            var o = new JsonObject().Set("manufacturer", t.Manufacturer ?? "UNK");
            o.Set("vendor_string", Wire.Display(t.VendorString) is string vs ? JsonValue.Str(vs) : JsonValue.Null);
            o.Set("fw_version", t.FirmwareVersion == null ? JsonValue.Null : JsonValue.Str(t.FirmwareVersion));
            o.Set("spec_revision", t.SpecRevision == null ? JsonValue.Null : JsonValue.Num(t.SpecRevision.Value));
            return o.W();
        }

        private static JsonValue QuoteObj(SignedAttest q)
        {
            var vals = new List<JsonValue>();
            foreach (var v in q.PcrValues) vals.Add(JsonValue.Str(Codec.Hex(v)));
            return new JsonObject().Set("attest", Codec.B64Url(q.Attest)).Set("sig", Codec.B64Url(q.Signature)).Set("pcr_values", JsonValue.Arr(vals)).W();
        }

        private JsonObject CollectWire(TpmInfo tpm, InventorySections sec)
        {
            var raw = InventoryBuilder.BuildRaw(_o.Inventory.Collect(), tpm, sec, _api.ServerNowMs);
            return Wire.ToWire(raw);
        }

        // ------------------------------------------------------------------ config va inventar
        private Rs256Signer Signer => m => _o.Attestor.SignRs256(_o.DskKeyName, m);

        private async Task<long?> FetchConfigAsync(CancellationToken ct)
        {
            var r = await _api.SignedAsync(HttpMethod.Get, "/api/desktop/v1/config", null, DeviceId!, Signer, ct).ConfigureAwait(false);
            if (!r.Ok) return DeviceError(r);
            ApplyConfig(r.Data!);
            return null;
        }

        private void ApplyConfig(JsonObject doc)
        {
            var err = _config.Accept(doc, _api.ServerNowMs, DeviceId);
            if (err != null) { Log(LogLevel.Warn, "config rad: " + err); return; }
            lock (_stLock) { _st.Set("config", _config.Canonical!); SaveState(); }
            var s = _config.Current;
            OnConfigAccepted();
            if (s.FromServer) { try { OriginsAccepted?.Invoke(s.LocalOrigins); } catch (Exception e) when (!(e is OutOfMemoryException)) { Log(LogLevel.Warn, "origins: " + e.GetType().Name); } }
            if (s.MinVersion > Util.AppVersion.Parse(_o.AppVersion)) { _sm.TryMove(CompanionState.UpdateRequired); return; }
            if (s.KillSwitch) _sm.TryMove(CompanionState.Disabled);
            else if (_sm.Current == CompanionState.Disabled) { _sm.TryMove(CompanionState.Starting); Wake(); }
        }

        /// <summary>Mahalliy port: ro'yxatdan o'tgan va config'da Origin bo'lsa ochiq (tasodifiy port, ishlab turganda o'zgarmaydi).</summary>
        private void EnsureLocal()
        {
            if (_local == null) return;
            var s = _config.Effective(_api.ServerNowMs);
            if (DeviceId == null || !s.FromServer || s.LocalOrigins.Count == 0)
            {
                if (_local.Port != 0) { _local.Stop(); Log(LogLevel.Info, "local: yopildi"); }
                return;
            }
            if (_local.Port == 0) _local.Start(s.LocalOrigins);
            else _local.SetOrigins(s.LocalOrigins);
            if (_ws != null && _announcedPort != _local.Port) _ws.Dispose(); // yangi port hello bilan qayta e'lon qilinadi
        }

        private async Task<long?> ReportInventoryAsync(TpmInfo tpm, CancellationToken ct, bool background = false)
        {
            _invOk = false;
            var wire = CollectWire(tpm, InventorySections.FromSettings(_config.Effective(_api.ServerNowMs).Inventory));
            var fp = Fingerprint.Compute(wire);
            // seq qat'iy o'sadi va qayta o'rnatish/holat tiklanishidan keyin ham serverdagidan katta bo'lishi kerak (aks holda nonce_replayed):
            // max(saqlangan + 1, server vaqti ms) - o'sha EK = o'sha device_id, server oldingi o'rnatishning seq'ini eslaydi
            long seq;
            lock (_stLock)
            {
                seq = Math.Max(_st.LongOr("inv_seq", 0) + 1, _api.ServerNowMs);
                _st.Set("inv_seq", seq);
                SaveState();
            }
            var body = new JsonObject().Set("seq", seq).Set("inventory", JsonValue.Obj(wire)).Set("fp", JsonValue.Obj(fp.ToFpObject()));
            var r = await _api.SignedAsync(HttpMethod.Post, "/api/desktop/v1/inventory", body, DeviceId!, Signer, ct).ConfigureAwait(false);
            if (!r.Ok) return background ? BackgroundInventoryError(r) : DeviceError(r);
            _badSig = 0;
            _invOk = true;
            _fpAll = fp.FpAll;
            _tamperRefresh = true; // TAMPER §2: bin_sha256 inventar oralig'ida qayta hisoblanadi
            _nextInventoryMs = _api.ServerNowMs + _config.Effective(_api.ServerNowMs).InventoryIntervalS * 1000L;
            if (r.Data!.StrOrNull("status") == "quarantined") { _sm.TryMove(CompanionState.Quarantined); return -1; }
            return null;
        }

        /// <summary>
        /// Fondagi inventar hisoboti (server so'rovi yoki intent'dan keyingi yangilash) xatosi: kanal tirik, shuning uchun holat Offline'ga o'tmaydi va ovoz
        /// imzolanishi to'xtamaydi. Faqat qurilma holatini o'zgartiradigan javoblar (bekor/karantin/eskirgan) holatga tegadi.
        /// </summary>
        private long? BackgroundInventoryError(ApiResult r)
        {
            switch (r.ErrorCode)
            {
                case "device_revoked": case "device_blocked": case "device_quarantined": case "app_outdated": case "app_version_blocked": case "proto_unsupported":
                case "desktop_disabled": case "device_unknown":
                    return DeviceError(r);
                case "bad_signature":
                    if (++_badSig >= 3) return DeviceError(r);
                    break;
            }
            Log(LogLevel.Warn, "inventar (fon): " + (string.IsNullOrEmpty(r.ErrorCode) ? "status " + r.Status : r.ErrorCode));
            _nextInventoryMs = _api.ServerNowMs + 30_000;
            return null;
        }

        /// <summary>Qurilma so'rovi xatosi -&gt; holat va kechikish.</summary>
        private long DeviceError(ApiResult r)
        {
            Fail(r.ErrorCode);
            if (BaseUrl.IsTransportFailure(r.Status, r.RetryAfterS)) NoteBaseFailure();
            switch (r.ErrorCode)
            {
                case "device_revoked": case "device_blocked": _sm.TryMove(CompanionState.Revoked); return -1;
                case "device_quarantined": _sm.TryMove(CompanionState.Quarantined); return -1;
                case "app_outdated": case "app_version_blocked": case "proto_unsupported": _sm.TryMove(CompanionState.UpdateRequired); return -1;
                case "desktop_disabled": _sm.TryMove(CompanionState.Disabled); return 5 * 60_000L;
                case "device_unknown": Reregister(); return 1000;
                case "bad_signature":
                    // W12: bitta bad_signature ro'yxatni o'chirmaydi (har qayta ro'yxat TPM kvotasini yeydi): 3 ketma-ket bo'lsa
                    if (++_badSig >= 3) { _badSig = 0; Reregister(); return 1000; }
                    return Jitter(2000L * _badSig);
                case "clock_skew":
                    if (r.ErrorDetails?.Get("server_time") is JsonValue stv) _api.SetServerTime(stv.AsLong(), Now(), Now());
                    return 1000;
                default:
                    if (_sm.Current != CompanionState.Starting) _sm.TryMove(CompanionState.Offline);
                    return Jitter(_backoff.Next(r.RetryAfterS * 1000));
            }
        }

        private void Reregister()
        {
            Log(LogLevel.Warn, "qayta ro'yxat");
            lock (_stLock)
            {
                foreach (var k in new[] { "device_id", "reg_number", "config", "dsk_spki_sha256" }) _st = Without(_st, k);
                SaveState();
            }
            _local?.Stop();
            _sm.TryMove(CompanionState.Starting);
            InfoChanged?.Invoke();
        }

        // ------------------------------------------------------------------ WebSocket kanal (PROTOCOL §5)
        private async Task<long> RunChannelAsync(CancellationToken ct)
        {
            WsConnection ws;
            string wsUrl = BaseUrl.Ws(_held.Url);
            Uri? proxy = _o.Proxy?.ProxyFor(new Uri(wsUrl));
            try { ws = await WsClient.ConnectAsync(wsUrl, _api.Pins, _appHeader, ct, proxy).ConfigureAwait(false); }
            catch (Exception e) when (e is IOException || e is System.Net.Sockets.SocketException || e is WsProtocolException || e is System.Security.Authentication.AuthenticationException || e is ObjectDisposedException || e is FormatException || e is TimeoutException)
            {
                // O-6: server protokol/versiyani rad etdi (HTTP 400 proto_unsupported, 426) = terminal "yangilash kerak", qayta urinilmaydi
                if (e is WsUpgradeRejectedException ur && ur.ErrorCode != null && TerminalUpdate(ur.ErrorCode)) return -1;
                // 4xx = server javob berdi (tarmoq/firewall emas): kodi (X-DK-Error yoki tana) va Retry-After bo'yicha harakat
                if (e is WsUpgradeRejectedException u4 && u4.Status >= 400 && u4.Status <= 499 && (u4.ErrorCode != null || u4.Status == 429))
                {
                    string c4 = u4.ErrorCode ?? "rate_limited";
                    Fail(c4);
                    Log(LogLevel.Warn, "ws upgrade rad: " + u4.Status + " " + c4);
                    long w4 = ErrorCodeAction(c4, u4.RetryAfterS * 1000);
                    if (w4 >= 0) _sm.TryMove(CompanionState.Offline);
                    return w4;
                }
                // K9: sabab ajratiladi (ws_dns, ws_timeout, ws_refused, ws_pin_mismatch, ws_proxy_auth, ws_blocked ...)
                Fail("ws_" + NetError.Classify(e, _api.Pins, proxy != null));
                Log(LogLevel.Warn, "ws ulanish: " + NetError.Chain(e) + (proxy != null ? " [proxy]" : ""));
                if (!(e is WsProtocolException)) { NoteBaseFailure(); _o.Proxy?.Invalidate(); }
                _sm.TryMove(CompanionState.Offline);
                return _backoff.Next();
            }
            _ws = ws;
            using (var chan = CancellationTokenSource.CreateLinkedTokenSource(ct))
            using (chan.Token.Register(() => ws.Dispose()))
            {
                try { return await ChannelLoopAsync(ws, chan.Token).ConfigureAwait(false); }
                catch (Exception e) when (e is IOException || e is ObjectDisposedException || e is WsProtocolException || e is TimeoutException || e is JsonException || e is FormatException)
                {
                    int? code = ws.CloseCodeReceived;
                    Log(LogLevel.Warn, "kanal yopildi: " + e.GetType().Name + (code != null ? " " + code.Value.ToString(CultureInfo.InvariantCulture) : ""));
                    return OnClose(code, 0, ws.CloseReasonReceived);
                }
                finally
                {
                    _ws = null;
                    ws.Dispose();
                    CancelOpenOffer(null);
                    if (_sm.Current == CompanionState.Online || _sm.Current == CompanionState.Connecting) _sm.TryMove(CompanionState.Offline);
                }
            }
        }

        private static async Task<string> ReceiveWithTimeout(WsConnection ws, int ms, CancellationToken ct)
        {
            var recv = ws.ReceiveTextAsync(ct);
            var done = await Task.WhenAny(recv, Task.Delay(ms, ct)).ConfigureAwait(false);
            if (done != recv) throw new TimeoutException("kanal javob bermadi");
            return await recv.ConfigureAwait(false) ?? throw new IOException("kanal yopildi");
        }

        private async Task<long> ChannelLoopAsync(WsConnection ws, CancellationToken ct)
        {
            var ch = JsonParser.ParseObject(await ReceiveWithTimeout(ws, 10_000, ct).ConfigureAwait(false));
            if (ch.StrOrNull("t") != "challenge" || ch.Long("proto") != 1) throw new WsProtocolException("challenge kutilgan", 4400);
            _challengeN = ch.Str("n");
            var hello = new JsonObject().Set("t", "hello").Set("proto", 1).Set("device_id", DeviceId!).Set("app", AppObj())
                .Set("cfg_seq", _config.Seq).Set("n", _challengeN).Set("ts", _api.ServerNowMs);
            int port = LocalPort;
            if (port >= 1024) hello.Set("local_port", port); // LOCAL-PORT §2: tasodifiy port imzo ichida e'lon qilinadi
            _announcedPort = port;
            await SendSignedAsync(ws, hello, "ob.dk.ws.hello.v1", ct).ConfigureAwait(false);

            JsonObject ready;
            while (true)
            {
                var f = JsonParser.ParseObject(await ReceiveWithTimeout(ws, 15_000, ct).ConfigureAwait(false));
                if (f.StrOrNull("t") == "ready") { ready = f; break; }
                if (f.StrOrNull("t") == "error" || f.StrOrNull("t") == "bye") return HandleTerminalFrame(f);
                if (f.StrOrNull("t") == "config") HandleFrame(f, ct);
                else throw new WsProtocolException("ready kutilgan", 4400);
            }
            int hb = (int)ready.Long("hb_s");
            if (hb < 5 || hb > 120) throw new WsProtocolException("hb_s", 4400);
            string nNext = ready.Str("n_next");
            _api.SetServerTime(ready.Long("server_time"), Now(), Now());
            _consecutive4401 = 0;
            _baseFailures = 0;
            _backoff.Reset();
            LastError = null;
            _sm.TryMove(CompanionState.Online);
            InfoChanged?.Invoke();
            FlushQueuedDiag();

            long seq = 0;
            var lastAck = DateTime.UtcNow;
            var nextHb = DateTime.UtcNow.AddMilliseconds(NextHbMs(hb));
            Task<string?>? recv = null;
            Task? claimWake = null;
            await MaybePreviewAsync(ws, ct).ConfigureAwait(false);
            await MaybeSendClaimAsync(ws, ct).ConfigureAwait(false);
            while (!ct.IsCancellationRequested)
            {
                recv ??= ws.ReceiveTextAsync(ct);
                claimWake ??= _claimWake.WaitAsync(ct);
                var wait = nextHb - DateTime.UtcNow;
                if (wait < TimeSpan.Zero) wait = TimeSpan.Zero;
                long claimDue = NextClaimDueMs();
                if (claimDue < wait.TotalMilliseconds) wait = TimeSpan.FromMilliseconds(claimDue);
                var done = await Task.WhenAny(recv, Task.Delay(wait, ct), claimWake).ConfigureAwait(false);
                if (done != recv)
                {
                    if (done == claimWake) { claimWake = null; await MaybePreviewAsync(ws, ct).ConfigureAwait(false); }
                    if (NextClaimDueMs() == 0) await MaybeSendClaimAsync(ws, ct).ConfigureAwait(false);
                    if (DateTime.UtcNow < nextHb) continue; // heartbeat vaqti emas
                }
                if (done == recv)
                {
                    var text = await recv.ConfigureAwait(false);
                    recv = null;
                    if (text == null) return OnClose(ws.CloseCodeReceived, 0, ws.CloseReasonReceived);
                    var f = JsonParser.ParseObject(text, 32, WsClient.MaxFrame);
                    string t = f.Str("t");
                    if (t == "hb_ack")
                    {
                        if (f.Long("seq") != seq) throw new WsProtocolException("hb_ack seq", 4400);
                        nNext = f.Str("n_next");
                        lastAck = DateTime.UtcNow;
                        _api.SetServerTime(f.Long("server_time"), Now(), Now());
                        SetVoteBlock(VoteBlockInfo.Parse(f.ObjOrNull("vote_block"))); // yo'q = blok yo'q
                    }
                    else if (t == "bye" || t == "error") return HandleTerminalFrame(f);
                    else
                    {
                        var r = HandleFrame(f, ct);
                        if (r != null) return r.Value;
                    }
                    continue;
                }
                if ((DateTime.UtcNow - lastAck).TotalSeconds > 2 * hb + 1)
                {
                    Fail("hb_timeout");
                    await ws.CloseAsync(1000, CancellationToken.None).ConfigureAwait(false);
                    return _backoff.Next();
                }
                seq++;
                var tamper = CollectTamper();
                var hbDoc = new JsonObject().Set("t", "hb").Set("device_id", DeviceId!).Set("seq", seq).Set("n", nNext).Set("ts", _api.ServerNowMs)
                    .Set("state", _openOffer != null ? "offer_shown" : "idle").Set("fp_all", _fpAll ?? new string('0', 64));
                if (tamper != null) hbDoc.Set("tamper", JsonValue.Obj(tamper.ToJson()));
                await SendSignedAsync(ws, hbDoc, "ob.dk.hb.v1", ct).ConfigureAwait(false);
                nextHb = DateTime.UtcNow.AddMilliseconds(NextHbMs(hb));
            }
            return 0;
        }

        /// <summary>TAMPER §6.1: keyingi heartbeat hb_s * 1000 * U ms, U ~ [0.80, 1.00]. hb_ack kutish (2*hb_s) o'zgarmaydi.</summary>
        private long NextHbMs(int hbS)
        {
            double u;
            lock (_hbRand) u = _hbRand.NextDouble();
            return HeartbeatJitter.NextMs(hbS, u);
        }

        private async Task SendSignedAsync(WsConnection ws, JsonObject doc, string label, CancellationToken ct)
        {
            var sig = _o.Attestor.SignRs256(_o.DskKeyName, CanonicalJson.Message(label, doc));
            doc.Set("sig", Codec.B64Url(sig));
            await ws.SendTextAsync(CanonicalJson.Encode(JsonValue.Obj(doc)), ct).ConfigureAwait(false);
        }

        private long HandleTerminalFrame(JsonObject f)
        {
            if (f.StrOrNull("t") == "bye")
            {
                long ra = f.LongOr("retry_after_s", 0) * 1000;
                string reason = f.StrOrNull("reason") ?? "";
                Log(LogLevel.Info, "bye: " + reason);
                if (reason == "replaced") return 60_000;
                return ra > 0 ? ra : _backoff.Next();
            }
            string code = f.StrOrNull("code") ?? "error";
            Fail(code);
            return ErrorCodeAction(code, f.LongOr("retry_after_s", 0) * 1000);
        }

        private long ErrorCodeAction(string code, long retryMs)
        {
            switch (code)
            {
                case "device_revoked": case "device_blocked": _sm.TryMove(CompanionState.Revoked); return -1;
                case "device_quarantined": _sm.TryMove(CompanionState.Quarantined); return -1;
                case "app_outdated": case "app_version_blocked": case "proto_unsupported": _sm.TryMove(CompanionState.UpdateRequired); return -1;
                case "desktop_disabled": _sm.TryMove(CompanionState.Disabled); return 5 * 60_000L;
                case "device_unknown": Reregister(); return 1000;
                default: return Jitter(_backoff.Next(retryMs));
            }
        }

        /// <summary>
        /// O-6: proto_unsupported / app_outdated / app_version_blocked = UpdateRequired (DK `Outdated`), qaytaradi true. Bu holatda tsikl
        /// kutadi (-1): faqat imzolangan config / versiya o'zgarsa yoki foydalanuvchi "Qayta ulash" (Reconnect) bosganda qayta tekshiradi.
        /// </summary>
        private bool TerminalUpdate(string code)
        {
            if (code != "proto_unsupported" && code != "app_outdated" && code != "app_version_blocked") return false;
            Fail(code);
            _sm.TryMove(CompanionState.UpdateRequired);
            return true;
        }

        /// <summary>Yopish kodlari (PROTOCOL §5.5). reason = yopish sababi matni (1008/4400 + "proto_unsupported" = yangilash, qayta urinish yo'q).</summary>
        private long OnClose(int? code, long retryMs, string reason = "")
        {
            if (reason == "proto_unsupported" && TerminalUpdate(reason)) return -1;
            switch (code)
            {
                case 4003: Fail("device_revoked"); _sm.TryMove(CompanionState.Revoked); return -1;
                case 4009: Fail("replaced"); return 60_000;
                case 4026: Fail("app_outdated"); _sm.TryMove(CompanionState.UpdateRequired); return -1;
                case 4027: Fail("app_version_blocked"); _sm.TryMove(CompanionState.UpdateRequired); return -1;
                case 4029: Fail("rate_limited"); return _backoff.Next(Math.Max(retryMs, 30_000));
                case 4030: Fail("device_quarantined"); _sm.TryMove(CompanionState.Quarantined); return -1;
                // 4050: kill-switch yoki admin sessiyani uzdi (DK-SRV-1): darhol emas, backoff bilan (kamida 30 s)
                case 4050: Fail("session_stopped"); return Math.Max(_backoff.Next(retryMs), 30_000L);
                case 4401:
                    Fail("auth_4401");
                    if (++_consecutive4401 >= 3) { _consecutive4401 = 0; Reregister(); }
                    return 1000;
                case 4404: Fail("device_unknown"); Reregister(); return 1000;
                case 4408: return 0;
                default: return _backoff.Next(retryMs);
            }
        }

        /// <summary>Server freymlari. Qaytaradi: kanalni tark etish kechikishi yoki null (davom).</summary>
        private long? HandleFrame(JsonObject f, CancellationToken ct)
        {
            long now = _api.ServerNowMs;
            switch (f.Str("t"))
            {
                case "vote_offer":
                {
                    var offer = f.Obj("offer");
                    var err = _verifier.Verify(offer, ServerDocVerifier.LabelOffer, "dk-vote-offer-1", now);
                    if (err == null && offer.Str("device_id") != DeviceId) err = "device";
                    if (err == null && offer.Long("expires_at") <= now) err = "expired";
                    if (err == null && !offer.Str("intent_url").StartsWith("/api/desktop/v1/vote/intent/", StringComparison.Ordinal)) err = "url";
                    if (err != null) { Log(LogLevel.Warn, "offer rad: " + err); return null; }
                    if (_openOffer != null) { Log(LogLevel.Warn, "offer: oldingisi hali imzolanmoqda"); return null; }
                    var exp = DateTimeOffset.FromUnixTimeMilliseconds(offer.Long("expires_at") - _api.OffsetMs).UtcDateTime;
                    var req = new VoteRequest(offer, exp);
                    _openOffer = req;
                    _cancelledOffer = null;
                    InfoChanged?.Invoke();
                    // OYNASIZ: foydalanuvchi ovozni saytda bosgan; ilova faqat TPM bilan imzolaydi (PROTOCOL §2.6, §6.1-5)
                    _ = Task.Run(async () =>
                    {
                        try { await SendIntentAsync(req, ct).ConfigureAwait(false); }
                        catch (Exception e) when (!(e is OutOfMemoryException)) { Fail("intent:" + e.GetType().Name); Log(LogLevel.Error, "intent: " + e.GetType().Name); }
                        finally { if (ReferenceEquals(_openOffer, req)) _openOffer = null; InfoChanged?.Invoke(); }
                    });
                    return null;
                }
                case "offer_cancel":
                    CancelOpenOffer(f.StrOrNull("offer_id"));
                    return null;
                case "config":
                    ApplyConfig(f.Obj("config"));
                    if (_sm.Current == CompanionState.UpdateRequired || _sm.Current == CompanionState.Disabled) return _sm.Current == CompanionState.Disabled ? 5 * 60_000L : -1;
                    return null;
                case "revoke":
                {
                    var doc = f.Obj("revoke");
                    var err = _verifier.Verify(doc, ServerDocVerifier.LabelRevoke, "dk-revoke-1", now);
                    if (err == null && (doc.Str("device_id") != DeviceId || doc.Str("n") != _challengeN)) err = "binding";
                    if (err != null) { Log(LogLevel.Warn, "revoke rad: " + err); return null; }
                    string reason = doc.Str("reason");
                    Fail(reason);
                    if (reason == "quarantined") { _sm.TryMove(CompanionState.Quarantined); return -1; }
                    if (reason == "kill_switch") { _sm.TryMove(CompanionState.Disabled); return 5 * 60_000L; }
                    _sm.TryMove(CompanionState.Revoked);
                    return -1;
                }
                case "update_required":
                    // himoya: freymdagi min_version bizning versiyamizdan past/teng bo'lsa majburiy yangilanish emas (server xatosi): e'tiborsiz
                    if (!VersionPolicy.FrameDemandsUpdate(f.StrOrNull("min_version"), _o.AppVersion)) { Log(LogLevel.Warn, "update_required freymi e'tiborsiz: min_version <= joriy"); return null; }
                    Fail("app_outdated");
                    WakeUpdate(); // PROTOCOL §4.5: update_required olganda update/check
                    _ = Task.Run(async () =>
                    {
                        var v = await _api.GetAsync(VersionQuery(), ct).ConfigureAwait(false);
                        if (v.Ok && v.Data != null) CheckRelease(v.Data);
                    });
                    _sm.TryMove(CompanionState.UpdateRequired);
                    return -1;
                case "inventory_request":
                    KickInventory(ct);
                    return null;
                case "link_preview_ack":
                    OnPreviewAck(f);
                    return null;
                case "link_claim_ack":
                {
                    string id = f.Str("link_id"), res = f.Str("result");
                    lock (_claimLock) if (_claimInFlight != null && _claimInFlight.Value.linkId == id) _claimInFlight = null;
                    LastLinkClaim = res == "linked" ? "linked" : "failed/" + (f.StrOrNull("code") ?? "error") + (f.StrOrNull("reason") is string rs ? "/" + rs : "");
                    Log(LogLevel.Info, "link_claim_ack: " + LastLinkClaim); // rad ulanishni yopmaydi; faqat tray holati
                    InfoChanged?.Invoke();
                    try { _claimWake.Release(); } catch (SemaphoreFullException) { }
                    return null;
                }
                default:
                    Log(LogLevel.Info, "noma'lum freym e'tiborsiz: " + f.Str("t")); // spec README: oldinga moslik
                    return null;
            }
        }

        private void KickInventory(CancellationToken ct)
        {
            _nextInventoryMs = 0;
            _ = Task.Run(async () =>
            {
                // W1: fon hisoboti o'zining qayta urinishi bor (2 s, 10 s, 30 s) va holat mashinasiga tegmaydi
                int[] waits = { 2000, 10000, 30000 };
                for (int i = 0; i <= waits.Length && !ct.IsCancellationRequested; i++)
                {
                    try
                    {
                        await ReportInventoryAsync(_o.Attestor.Probe(), ct, background: true).ConfigureAwait(false);
                        if (_invOk) return;
                    }
                    catch (OperationCanceledException) { return; }
                    catch (Exception e) when (!(e is OutOfMemoryException)) { Log(LogLevel.Warn, "inventar: " + e.GetType().Name); }
                    if (i < waits.Length) { try { await Task.Delay(waits[i], ct).ConfigureAwait(false); } catch (OperationCanceledException) { return; } }
                }
            });
        }

        private void CancelOpenOffer(string? offerId)
        {
            var o = _openOffer;
            if (o == null || (offerId != null && o.OfferId != offerId)) return;
            _cancelledOffer = o.OfferId;
        }

        // ------------------------------------------------------------------ ovoz intent (PROTOCOL §6, CRYPTO §6.5): oynasiz
        /// <summary>Intent hujjatini quradi (testlanadi). Ilova faqat tasdiqlaydi (approve = true): rad etish tugmasi yo'q.</summary>
        internal JsonObject BuildIntent(JsonObject offer, long ts) => new JsonObject()
            .Set("typ", "dk-vote-intent-1").Set("offer_id", offer.Str("offer_id")).Set("device_id", DeviceId!)
            .Set("initiative_id", offer.Str("initiative_id")).Set("season_id", offer.Str("season_id")).Set("n", offer.Str("n"))
            .Set("ts", ts).Set("approve", true).Set("fp_all", _fpAll ?? new string('0', 64)).Set("app_version", _o.AppVersion);

        private async Task SendIntentAsync(VoteRequest req, CancellationToken ct)
        {
            if (_sm.Current != CompanionState.Online) { Fail("device_offline"); return; }
            if (_cancelledOffer == req.OfferId || DateTime.UtcNow >= req.ExpiresUtc) { Log(LogLevel.Info, "intent: offer bekor/muddati o'tgan"); return; }
            var intent = BuildIntent(req.Offer, _api.ServerNowMs);
            var tamper = CollectTamper();
            if (tamper != null) intent.Set("tamper", JsonValue.Obj(tamper.ToJson())); // imzo qamrovida (TAMPER §2)
            var pcrs = new[] { 0, 1, 2, 3, 4, 5, 6, 7 };
            var quote = _o.Attestor.Quote(_o.AkKeyName, Registration.VoteQualifyingData(intent), pcrs);
            var sig = _o.Attestor.SignRs256(_o.DskKeyName, CanonicalJson.Message(Registration.LabelVote, intent));
            intent.Set("sig", Codec.B64Url(sig));
            if (_cancelledOffer == req.OfferId) { Log(LogLevel.Info, "intent: offer bekor qilindi"); return; }
            var body = new JsonObject().Set("intent", JsonValue.Obj(intent)).Set("quote", QuoteObj(quote));
            // W6: tarmoq xatosi / 5xx bo'lsa xuddi shu intent offer muddati ichida 2 marta qayta yuboriladi (PROTOCOL §4 r.12: takror xavfsiz, oldingi natija qaytadi)
            var r = await _api.SignedAsync(HttpMethod.Post, req.Offer.Str("intent_url"), body, DeviceId!, Signer, ct).ConfigureAwait(false);
            for (int attempt = 0; !r.Ok; attempt++)
            {
                int? delay = ClientRules.IntentRetryDelayMs(r.Status, attempt, DateTime.UtcNow.Ticks / TimeSpan.TicksPerMillisecond,
                    req.ExpiresUtc.Ticks / TimeSpan.TicksPerMillisecond, _cancelledOffer == req.OfferId);
                if (delay == null) break;
                await Task.Delay(delay.Value, ct).ConfigureAwait(false);
                r = await _api.SignedAsync(HttpMethod.Post, req.Offer.Str("intent_url"), body, DeviceId!, Signer, ct).ConfigureAwait(false);
            }
            if (!r.Ok)
            {
                Fail(r.ErrorCode);
                LastIntentStatus = "error/" + r.ErrorCode;
                if (r.ErrorCode == "device_quarantined") _sm.TryMove(CompanionState.Quarantined);
                if (r.ErrorCode == "tamper_blocked") SetVoteBlock(VoteBlockInfo.Parse(r.ErrorDetails) ?? new VoteBlockInfo(Array.Empty<string>(), _api.ServerNowMs + 3_600_000L));
                if (r.ErrorCode == "offer_mismatch" && r.ErrorDetails?.StrOrNull("reason") == "inventory_stale") KickInventory(ct); // E39
                return;
            }
            var d = r.Data!;
            LastIntentStatus = d.StrOrNull("status") + "/" + d.StrOrNull("next");
            Log(LogLevel.Info, "intent: " + LastIntentStatus);
            InfoChanged?.Invoke();
        }

        // ------------------------------------------------------------------ url_scheme ulash (PROTOCOL §4.4, LOCAL-PORT §8)
        /// <summary>
        /// Tray (pipe) uzatgan obvote://link URL. URL ishonchsiz: §8.3 qoidasi bilan faqat link_id + challenge olinadi; config'da
        /// link_url_scheme yoqilmagan bo'lsa yoki URL yaroqsiz bo'lsa e'tiborsiz (sabab faqat jurnalga). Oyna ochilmaydi, brauzerga hech narsa qaytmaydi.
        /// </summary>
        public void SubmitLinkUrl(string url)
        {
            var r = LinkUrl.Parse(url, TrustedBases());
            if (r.Action != "claim")
            {
                Log(LogLevel.Info, "obvote URL e'tiborsiz: " + r.Reason);
                NoteLinkRejected(r.Reason == "base_mismatch" ? ReasonCodes.LinkBase : ReasonCodes.LinkBad);
                return;
            }
            if (!_config.Effective(_api.ServerNowMs).LinkUrlScheme) { Log(LogLevel.Info, "obvote URL e'tiborsiz: link_url_scheme o'chiq"); NoteLinkRejected(ReasonCodes.LinkBad); return; }
            lock (_claimLock)
            {
                _pendingClaim = (r.LinkId!, r.Challenge!, Now()); _claimApproved = false;
                _acctHint = ""; _previewSent = _previewResolved = false; _askTtlMs = ClaimTtlMs;
            }
            Interlocked.Increment(ref _linkAskSeq);
            Log(LogLevel.Info, "obvote URL: ko'rsatkich so'raladi, so'ng foydalanuvchi tasdig'i kutiladi");
            try { _claimWake.Release(); } catch (SemaphoreFullException) { }
            InfoChanged?.Invoke();
        }

        /// <summary>Tasdiq kutilmoqda: kutayotgan da'vo bor, tasdiqlanmagan va muddati (ClaimTtlMs) o'tmagan. Muddati o'tgan so'rov jimgina tashlanadi.</summary>
        private bool LinkAsking()
        {
            lock (_claimLock)
            {
                if (_pendingClaim == null || _claimApproved) return false;
                long age = Now() - _pendingClaim.Value.atMs;
                if (age > _askTtlMs) { _pendingClaim = null; _acctHint = ""; return false; }
                // ko'rsatkich javobi kelguncha (yoki 2 s o'tguncha) tasdiq so'ralmaydi: "…1234" bilan ko'rinadi, kechiksa ko'rsatkichsiz
                return _previewResolved || age >= PreviewWaitMs;
            }
        }

        /// <summary>Foydalanuvchi qarori (tray menyu). Tasdiq = da'vo endi yuboriladi; rad = hech narsa yuborilmaydi.</summary>
        public void DecideLink(bool approve)
        {
            if (!LinkAsking()) return;
            lock (_claimLock)
            {
                _acctHint = "";
                if (!approve) { _pendingClaim = null; Log(LogLevel.Info, "obvote URL: foydalanuvchi rad etdi"); }
                else
                {
                    _claimApproved = true;
                    var p = _pendingClaim!.Value; _pendingClaim = (p.linkId, p.challenge, Now()); // yuborish muddati tasdiqdan boshlanadi
                    Log(LogLevel.Info, "obvote URL: foydalanuvchi tasdiqladi, link_claim navbatda");
                }
            }
            if (approve) { try { _claimWake.Release(); } catch (SemaphoreFullException) { } }
            InfoChanged?.Invoke();
        }

        /// <summary>Barcha ishonchli manzillar (bir server): halqa, joriy, kutayotgan va config base bloki (url, next.url).</summary>
        internal List<string> TrustedBases()
        {
            var l = new List<string>();
            foreach (var t in Ring()) l.Add(t.Url);
            l.Add(_held.Url);
            if (_pendingBase != null) l.Add(_pendingBase.Url);
            var blk = _config.Current.Base;
            if (blk != null)
            {
                var u = blk.StrOrNull("url"); if (u != null) l.Add(u);
                var nu = blk.ObjOrNull("next")?.StrOrNull("url"); if (nu != null) l.Add(nu);
            }
            return l;
        }

        private volatile string _linkErr = "";
        private long _linkErrAtMs;
        private int _linkErrSeq;
        public const long LinkErrShowMs = 120_000;

        /// <summary>Havola rad etildi: jim qolmaslik uchun tray bildirishnoma ko'rsatadi (kod faqat, URL/qiymat yo'q).</summary>
        private void NoteLinkRejected(string code)
        {
            _linkErr = code;
            _linkErrAtMs = Now();
            Interlocked.Increment(ref _linkErrSeq);
            InfoChanged?.Invoke();
        }

        /// <summary>W5: tasdiqdan oldin BIR marta link_preview (imzosiz) yuboradi; javob 2 s ichida kelmasa ko'rsatkichsiz davom etiladi.</summary>
        private async Task MaybePreviewAsync(WsConnection ws, CancellationToken ct)
        {
            string id;
            lock (_claimLock)
            {
                if (_pendingClaim == null || _claimApproved || _previewSent) return;
                if (!_config.Effective(_api.ServerNowMs).LinkUrlScheme) return;
                _previewSent = true; _previewSentMs = Now();
                id = _pendingClaim.Value.linkId;
            }
            await ws.SendTextAsync(CanonicalJson.Encode(JsonValue.Obj(new JsonObject().Set("t", "link_preview").Set("link_id", id))), ct).ConfigureAwait(false);
            Log(LogLevel.Info, "link_preview yuborildi");
        }

        private void OnPreviewAck(JsonObject f)
        {
            bool dropped = false;
            lock (_claimLock)
            {
                if (_pendingClaim == null || _claimApproved || f.Str("link_id") != _pendingClaim.Value.linkId) return;
                string? hint = f.StrOrNull("acct_hint"), err = f.StrOrNull("error");
                if ((hint == null) == (err == null)) return; // aynan bittasi bo'lishi shart; noto'g'ri javob = ko'rsatkichsiz
                if (hint != null)
                {
                    if (hint.Length < 1 || hint.Length > 6 || !System.Text.RegularExpressions.Regex.IsMatch(hint, "^[0-9A-Za-z]+$")) return;
                    _acctHint = hint;
                    long ex = f.Has("expires_in") ? f.Long("expires_in") : 60;
                    if (ex < 0 || ex > 600) ex = 60;
                    _askTtlMs = Math.Min(ClaimTtlMs, ex * 1000);
                }
                else if (err != "rate_limited") { _pendingClaim = null; dropped = true; } // link_gone/used/expired: da'vo ham muvaffaqiyatsiz bo'lardi
                _previewResolved = true;
            }
            if (dropped) NoteLinkRejected(ReasonCodes.LinkBad);
            InfoChanged?.Invoke();
        }

        /// <summary>Kanal ichida: shart bajarilsa link_claim freymini imzolab yuboradi (bir vaqtda bitta, 3 s da ko'pi bilan bitta).</summary>
        private async Task MaybeSendClaimAsync(WsConnection ws, CancellationToken ct)
        {
            (string linkId, string challenge, long atMs) c;
            long now = Now();
            string? reg = RegNumber;
            lock (_claimLock)
            {
                if (_pendingClaim == null || !_claimApproved) return;
                if (now - _pendingClaim.Value.atMs > ClaimTtlMs) { _pendingClaim = null; Log(LogLevel.Info, "link_claim: URL eskirdi"); NoteLinkRejected(ReasonCodes.LinkBad); return; }
                if (_claimInFlight != null && now - _claimInFlight.Value.sentMs < ClaimAckTimeoutMs) return;
                if (now - _lastClaimSentMs < ClaimMinIntervalMs) return;
                if (!_config.Effective(_api.ServerNowMs).LinkUrlScheme || reg == null) { _pendingClaim = null; return; }
                c = _pendingClaim.Value;
                _pendingClaim = null;
                _claimInFlight = (c.linkId, now);
                _lastClaimSentMs = now;
            }
            var doc = LinkUrl.ClaimDoc(c.linkId, c.challenge, reg, _api.ServerNowMs);
            var sig = _o.Attestor.SignRs256(_o.DskKeyName, CanonicalJson.Message(LinkUrl.LabelClaim, doc));
            doc.Set("t", "link_claim").Set("sig", Codec.B64Url(sig));
            await ws.SendTextAsync(CanonicalJson.Encode(JsonValue.Obj(doc)), ct).ConfigureAwait(false);
            Log(LogLevel.Info, "link_claim yuborildi");
        }

        /// <summary>Keyingi da'vo qachon yuborilishi mumkin (ms); kutayotgan da'vo yo'q = long.MaxValue.</summary>
        private long NextClaimDueMs()
        {
            lock (_claimLock)
            {
                if (_pendingClaim == null || !_claimApproved) return long.MaxValue;
                long due = Math.Max(_lastClaimSentMs + ClaimMinIntervalMs, _claimInFlight != null ? _claimInFlight.Value.sentMs + ClaimAckTimeoutMs : 0);
                return Math.Max(0, due - Now());
            }
        }

        // ------------------------------------------------------------------ ILocalHost (LOCAL-PORT §5)
        string ILocalHost.Version => _o.AppVersion;

        /// <summary>Mahalliy port status javobi (sayt "Tekshirish" sahifasi): faqat holat va sabab kodi, maxfiy ma'lumotsiz.</summary>
        public JsonObject LocalStatus() => new JsonObject().Set("t", "status").Set("state", StateMachine.Code(_sm.Current)).Set("dk", ReasonCode).Set("version", _o.AppVersion);

        /// <summary>Sayt challenge'i: ro'yxatdan o'tgan va onlayn bo'lsa DSK bilan imzolanadi (oynasiz).</summary>
        public Task<(JsonObject? result, string? error)> SignLinkAsync(string challenge)
        {
            if (_tpmUsable == false) return Task.FromResult<(JsonObject?, string?)>((null, "no_tpm"));
            string? dev = DeviceId;
            if (dev == null || _sm.Current != CompanionState.Online) return Task.FromResult<(JsonObject?, string?)>((null, "not_ready"));
            return Task.Run<(JsonObject?, string?)>(() =>
            {
                try
                {
                    long ts = _api.ServerNowMs;
                    var doc = Registration.LinkDoc(dev, challenge, ts);
                    var sig = _o.Attestor.SignRs256(_o.DskKeyName, CanonicalJson.Message(Registration.LabelLink, doc));
                    return (new JsonObject().Set("t", "link_result").Set("device_id", dev).Set("ts", ts).Set("sig", Codec.B64Url(sig)), null);
                }
                catch (Exception e) when (!(e is OutOfMemoryException))
                {
                    Log(LogLevel.Warn, "link imzo: " + e.GetType().Name);
                    return (null, "not_ready");
                }
            });
        }

        // ------------------------------------------------------------------ holat saqlash
        private void LoadState()
        {
            try
            {
                var s = _o.Store.Read(StoreName);
                if (s != null) _st = JsonParser.ParseObject(s);
            }
            catch (JsonException) { _st = new JsonObject(); }
            if (_o.Store is SealedStore ss && ss.Tampered) Log(LogLevel.Warn, "mahalliy holat buzilgan/ko'chirilgan: tashlandi, serverdan qayta olinadi");
            var held = BaseTarget.FromJson(_st.ObjOrNull("base"));
            if (held != null && BaseUrl.Check(held.Url, null, _o.Bootstrap.Prod, _o.Bootstrap.DevAllowHttp) == "ok" && (held.IsHttp || held.Pins.Count >= 1 || held.Url == _boot.Url))
                _held = held;
            var lg = BaseTarget.FromJson(_st.ObjOrNull("last_good"));
            if (lg != null && BaseUrl.Check(lg.Url, null, _o.Bootstrap.Prod, _o.Bootstrap.DevAllowHttp) == "ok" && (lg.IsHttp || lg.Pins.Count >= 1)) _lastGood = lg;
            var cfg = _st.StrOrNull("config");
            if (cfg != null)
            {
                try { _config.Accept(JsonParser.ParseObject(cfg), Now(), DeviceId); }
                catch (JsonException) { }
            }
        }

        private void SaveState()
        {
            try { _o.Store.Write(StoreName, JsonWriter.Write(_st)); }
            catch (IOException e) { Log(LogLevel.Error, "holat saqlanmadi: " + e.GetType().Name); }
            catch (UnauthorizedAccessException e) { Log(LogLevel.Error, "holat saqlanmadi: " + e.GetType().Name); }
        }

        private static JsonObject Without(JsonObject o, string key)
        {
            var n = new JsonObject();
            foreach (var kv in o.Items) if (kv.Key != key) n.Set(kv.Key, kv.Value);
            return n;
        }

        private long Now() => (_o.LocalNowMs ?? (() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()))();

        private void Fail(string? code)
        {
            LastError = code;
            if (code != null) Log(LogLevel.Warn, "xato: " + code);
            InfoChanged?.Invoke();
        }

        private void Log(LogLevel l, string m) => _o.Log.Write(l, m);

        public void Dispose()
        {
            Stop();
            _local?.Dispose();
            _api.Dispose();
            _wake.Dispose();
            _updWake.Dispose();
        }
    }

    internal static class JsonObjectWrap
    {
        public static JsonValue W(this JsonObject o) => JsonValue.Obj(o);
    }
}
