using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
using ObCompanion.Core.Ipc;
using ObCompanion.Core.Platform;

namespace ObCompanion.Windows
{
    /// <summary>
    /// Xizmat tomoni named pipe (\\.\pipe\ObOvoz-v1): egasi SYSTEM, DACL = SYSTEM + Administrators to'liq, INTERACTIVE foydalanuvchilar
    /// o'qish/yozish (yangi instansiya yaratish huquqisiz), NETWORK taqiq, masofaviy mijozlar rad. W-04: birinchi instansiya
    /// FILE_FLAG_FIRST_PIPE_INSTANCE bilan (nom oldindan egallangan bo'lsa yaratilmaydi: begona pipe'ga qo'shilmaymiz); keyingilari faqat
    /// bizning instansiya tirik paytda yaratiladi (nom hech qachon bo'sh qolmaydi). Har ulanishda bitta qator so'rov -&gt; bitta qator javob.
    /// </summary>
    public sealed class PipeHost : IDisposable
    {
        private readonly PipeProtocol _proto;
        private readonly ILog _log;
        private readonly CancellationTokenSource _cts = new CancellationTokenSource();
        private readonly object _gate = new object();
        private int _live;
        private Task? _loop;

        public PipeHost(IPipeTarget target, ILog log)
        {
            _proto = new PipeProtocol(target);
            _log = log;
        }

        /// <summary>SDDL: egasi SYSTEM (SYSTEM sifatida ishlaganda; dev konsolda joriy foydalanuvchi), NU taqiq, SY/BA to'liq, IU o'qish/yozish.</summary>
        public static string Sddl(bool system)
            => (system ? "O:SYG:SY" : "") + "D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;IU)";

        public static PipeSecurity Security()
        {
            var ps = new PipeSecurity();
            ps.SetSecurityDescriptorSddlForm(Sddl(SecureDirectory.IsSystem()));
            return ps;
        }

        public void Start() => _loop = Task.Run(() => Loop(_cts.Token));

        private NamedPipeServerStream Create()
        {
            lock (_gate)
            {
                bool first = _live == 0;
                var h = PipeNative.Create(PipeProtocol.PipeName + DevInstance.Suffix, first, Sddl(SecureDirectory.IsSystem()));
                var s = new NamedPipeServerStream(PipeDirection.InOut, true, false, h);
                _live++;
                return s;
            }
        }

        private void Release(NamedPipeServerStream s)
        {
            lock (_gate)
            {
                s.Dispose();
                _live--;
            }
        }

        private async Task Loop(CancellationToken ct)
        {
            NamedPipeServerStream? s = null;
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    if (s == null) s = Create();
                    await s.WaitForConnectionAsync(ct).ConfigureAwait(false);
                    var srv = s;
                    // keyingi instansiya ulangan instansiya hali tirik paytda yaratiladi: nom hech qachon bo'shamaydi
                    s = null;
                    try { s = Create(); }
                    catch (IOException e) { _log.Write(LogLevel.Warn, "pipe: keyingi instansiya " + e.GetType().Name); }
                    catch (UnauthorizedAccessException e) { _log.Write(LogLevel.Warn, "pipe: keyingi instansiya " + e.GetType().Name); }
                    _ = Task.Run(() => Serve(srv));
                }
                catch (OperationCanceledException) { break; }
                catch (IOException e)
                {
                    if (s != null) Release(s);
                    s = null;
                    _log.Write(LogLevel.Warn, "pipe: " + e.GetType().Name);
                    await Delay(1000, ct).ConfigureAwait(false);
                }
                catch (UnauthorizedAccessException)
                {
                    if (s != null) Release(s);
                    s = null;
                    _log.Write(LogLevel.Warn, "pipe: nom band (begona instansiya)");
                    await Delay(5000, ct).ConfigureAwait(false);
                }
            }
            if (s != null) Release(s);
        }

        private static async Task Delay(int ms, CancellationToken ct)
        {
            try { await Task.Delay(ms, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { }
        }

        private async Task Serve(NamedPipeServerStream s)
        {
            try
            {
                using (var to = new CancellationTokenSource(2000))
                using (to.Token.Register(() => s.Dispose()))
                {
                    try
                    {
                        // W1: pipe mijozi = shu o'rnatilgan ObOvoz.exe (Program Files, faqat Administrators yoza oladi). Boshqa dastur (IU huquqi) so'rov yubora olmaydi.
                        var (callerOk, callerWhy) = PipeNative.ClientIsSelfImage(s.SafePipeHandle);
                        if (!callerOk)
                        {
                            _log.Write(LogLevel.Warn, "pipe: rad " + callerWhy);
                            var deny = Encoding.UTF8.GetBytes(PipeProtocol.ErrorLine("forbidden") + (char)10);
                            await s.WriteAsync(deny, 0, deny.Length).ConfigureAwait(false);
                            await s.FlushAsync().ConfigureAwait(false);
                            s.WaitForPipeDrain();
                            return;
                        }
                        var line = await ReadLine(s, PipeProtocol.MaxRequest + 2).ConfigureAwait(false);
                        var resp = Encoding.UTF8.GetBytes(_proto.Handle(line) + "\n");
                        await s.WriteAsync(resp, 0, resp.Length).ConfigureAwait(false);
                        await s.FlushAsync().ConfigureAwait(false);
                        s.WaitForPipeDrain();
                    }
                    catch (IOException) { }
                    catch (ObjectDisposedException) { }
                    catch (InvalidOperationException) { }
                }
            }
            finally { Release(s); }
        }

        internal static async Task<string?> ReadLine(Stream s, int max)
        {
            var buf = new byte[max];
            int n = 0;
            while (n < max)
            {
                int r = await s.ReadAsync(buf, n, 1).ConfigureAwait(false);
                if (r == 0) break;
                if (buf[n] == (byte)'\n') return Encoding.UTF8.GetString(buf, 0, n);
                n++;
            }
            return n >= max ? null : Encoding.UTF8.GetString(buf, 0, n);
        }

        public void Dispose()
        {
            _cts.Cancel();
            try { _loop?.Wait(2000); }
            catch (AggregateException) { }
            _cts.Dispose();
        }
    }

    /// <summary>
    /// Tray / --url tomoni. W-04: SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION (server mijozni impersonatsiya qila olmaydi) va
    /// ulangandan keyin server haqiqiy xizmat ekani tekshiriladi: pipe obyekti egasi SYSTEM (oddiy foydalanuvchi SYSTEM egali obyekt
    /// yarata olmaydi), server sessiyasi 0, server PID'ining obrazi (ochish mumkin bo'lsa) shu exe. Mos kelmasa hech narsa yuborilmaydi.
    /// </summary>
    public static class PipeClient
    {
        public static PipeStatus? Call(string op, int timeoutMs = 1500) => Send(PipeProtocol.Request(op), timeoutMs);

        /// <summary>obvote://link URL ni xizmatga uzatadi (natija brauzerga qaytmaydi).</summary>
        public static PipeStatus? Link(string url, int timeoutMs = 1500) => Send(PipeProtocol.LinkRequest(url), timeoutMs);

        private static PipeStatus? Send(string request, int timeoutMs)
        {
            try
            {
                using (var c = new NamedPipeClientStream(".", PipeProtocol.PipeName + DevInstance.Suffix, PipeDirection.InOut, PipeOptions.None, TokenImpersonationLevel.Identification))
                {
                    c.Connect(timeoutMs);
                    if (!PipeNative.ServerIsService(c.SafePipeHandle)) return null;
                    var req = Encoding.UTF8.GetBytes(request + "\n");
                    c.Write(req, 0, req.Length);
                    c.Flush();
                    var t = PipeHost.ReadLine(c, PipeProtocol.MaxResponse + 2);
                    if (!t.Wait(timeoutMs)) return null;
                    return t.Result == null ? null : PipeStatus.Parse(t.Result);
                }
            }
            catch (TimeoutException) { return null; }
            catch (IOException) { return null; }
            catch (UnauthorizedAccessException) { return null; }
            catch (AggregateException) { return null; }
        }
    }

    internal static class PipeNative
    {
        private const uint PipeAccessDuplex = 0x3, FileFlagOverlapped = 0x40000000, FileFlagFirstPipeInstance = 0x00080000;
        private const uint PipeTypeByte = 0, PipeRejectRemoteClients = 0x8;
        private const uint ProcessQueryLimitedInformation = 0x1000;

        /// <summary>CreateNamedPipeW (overlapped, faqat lokal mijozlar, maks 4 instansiya); first = FILE_FLAG_FIRST_PIPE_INSTANCE.</summary>
        internal static SafePipeHandle Create(string name, bool first, string sddl)
        {
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out IntPtr sd, IntPtr.Zero))
                throw new IOException("sddl " + Marshal.GetLastWin32Error().ToString(System.Globalization.CultureInfo.InvariantCulture));
            try
            {
                var sa = new SecurityAttributes { nLength = Marshal.SizeOf<SecurityAttributes>(), lpSecurityDescriptor = sd, bInheritHandle = 0 };
                var h = CreateNamedPipeW(@"\\.\pipe\" + name, PipeAccessDuplex | FileFlagOverlapped | (first ? FileFlagFirstPipeInstance : 0),
                    PipeTypeByte | PipeRejectRemoteClients, 4, 1024, 1024, 0, ref sa);
                if (h.IsInvalid)
                {
                    int err = Marshal.GetLastWin32Error();
                    h.Dispose();
                    string msg = "pipe " + err.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    // 5 = ACCESS_DENIED (FIRST_PIPE_INSTANCE: nom boshqa jarayonda yoki ACL), 231 = PIPE_BUSY
                    if (err == 5) throw new UnauthorizedAccessException(msg);
                    throw new IOException(msg);
                }
                return h;
            }
            finally { LocalFree(sd); }
        }

        /// <summary>W-04: server = haqiqiy xizmat (egasi SYSTEM, sessiya 0, obraz = shu exe agar PID ochilsa). Har qanday xato = false.</summary>
        internal static bool ServerIsService(SafePipeHandle h)
        {
            try
            {
                if (GetSecurityInfo(h, 6 /* SE_KERNEL_OBJECT */, 0x1 /* OWNER_SECURITY_INFORMATION */, out IntPtr owner, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out IntPtr sd) != 0) return false;
                SecurityIdentifier sid;
                try { sid = new SecurityIdentifier(owner); }
                finally { LocalFree(sd); }
                bool ownerOk = sid.IsWellKnown(WellKnownSidType.LocalSystemSid);
#if OB_DEBUG
                // dev: --console rejimida xizmat mantig'i joriy foydalanuvchi sifatida ishlaydi
                using (var me = WindowsIdentity.GetCurrent()) ownerOk |= me.User != null && sid.Equals(me.User);
                if (!ownerOk) return false;
#else
                if (!ownerOk) return false;
                if (!GetNamedPipeServerSessionId(h, out uint session) || session != 0) return false;
#endif
                if (!GetNamedPipeServerProcessId(h, out uint pid) || pid == 0) return false;
                IntPtr p = OpenProcess(ProcessQueryLimitedInformation, false, pid);
                if (p == IntPtr.Zero) return true; // xizmat jarayoni DACL'i oddiy foydalanuvchiga yopiq: egasi SYSTEM + sessiya 0 yetarli
                try
                {
                    var buf = new char[32768];
                    int n = buf.Length;
                    if (!QueryFullProcessImageNameW(p, 0, buf, ref n) || n <= 0 || n >= buf.Length) return false;
                    string? self = WindowsTamperProbe.SelfPath();
                    return self != null && string.Equals(Path.GetFullPath(new string(buf, 0, n)), Path.GetFullPath(self), StringComparison.OrdinalIgnoreCase);
                }
                finally { CloseHandle(p); }
            }
            catch (ArgumentException) { return false; }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
            catch (NotSupportedException) { return false; }
            catch (System.Security.SecurityException) { return false; }
        }

        /// <summary>W1: pipe mijozining obrazi shu xizmat exe sining aynan o'zi (to'liq yo'l). Aniqlab bo'lmasa = rad (fail-closed).</summary>
        internal static (bool Ok, string Reason) ClientIsSelfImage(SafePipeHandle h)
        {
            try
            {
                if (!GetNamedPipeClientProcessId(h, out uint pid) || pid == 0) return (false, "client_pid");
                IntPtr p = OpenProcess(ProcessQueryLimitedInformation, false, pid);
                if (p == IntPtr.Zero) return (false, "client_open");
                try
                {
                    var buf = new char[32768];
                    int n = buf.Length;
                    if (!QueryFullProcessImageNameW(p, 0, buf, ref n) || n <= 0 || n >= buf.Length) return (false, "client_image");
                    return PipeCallerPolicy.Decide(new string(buf, 0, n), WindowsTamperProbe.SelfPath());
                }
                finally { CloseHandle(p); }
            }
            catch (ArgumentException) { return (false, "client_error"); }
            catch (IOException) { return (false, "client_error"); }
            catch (UnauthorizedAccessException) { return (false, "client_error"); }
            catch (NotSupportedException) { return (false, "client_error"); }
            catch (System.Security.SecurityException) { return (false, "client_error"); }
        }

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            public int bInheritHandle;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern SafePipeHandle CreateNamedPipeW(string name, uint openMode, uint pipeMode, uint maxInstances, uint outBuf, uint inBuf, uint timeout, ref SecurityAttributes sa);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision, out IntPtr sd, IntPtr size);

        [DllImport("advapi32.dll", ExactSpelling = true)]
        private static extern uint GetSecurityInfo(SafeHandle handle, int objectType, uint securityInfo, out IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr sd);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        private static extern IntPtr LocalFree(IntPtr h);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetNamedPipeServerSessionId(SafePipeHandle pipe, out uint session);

        [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
        private static extern IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryFullProcessImageNameW(IntPtr p, uint flags, [Out] char[] name, ref int size);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr h);
    }
}
