using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using ObCompanion.Core.Json;
using ObCompanion.Core.Net;
using ObCompanion.Core.Platform;
using ObCompanion.Core.Protocol;

namespace ObCompanion.Core.Local
{
    /// <summary>Mahalliy kanal ilovadan nimani bilishi kerak (LOCAL-PORT.md §5): faqat versiya va challenge imzolash.</summary>
    public interface ILocalHost
    {
        string Version { get; }
        /// <summary>
        /// Sayt bergan bir martalik challenge'ni DSK bilan imzolaydi: link_result {t, device_id, ts, sig}.
        /// Imzolab bo'lmasa xato kodi: not_ready (ro'yxatdan o'tmagan / onlayn emas) yoki no_tpm.
        /// </summary>
        Task<(JsonObject? result, string? error)> SignLinkAsync(string challenge);
        /// <summary>status javobi {t: status, state, dk, version} (sayt sabab kodini ko'rsatadi; maxfiy ma'lumot yo'q).</summary>
        JsonObject LocalStatus();
    }

    /// <summary>
    /// Sayt &lt;-&gt; ilova mahalliy kanali (spec/LOCAL-PORT.md, 2026-11-27): faqat 127.0.0.1 (+ ::1 alohida soket), OS bergan TASODIFIY
    /// port (bind :0), yo'l /ob-local/v1, subprotocol ob-local.v1. Origin allowlist (bayt-bayt), Host tekshiruvi (DNS rebinding),
    /// &lt;= 2 ulanish, 10 s da 10 xabar, 2 KiB, 5 s ichida hello. Xabarlar: hello -&gt; hello; status -&gt; status; link -&gt; link_result | error {code, dk?}.
    /// Oyna ham, tasdiq ham yo'q. Boshqa hech narsa (ovoz, taklif, kalit, token) o'tmaydi.
    /// W-01: har ulanishda chaqiruvchi jarayon aniqlanadi (<see cref="ILocalCallerVerifier"/>) va <see cref="CallerPolicy"/> bo'yicha
    /// faqat imzolangan ma'lum brauzer qabul qilinadi; aniqlovchi yo'q / aniqlanmadi / brauzer emas = 403, imzolash yo'q (fail-closed).
    /// </summary>
    public sealed class LocalServer : IDisposable
    {
        public const string Path = "/ob-local/v1";
        public const string Subprotocol = "ob-local.v1";
        public const int MaxPending = 6, MaxConnections = 2, MaxMessage = 2048, RateWindowS = 10, RateMax = 10, HelloTimeoutMs = 5000;

        private readonly ILocalHost _host;
        private readonly ILog _log;
        private readonly ILocalCallerVerifier? _callers;
        private readonly List<TcpListener> _listeners = new List<TcpListener>();
        private readonly List<Session> _sessions = new List<Session>();
        private readonly object _lock = new object();
        private volatile IList<string> _origins = new List<string>();
        private CancellationTokenSource? _cts;

        public int Port { get; private set; }

        /// <param name="callers">chaqiruvchini aniqlovchi (platforma). null = har qanday ulanish rad etiladi (fail-closed).</param>
        public LocalServer(ILocalHost host, ILog log, ILocalCallerVerifier? callers) { _host = host; _log = log; _callers = callers; }

        /// <summary>127.0.0.1:0 ni ochadi (OS tasodifiy port beradi), ::1 da shu portni sinaydi. Qaytaradi: port yoki 0.</summary>
        public int Start(IList<string> origins)
        {
            Stop();
            _origins = new List<string>(origins);
            _cts = new CancellationTokenSource();
            var v4 = new TcpListener(IPAddress.Loopback, 0);
            v4.Server.ExclusiveAddressUse = true;
            try { v4.Start(MaxConnections); }
            catch (SocketException) { return 0; }
            _listeners.Add(v4);
            int port = ((IPEndPoint)v4.LocalEndpoint).Port;
            try
            {
                var v6 = new TcpListener(IPAddress.IPv6Loopback, port);
                v6.Server.ExclusiveAddressUse = true;
                v6.Start(MaxConnections);
                _listeners.Add(v6);
            }
            catch (SocketException) { }
            Port = port;
            foreach (var l in _listeners) _ = AcceptLoop(l, _cts.Token);
            _log.Write(LogLevel.Info, "local: port " + port.ToString(CultureInfo.InvariantCulture));
            return port;
        }

        /// <summary>Config yangilansa Origin ro'yxati almashadi (port o'zgarmaydi: u hello.local_port bilan e'lon qilingan).</summary>
        public void SetOrigins(IList<string> origins) => _origins = new List<string>(origins);

        public void Stop()
        {
            _cts?.Cancel();
            foreach (var l in _listeners) { try { l.Stop(); } catch (SocketException) { } }
            _listeners.Clear();
            lock (_lock) { foreach (var s in _sessions) s.Dispose(); _sessions.Clear(); }
            _cts?.Dispose();
            _cts = null;
            Port = 0;
        }

        private async Task AcceptLoop(TcpListener l, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient c;
                try { c = await l.AcceptTcpClientAsync().ConfigureAwait(false); }
                catch (ObjectDisposedException) { return; }
                catch (SocketException) { return; }
                catch (InvalidOperationException) { return; }
                bool full;
                lock (_lock) full = _sessions.Count >= MaxConnections;
                // W13: tugallanmagan (hali hello/imzo tekshiruvidagi) ulanishlar ham sanaladi: TCP jadvalini skanerlash va imzo tekshiruvi CPU yemasin
                if (full || Volatile.Read(ref _pendingConn) >= MaxPending) { c.Dispose(); continue; }
                Interlocked.Increment(ref _pendingConn);
                _ = HandleCounted(c, ct);
            }
        }

        private int _pendingConn;

        private async Task HandleCounted(TcpClient c, CancellationToken ct)
        {
            try { await Handle(c, ct).ConfigureAwait(false); }
            finally { Interlocked.Decrement(ref _pendingConn); }
        }

        private async Task Handle(TcpClient client, CancellationToken ct)
        {
            Session? session = null;
            using (client)
            {
                client.NoDelay = true;
                var stream = client.GetStream();
                using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    timeout.CancelAfter(HelloTimeoutMs);
                    try
                    {
                        string head;
                        using (timeout.Token.Register(() => client.Dispose()))
                            head = await WsHandshake.ReadHeadAsync(stream, 4096, timeout.Token).ConfigureAwait(false);
                        var req = WsHandshake.ParseRequest(head);
                        // W-01: chaqiruvchi jarayon (brauzer + imzo) — HTTP qarordan OLDIN; rad = 403, hech narsa imzolanmaydi
                        var (callerOk, callerWhy) = await CheckCaller(client).ConfigureAwait(false);
                        if (!callerOk)
                        {
                            _log.Write(LogLevel.Info, "local: rad " + callerWhy);
                            var deny = Util.Codec.Utf8(WsHandshake.BuildSimpleResponse(403, "Forbidden"));
                            await stream.WriteAsync(deny, 0, deny.Length, ct).ConfigureAwait(false);
                            return;
                        }
                        var decision = Decide(req, Port, _origins);
                        if (decision.Response != null)
                        {
                            if (decision.Reason != "preflight") _log.Write(LogLevel.Info, "local: rad " + decision.Reason);
                            var bytes = Util.Codec.Utf8(decision.Response);
                            await stream.WriteAsync(bytes, 0, bytes.Length, ct).ConfigureAwait(false);
                            return;
                        }
                        var conn = new WsConnection(stream, isServer: true, maxMessage: MaxMessage);
                        session = new Session(conn);
                        bool full;
                        lock (_lock)
                        {
                            full = _sessions.Count >= MaxConnections;
                            if (!full) _sessions.Add(session);
                        }
                        if (full) return;
                        var ok = Util.Codec.Utf8(WsHandshake.BuildServerAccept(req.Header("sec-websocket-key")!, new[] { new KeyValuePair<string, string>("Sec-WebSocket-Protocol", Subprotocol) }));
                        await stream.WriteAsync(ok, 0, ok.Length, ct).ConfigureAwait(false);
                        var sess = session;
                        // net48 NetworkStream.ReadAsync bekor qilishni e'tiborsiz qoldiradi: hello kelmasa soketni yopamiz
                        using (timeout.Token.Register(() => { if (!sess.HelloDone) client.Dispose(); }))
                        using (ct.Register(() => client.Dispose()))
                            await RunSession(session, timeout, ct).ConfigureAwait(false);
                    }
                    catch (IOException) { }
                    catch (ObjectDisposedException) { }
                    catch (OperationCanceledException) { }
                    catch (FormatException) { }
                    catch (WsProtocolException e)
                    {
                        if (session != null)
                        {
                            try { await session.Conn.CloseAsync(e.CloseCode, CancellationToken.None).ConfigureAwait(false); }
                            catch (IOException) { }
                            catch (ObjectDisposedException) { }
                        }
                    }
                    catch (SocketException) { }
                    finally
                    {
                        if (session != null) lock (_lock) _sessions.Remove(session);
                    }
                }
            }
        }

        /// <summary>Chaqiruvchini aniqlash (bloklovchi platforma chaqiruvi fon oqimida). Har qanday xato = rad.</summary>
        private async Task<(bool Ok, string Reason)> CheckCaller(TcpClient client)
        {
            var v = _callers;
            if (v == null) return (false, "caller_unverified");
            if (!(client.Client.RemoteEndPoint is IPEndPoint remote) || !(client.Client.LocalEndPoint is IPEndPoint local)) return (false, "caller_endpoint");
            try
            {
                var c = await Task.Run(() => v.Identify(remote, local)).ConfigureAwait(false);
                return CallerPolicy.Decide(c);
            }
            catch (Exception e) when (!(e is OutOfMemoryException))
            {
                return (false, "caller_error:" + e.GetType().Name);
            }
        }

        /// <summary>HTTP qarori (testlanadi): Response != null bo'lsa shu javob yuboriladi va ulanish yopiladi; null = WebSocket qabul.</summary>
        public static (string? Response, string Reason) Decide(WsHandshake.HttpRequestHead req, int port, IList<string> origins)
        {
            string origin = req.Header("origin") ?? "";
            string target = req.Target;
            if (!Rules.HostAllowed(req.Header("host"), port)) return (WsHandshake.BuildSimpleResponse(403, "Forbidden"), "bad_host");
            if (!Rules.OriginAllowed(req.Header("origin"), origins)) return (WsHandshake.BuildSimpleResponse(403, "Forbidden"), "bad_origin");
            if (req.Method == "OPTIONS" && (target == Path || target.StartsWith(Path + "/", StringComparison.Ordinal)))
            {
                return (WsHandshake.BuildSimpleResponse(204, "No Content", new[]
                {
                    new KeyValuePair<string, string>("Access-Control-Allow-Origin", origin),
                    new KeyValuePair<string, string>("Vary", "Origin"),
                    new KeyValuePair<string, string>("Access-Control-Allow-Private-Network", "true"),
                    new KeyValuePair<string, string>("Access-Control-Allow-Methods", "GET"),
                    new KeyValuePair<string, string>("Access-Control-Max-Age", "600"),
                }), "preflight");
            }
            if (target != Path) return (WsHandshake.BuildSimpleResponse(404, "Not Found"), "path");
            if (req.Method != "GET" || WsHandshake.ValidateUpgrade(req) != null) return (WsHandshake.BuildSimpleResponse(400, "Bad Request"), "upgrade");
            if (!WsHandshake.HeaderHasToken(req.Header("sec-websocket-protocol"), Subprotocol)) return (WsHandshake.BuildSimpleResponse(400, "Bad Request"), "subprotocol");
            return (null, "ok");
        }

        private async Task RunSession(Session s, CancellationTokenSource helloTimeout, CancellationToken ct)
        {
            var window = new Queue<DateTime>();
            while (!ct.IsCancellationRequested)
            {
                string? text = await s.Conn.ReceiveTextAsync(s.HelloDone ? ct : helloTimeout.Token).ConfigureAwait(false);
                if (text == null) return;
                var now = DateTime.UtcNow;
                window.Enqueue(now);
                while (window.Count > 0 && (now - window.Peek()).TotalSeconds > RateWindowS) window.Dequeue();
                if (window.Count > RateMax) { await Fail(s, "rate_limited").ConfigureAwait(false); return; }
                JsonObject m;
                try { m = JsonParser.ParseObject(text, 4, MaxMessage); }
                catch (JsonException) { await Fail(s, "bad_message").ConfigureAwait(false); return; }
                var (reply, error) = await HandleMessage(s, m).ConfigureAwait(false);
                if (error != null) { await Fail(s, error).ConfigureAwait(false); return; }
                if (reply != null) await s.SendAsync(reply).ConfigureAwait(false);
            }
        }

        private static bool OnlyKeys(JsonObject m, params string[] keys)
        {
            if (m.Count != keys.Length) return false;
            foreach (var k in keys) if (!m.Has(k)) return false;
            return true;
        }

        /// <summary>Xabar sxemasi qat'iy (local-port.json: additionalProperties = false).</summary>
        private async Task<(JsonObject? reply, string? error)> HandleMessage(Session s, JsonObject m)
        {
            string? t = m.Get("t")?.Kind == JsonKind.String ? m.Str("t") : null;
            if (t == null) return (null, "bad_message");
            if (!s.HelloDone)
            {
                if (t != "hello" || !OnlyKeys(m, "t", "proto")) return (null, "bad_message");
                var proto = m.Get("proto")!;
                if (proto.Kind != JsonKind.Number || proto.RawNumber != "1") return (null, "proto_unsupported");
                s.HelloDone = true;
                return (new JsonObject().Set("t", "hello").Set("app", "ob-desktop").Set("proto", 1).Set("version", _host.Version), null);
            }
            if (t == "status")
            {
                // LOCAL-PORT §5 (2026-11-27 (6)): holat va sabab kodi (DK-...), qurilma identifikatori yo'q
                if (!OnlyKeys(m, "t")) return (null, "bad_message");
                return (_host.LocalStatus(), null);
            }
            if (t != "link" || !OnlyKeys(m, "t", "challenge") || m.Get("challenge")!.Kind != JsonKind.String) return (null, "bad_message");
            string ch = m.Str("challenge");
            if (!Registration.IsNonce32(ch)) return (null, "bad_message");
            var (result, error) = await _host.SignLinkAsync(ch).ConfigureAwait(false);
            if (result == null) return (null, error ?? "not_ready");
            _log.Write(LogLevel.Info, "local: link imzolandi");
            return (result, null);
        }

        private async Task Fail(Session s, string code)
        {
            try
            {
                var err = new JsonObject().Set("t", "error").Set("code", code);
                if (code == "not_ready" || code == "no_tpm") err.Set("dk", _host.LocalStatus().Str("dk")); // nima uchun tayyor emas (sayt matni)
                await s.SendAsync(err).ConfigureAwait(false);
                await s.Conn.CloseAsync(1008, CancellationToken.None).ConfigureAwait(false);
            }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
        }

        public void Dispose() => Stop();

        private sealed class Session : IDisposable
        {
            public WsConnection Conn { get; }
            public bool HelloDone { get; set; }
            public Session(WsConnection c) { Conn = c; }

            public async Task SendAsync(JsonObject m)
            {
                try { await Conn.SendTextAsync(JsonWriter.Write(m), CancellationToken.None).ConfigureAwait(false); }
                catch (IOException) { }
                catch (ObjectDisposedException) { }
            }

            public void Dispose() => Conn.Dispose();
        }
    }
}
