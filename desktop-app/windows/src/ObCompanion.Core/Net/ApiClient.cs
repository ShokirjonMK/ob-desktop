using System;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ObCompanion.Core.Json;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Net
{
    /// <summary>API javobi: muvaffaqiyat (data) yoki xato (code, retry_after, details).</summary>
    public sealed class ApiResult
    {
        public int Status { get; set; }
        public JsonObject? Data { get; set; }
        public string? ErrorCode { get; set; }
        public long RetryAfterS { get; set; }
        public JsonObject? ErrorDetails { get; set; }
        public bool Ok => Data != null && ErrorCode == null;

        public static ApiResult Transport(string code) => new ApiResult { Status = 0, ErrorCode = code };
    }

    /// <summary>Imzolash funksiyasi: M(label, doc) baytlari -&gt; RS256 imzo (DSK, TPM).</summary>
    public delegate byte[] Rs256Signer(byte[] message);

    /// <summary>
    /// HTTPS REST mijozi (PROTOCOL.md §2.3, CRYPTO.md §8.3). TLS: tizim (SChannel) + SPKI pinlar. Har javobda
    /// X-DK-Server-Time bo'yicha soat farqi yangilanadi.
    /// </summary>
    public sealed class ApiClient : IDisposable
    {
        public const int MaxBody = 256 * 1024;
        private readonly HttpClient _http;
        private volatile TlsPins? _pins;
        /// <summary>Oxirgi transport xatosining sababi (maxfiy qiymatsiz: istisno turlari zanjiri, pin/TLS sababi); jurnal va diagnostika uchun.</summary>
        public string? LastTransportDetail { get; private set; }
        private volatile string _base;
        private readonly IProxyResolver _proxy;
        private readonly string _appHeader;
        private readonly Func<long> _localNowMs;
        private long _offsetMs;
        private bool _offsetKnown;

        /// <param name="baseUrl">kanonik base (PROTOCOL §2.4); pins = shu base pinlari (http base uchun null: TLS yo'q).</param>
        public ApiClient(string baseUrl, TlsPins? pins, string appHeader, Func<long>? localNowMs = null, IProxyResolver? proxy = null)
        {
            _base = baseUrl;
            _proxy = proxy ?? DirectProxy.Instance;
            _pins = pins;
            _appHeader = appHeader;
            _localNowMs = localNowMs ?? (() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            var h = new HttpClientHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false,
                AutomaticDecompression = DecompressionMethods.None,
                MaxResponseHeadersLength = 64,
                ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) => _pins is TlsPins p && p.Validate(cert, chain, errors),
                // K9: tizim proksisi (platforma resolver'i; https -> HTTP CONNECT, http -> oddiy proksi so'rovi). Pin tekshiruvi o'zgarmaydi.
                UseProxy = true,
                Proxy = new ResolverWebProxy(_proxy),
                // W-03: na serverga, na proksiga Windows hisobi (kompyuter hisobi NTLM/Kerberos) yuborilmaydi
                UseDefaultCredentials = false,
                Credentials = null,
                PreAuthenticate = false,
            };
            _http = new HttpClient(h) { Timeout = TimeSpan.FromSeconds(30), MaxResponseContentBufferSize = MaxBody };
        }

        public string BaseUrl => _base;
        public TlsPins? Pins => _pins;
        public IProxyResolver Proxy => _proxy;

        /// <summary>Base almashtirish (§2.4): keyingi so'rovlar yangi manzil va pinlar bilan.</summary>
        public void SetBase(string baseUrl, TlsPins? pins) { _pins = pins; _base = baseUrl; }

        /// <summary>Server vaqti (ms) = mahalliy + offset.</summary>
        public long ServerNowMs => _localNowMs() + Interlocked.Read(ref _offsetMs);
        public long OffsetMs => Interlocked.Read(ref _offsetMs);
        public bool OffsetKnown => _offsetKnown;

        public void SetServerTime(long serverMs, long sentLocalMs, long recvLocalMs)
        {
            long off = serverMs - (sentLocalMs + recvLocalMs) / 2;
            Interlocked.Exchange(ref _offsetMs, off);
            _offsetKnown = true;
        }

        public Task<ApiResult> GetAsync(string pathAndQuery, CancellationToken ct) => SendAsync(HttpMethod.Get, pathAndQuery, null, null, null, ct);

        public Task<ApiResult> PostAsync(string path, JsonObject? body, CancellationToken ct) => SendAsync(HttpMethod.Post, path, body, null, null, ct);

        /// <summary>Imzolangan so'rov: X-DK-Device/Ts/Nonce/Sig (doc = {d, m, p, ts, n, b}).</summary>
        public Task<ApiResult> SignedAsync(HttpMethod method, string pathAndQuery, JsonObject? body, string deviceId, Rs256Signer signer, CancellationToken ct)
            => SendAsync(method, pathAndQuery, body, deviceId, signer, ct);

        /// <summary>HTTP so'rov imzosi uchun hujjat (CRYPTO.md §8.3).</summary>
        public static JsonObject RequestDoc(string deviceId, string method, string pathAndQuery, long ts, string nonce, byte[] body)
            => new JsonObject().Set("d", deviceId).Set("m", method).Set("p", pathAndQuery).Set("ts", ts).Set("n", nonce).Set("b", Codec.Sha256Hex(body));

        private async Task<ApiResult> SendAsync(HttpMethod method, string pathAndQuery, JsonObject? body, string? deviceId, Rs256Signer? signer, CancellationToken ct)
        {
            byte[] raw = body == null ? Array.Empty<byte>() : Codec.Utf8(CanonicalJson.Encode(JsonValue.Obj(body)));
            using (var req = new HttpRequestMessage(method, Protocol.BaseUrl.Api(_base, pathAndQuery)))
            {
                req.Headers.TryAddWithoutValidation("X-DK-Proto", "1");
                req.Headers.TryAddWithoutValidation("X-DK-App", _appHeader);
                req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                if (body != null)
                {
                    req.Content = new ByteArrayContent(raw);
                    req.Content.Headers.ContentType = MediaTypeHeaderValue.Parse("application/json; charset=utf-8");
                }
                if (deviceId != null && signer != null)
                {
                    long ts = ServerNowMs;
                    string nonce = Codec.B64Url(Codec.Random(16));
                    var doc = RequestDoc(deviceId, method.Method, pathAndQuery, ts, nonce, raw);
                    var sig = signer(CanonicalJson.Message("ob.dk.req.v1", doc));
                    req.Headers.TryAddWithoutValidation("X-DK-Device", deviceId);
                    req.Headers.TryAddWithoutValidation("X-DK-Ts", ts.ToString(CultureInfo.InvariantCulture));
                    req.Headers.TryAddWithoutValidation("X-DK-Nonce", nonce);
                    req.Headers.TryAddWithoutValidation("X-DK-Sig", Codec.B64Url(sig));
                }
                long sent = _localNowMs();
                HttpResponseMessage resp;
                try { resp = await _http.SendAsync(req, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false); }
                catch (HttpRequestException e) { return ApiResult.Transport(Classify(e, req.RequestUri)); }
                catch (TaskCanceledException) when (!ct.IsCancellationRequested) { LastTransportDetail = "timeout"; return ApiResult.Transport("timeout"); }
                using (resp)
                {
                    if ((int)resp.StatusCode == 407) { LastTransportDetail = "proxy_auth: 407"; return ApiResult.Transport("proxy_auth"); }
                    long recv = _localNowMs();
                    if (resp.Headers.TryGetValues("X-DK-Server-Time", out var st))
                        foreach (var v in st)
                            if (long.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out long ms)) { SetServerTime(ms, sent, recv); break; }
                    var bytes = await resp.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
                    return Parse((int)resp.StatusCode, bytes, resp.Headers.RetryAfter?.Delta);
                }
            }
        }

        /// <summary>Transport xatosini sabab kodiga ajratadi (NetError: dns, timeout, refused, pin_mismatch, tls_untrusted, tls, proxy_* ...).</summary>
        private string Classify(Exception e, Uri? target)
        {
            bool viaProxy = target != null && _proxy.ProxyFor(target) != null;
            string code = NetError.Classify(e, _pins, viaProxy);
            string? pf = _pins?.LastFailure;
            LastTransportDetail = code + ": " + NetError.Chain(e) + (viaProxy ? " [proxy]" : "") + (pf != null ? " [" + pf + "]" : "");
            if (code != "pin_mismatch" && code != "tls_untrusted") _proxy.Invalidate(); // tarmoq o'zgargan bo'lishi mumkin
            return code;
        }

        /// <summary>
        /// Imzolangan GET bilan faylni diskka yuklash (yangilanish, PROTOCOL §4.5). Faqat joriy base_url, redirect yo'q, maxBytes dan ortig'i = xato.
        /// Qaytaradi: (null, sha256hex, size) muvaffaqiyat yoki (xato kodi, null, 0).
        /// </summary>
        public async Task<(string? error, string? sha256, long size)> DownloadAsync(string pathAndQuery, string deviceId, Rs256Signer signer, string destFile, long maxBytes, CancellationToken ct)
        {
            using (var req = new HttpRequestMessage(HttpMethod.Get, Protocol.BaseUrl.Api(_base, pathAndQuery)))
            {
                req.Headers.TryAddWithoutValidation("X-DK-Proto", "1");
                req.Headers.TryAddWithoutValidation("X-DK-App", _appHeader);
                long ts = ServerNowMs;
                string nonce = Codec.B64Url(Codec.Random(16));
                var doc = RequestDoc(deviceId, "GET", pathAndQuery, ts, nonce, Array.Empty<byte>());
                req.Headers.TryAddWithoutValidation("X-DK-Device", deviceId);
                req.Headers.TryAddWithoutValidation("X-DK-Ts", ts.ToString(CultureInfo.InvariantCulture));
                req.Headers.TryAddWithoutValidation("X-DK-Nonce", nonce);
                req.Headers.TryAddWithoutValidation("X-DK-Sig", Codec.B64Url(signer(CanonicalJson.Message("ob.dk.req.v1", doc))));
                HttpResponseMessage resp;
                try { resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false); }
                catch (HttpRequestException e) { return (Classify(e, req.RequestUri), null, 0); }
                catch (TaskCanceledException) when (!ct.IsCancellationRequested) { return ("timeout", null, 0); }
                using (resp)
                {
                    if ((int)resp.StatusCode != 200)
                    {
                        var body = await resp.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
                        return (Parse((int)resp.StatusCode, body.Length <= MaxBody ? body : Array.Empty<byte>(), null).ErrorCode, null, 0);
                    }
                    using (var src = await resp.Content.ReadAsStreamAsync().ConfigureAwait(false))
                    using (var dst = new System.IO.FileStream(destFile, System.IO.FileMode.Create, System.IO.FileAccess.Write, System.IO.FileShare.None))
                    using (var sha = System.Security.Cryptography.SHA256.Create())
                    {
                        var buf = new byte[81920];
                        long total = 0;
                        int n;
                        while ((n = await src.ReadAsync(buf, 0, buf.Length, ct).ConfigureAwait(false)) > 0)
                        {
                            total += n;
                            if (total > maxBytes) return ("too_large", null, total);
                            sha.TransformBlock(buf, 0, n, null, 0);
                            await dst.WriteAsync(buf, 0, n, ct).ConfigureAwait(false);
                        }
                        sha.TransformFinalBlock(buf, 0, 0);
                        return (null, Codec.Hex(sha.Hash!), total);
                    }
                }
            }
        }

        public static ApiResult Parse(int status, byte[] bytes, TimeSpan? retryAfter)
        {
            var r = new ApiResult { Status = status };
            JsonObject? o = null;
            try { if (bytes.Length > 0 && bytes.Length <= MaxBody) o = JsonParser.ParseObject(Encoding.UTF8.GetString(bytes)); }
            catch (JsonException) { o = null; }
            if (status >= 200 && status < 300 && o?.ObjOrNull("data") is JsonObject d) { r.Data = d; return r; }
            var e = o?.ObjOrNull("error");
            r.ErrorCode = e?.StrOrNull("code") ?? (status == 0 ? "network" : "http_" + status.ToString(CultureInfo.InvariantCulture));
            r.RetryAfterS = e?.LongOr("retry_after", 0) ?? 0;
            if (r.RetryAfterS == 0 && retryAfter != null) r.RetryAfterS = (long)retryAfter.Value.TotalSeconds;
            r.ErrorDetails = e?.ObjOrNull("details");
            return r;
        }

        public void Dispose() => _http.Dispose();
    }
}
