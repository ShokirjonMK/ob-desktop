using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Net
{
    public enum WsOpcode : byte { Continuation = 0x0, Text = 0x1, Binary = 0x2, Close = 0x8, Ping = 0x9, Pong = 0xA }

    public class WsProtocolException : Exception
    {
        public int CloseCode { get; }
        public WsProtocolException(string message, int closeCode = 1002) : base(message) { CloseCode = closeCode; }
        public WsProtocolException() : this("websocket protokol xatosi") { }
        public WsProtocolException(string message, Exception inner) : base(message, inner) { CloseCode = 1002; }
    }

    /// <summary>Server HTTP Upgrade'ni 101 bilan emas, boshqa status bilan javobladi (5xx = server vaqtincha ishlamayapti, masalan rebuild).</summary>
    public sealed class WsUpgradeRejectedException : WsProtocolException
    {
        public int Status { get; }
        /// <summary>Javob tanasidagi server xato kodi (`{"error":{"code":...}}`), masalan proto_unsupported; o'qilmasa null.</summary>
        public string? ErrorCode { get; }
        public WsUpgradeRejectedException(int status, string message) : base(message) { Status = status; }
        public WsUpgradeRejectedException(int status, string? errorCode, string message) : base(message) { Status = status; ErrorCode = errorCode; }
        /// <summary>Retry-After sarlavhasi (soniya), yo'q bo'lsa 0.</summary>
        public long RetryAfterS { get; }
        public WsUpgradeRejectedException(int status, string? errorCode, long retryAfterS, string message) : base(message) { Status = status; ErrorCode = errorCode; RetryAfterS = retryAfterS; }
        public WsUpgradeRejectedException() : this(0, "upgrade rad etildi") { }
        public WsUpgradeRejectedException(string message) : this(0, message) { }
        public WsUpgradeRejectedException(string message, Exception inner) : base(message, inner) { }
    }

    public readonly struct WsFrame
    {
        public bool Fin { get; }
        public WsOpcode Opcode { get; }
        public byte[] Payload { get; }
        public WsFrame(bool fin, WsOpcode op, byte[] payload) { Fin = fin; Opcode = op; Payload = payload; }
    }

    /// <summary>RFC 6455 freym kodlash/dekodlash (minimal, kengaytmasiz).</summary>
    public static class WsFrameCodec
    {
        /// <summary>Freymni kodlaydi. <paramref name="mask"/> berilsa (4 bayt) mijoz freymi sifatida niqoblanadi.</summary>
        public static byte[] Encode(WsOpcode op, byte[] payload, bool fin = true, byte[]? mask = null)
        {
            if (payload == null) throw new ArgumentNullException(nameof(payload));
            bool control = ((byte)op & 0x8) != 0;
            if (control && (payload.Length > 125 || !fin)) throw new WsProtocolException("boshqaruv freymi noto'g'ri");
            int len = payload.Length;
            int hdr = 2 + (len <= 125 ? 0 : len <= 0xFFFF ? 2 : 8) + (mask != null ? 4 : 0);
            var buf = new byte[hdr + len];
            buf[0] = (byte)((fin ? 0x80 : 0) | (byte)op);
            int p = 1;
            byte maskBit = (byte)(mask != null ? 0x80 : 0);
            if (len <= 125) buf[p++] = (byte)(maskBit | len);
            else if (len <= 0xFFFF) { buf[p++] = (byte)(maskBit | 126); buf[p++] = (byte)(len >> 8); buf[p++] = (byte)len; }
            else
            {
                buf[p++] = (byte)(maskBit | 127);
                ulong l = (ulong)len;
                for (int i = 7; i >= 0; i--) buf[p++] = (byte)(l >> (8 * i));
            }
            if (mask != null)
            {
                if (mask.Length != 4) throw new ArgumentException("niqob 4 bayt bo'lishi kerak", nameof(mask));
                Buffer.BlockCopy(mask, 0, buf, p, 4);
                p += 4;
                for (int i = 0; i < len; i++) buf[p + i] = (byte)(payload[i] ^ mask[i & 3]);
            }
            else Buffer.BlockCopy(payload, 0, buf, p, len);
            return buf;
        }

        /// <summary>
        /// Bitta freymni o'qiydi. <paramref name="expectMasked"/>: server tomonida true (mijoz freymlari niqobli bo'lishi shart),
        /// mijoz tomonida false (server freymlari niqobsiz bo'lishi shart).
        /// </summary>
        public static async Task<WsFrame> ReadAsync(Stream s, bool expectMasked, int maxPayload, CancellationToken ct)
        {
            var h = await ReadExactAsync(s, 2, ct).ConfigureAwait(false);
            bool fin = (h[0] & 0x80) != 0;
            if ((h[0] & 0x70) != 0) throw new WsProtocolException("RSV bitlari qo'llab-quvvatlanmaydi");
            var op = (WsOpcode)(h[0] & 0x0F);
            if (!(op == WsOpcode.Continuation || op == WsOpcode.Text || op == WsOpcode.Binary || op == WsOpcode.Close || op == WsOpcode.Ping || op == WsOpcode.Pong))
                throw new WsProtocolException("noma'lum opcode");
            bool masked = (h[1] & 0x80) != 0;
            if (masked != expectMasked) throw new WsProtocolException(expectMasked ? "mijoz freymi niqoblanmagan" : "server freymi niqoblangan");
            long len = h[1] & 0x7F;
            bool control = ((byte)op & 0x8) != 0;
            if (control && (len > 125 || !fin)) throw new WsProtocolException("boshqaruv freymi noto'g'ri");
            if (len == 126)
            {
                var e = await ReadExactAsync(s, 2, ct).ConfigureAwait(false);
                len = (e[0] << 8) | e[1];
                if (len < 126) throw new WsProtocolException("uzunlik minimal kodlanmagan");
            }
            else if (len == 127)
            {
                var e = await ReadExactAsync(s, 8, ct).ConfigureAwait(false);
                if ((e[0] & 0x80) != 0) throw new WsProtocolException("uzunlik noto'g'ri");
                ulong l = 0;
                for (int i = 0; i < 8; i++) l = (l << 8) | e[i];
                if (l < 0x10000) throw new WsProtocolException("uzunlik minimal kodlanmagan");
                if (l > int.MaxValue) throw new WsProtocolException("freym juda katta", 1009);
                len = (long)l;
            }
            if (len > maxPayload) throw new WsProtocolException("freym juda katta", 1009);
            byte[]? mask = masked ? await ReadExactAsync(s, 4, ct).ConfigureAwait(false) : null;
            var payload = len == 0 ? Array.Empty<byte>() : await ReadExactAsync(s, (int)len, ct).ConfigureAwait(false);
            if (mask != null) for (int i = 0; i < payload.Length; i++) payload[i] ^= mask[i & 3];
            return new WsFrame(fin, op, payload);
        }

        internal static async Task<byte[]> ReadExactAsync(Stream s, int n, CancellationToken ct)
        {
            var b = new byte[n];
            int off = 0;
            while (off < n)
            {
                int r = await s.ReadAsync(b, off, n - off, ct).ConfigureAwait(false);
                if (r <= 0) throw new EndOfStreamException("ulanish yopildi");
                off += r;
            }
            return b;
        }
    }

    /// <summary>HTTP/1.1 Upgrade handshake (server va mijoz tomoni).</summary>
    public static class WsHandshake
    {
        public const string Guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

        public static string AcceptKey(string clientKey)
        {
            using (var sha1 = SHA1.Create())
                return Convert.ToBase64String(sha1.ComputeHash(Encoding.ASCII.GetBytes(clientKey.Trim() + Guid)));
        }

        /// <summary>HTTP so'rov boshini (CRLFCRLF gacha) chegaralangan hajmda o'qiydi.</summary>
        public static async Task<string> ReadHeadAsync(Stream s, int maxBytes, CancellationToken ct)
        {
            var buf = new List<byte>(512);
            var one = new byte[1];
            while (true)
            {
                int r = await s.ReadAsync(one, 0, 1, ct).ConfigureAwait(false);
                if (r <= 0) throw new EndOfStreamException("handshake tugamadi");
                buf.Add(one[0]);
                int c = buf.Count;
                if (c > maxBytes) throw new WsProtocolException("sarlavha juda katta", 1009);
                if (c >= 4 && buf[c - 4] == 13 && buf[c - 3] == 10 && buf[c - 2] == 13 && buf[c - 1] == 10) break;
            }
            foreach (byte b in buf) if (b >= 0x80) throw new WsProtocolException("sarlavhada ASCII bo'lmagan bayt");
            return Encoding.ASCII.GetString(buf.ToArray());
        }

        /// <summary>HTTP so'rovi: metod, yo'l, sarlavhalar (kalitlar kichik harfda). Takroriy muhim sarlavha rad.</summary>
        public sealed class HttpRequestHead
        {
            public string Method { get; }
            public string Target { get; }
            public string Version { get; }
            public Dictionary<string, string> Headers { get; }

            public HttpRequestHead(string method, string target, string version, Dictionary<string, string> headers)
            { Method = method; Target = target; Version = version; Headers = headers; }

            public string? Header(string name) => Headers.TryGetValue(name.ToLowerInvariant(), out var v) ? v : null;
        }

        public static HttpRequestHead ParseRequest(string head)
        {
            var lines = head.Split(new[] { "\r\n" }, StringSplitOptions.None);
            var first = lines[0].Split(' ');
            if (first.Length != 3) throw new WsProtocolException("so'rov qatori noto'g'ri");
            var headers = new Dictionary<string, string>(StringComparer.Ordinal);
            for (int i = 1; i < lines.Length; i++)
            {
                string l = lines[i];
                if (l.Length == 0) continue;
                int c = l.IndexOf(':');
                if (c <= 0) throw new WsProtocolException("sarlavha noto'g'ri");
                string k = l.Substring(0, c).Trim().ToLowerInvariant();
                string v = l.Substring(c + 1).Trim();
                if (headers.ContainsKey(k))
                {
                    if (k == "host" || k == "origin" || k == "sec-websocket-key") throw new WsProtocolException("takroriy sarlavha: " + k);
                    headers[k] = headers[k] + ", " + v;
                }
                else headers[k] = v;
            }
            return new HttpRequestHead(first[0], first[1], first[2], headers);
        }

        public static bool HeaderHasToken(string? value, string token)
        {
            if (value == null) return false;
            foreach (var part in value.Split(','))
                if (string.Equals(part.Trim(), token, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        /// <summary>Upgrade so'rovining RFC 6455 4.2.1 talablari (Origin/Host siyosati alohida tekshiriladi).</summary>
        public static string? ValidateUpgrade(HttpRequestHead r)
        {
            if (r.Method != "GET") return "method";
            if (r.Version != "HTTP/1.1") return "version";
            if (!HeaderHasToken(r.Header("upgrade"), "websocket")) return "upgrade";
            if (!HeaderHasToken(r.Header("connection"), "upgrade")) return "connection";
            if (r.Header("sec-websocket-version") != "13") return "ws-version";
            var key = r.Header("sec-websocket-key");
            if (key == null) return "ws-key";
            try { if (Convert.FromBase64String(key).Length != 16) return "ws-key"; }
            catch (FormatException) { return "ws-key"; }
            return null;
        }

        public static string BuildServerAccept(string clientKey, IEnumerable<KeyValuePair<string, string>>? extra = null)
        {
            var sb = new StringBuilder();
            sb.Append("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ")
              .Append(AcceptKey(clientKey)).Append("\r\n");
            if (extra != null) foreach (var kv in extra) sb.Append(kv.Key).Append(": ").Append(kv.Value).Append("\r\n");
            sb.Append("\r\n");
            return sb.ToString();
        }

        public static string BuildSimpleResponse(int code, string reason, IEnumerable<KeyValuePair<string, string>>? extra = null, string body = "")
        {
            var sb = new StringBuilder();
            sb.Append("HTTP/1.1 ").Append(code.ToString(CultureInfo.InvariantCulture)).Append(' ').Append(reason).Append("\r\n");
            if (extra != null) foreach (var kv in extra) sb.Append(kv.Key).Append(": ").Append(kv.Value).Append("\r\n");
            sb.Append("Content-Length: ").Append(Encoding.UTF8.GetByteCount(body).ToString(CultureInfo.InvariantCulture)).Append("\r\n");
            sb.Append("Cache-Control: no-store\r\nConnection: close\r\n\r\n").Append(body);
            return sb.ToString();
        }

        /// <summary>Mijoz handshake so'rovi. Qaytaradi: so'rov matni va kalit (javobni tekshirish uchun).</summary>
        public static (string request, string key) BuildClientRequest(string host, string path, IEnumerable<KeyValuePair<string, string>>? extra = null)
        {
            string key = Convert.ToBase64String(Codec.Random(16));
            var sb = new StringBuilder();
            sb.Append("GET ").Append(path).Append(" HTTP/1.1\r\nHost: ").Append(host)
              .Append("\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ")
              .Append(key).Append("\r\n");
            if (extra != null) foreach (var kv in extra) sb.Append(kv.Key).Append(": ").Append(kv.Value).Append("\r\n");
            sb.Append("\r\n");
            return (sb.ToString(), key);
        }

        /// <summary>HTTP rad tanasi `{"error":{"code":"..."}}` dan kod (sof mantiq, testlanadi); bo'lmasa null.</summary>
        public static string? ErrorCodeFromBody(string body)
        {
            int i = body.IndexOf('{'), j = body.LastIndexOf('}');
            if (i < 0 || j <= i) return null;
            try { return Json.JsonParser.ParseObject(body.Substring(i, j - i + 1), 8, 4096).ObjOrNull("error")?.StrOrNull("code"); }
            catch (Json.JsonException) { return null; }
        }

        private static bool SafeCode(string v)
        {
            if (v.Length == 0 || v.Length > 64) return false;
            foreach (char ch in v) if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_')) return false;
            return true;
        }

        public static void ValidateServerResponse(string head, string key)
        {
            var lines = head.Split(new[] { "\r\n" }, StringSplitOptions.None);
            var st = lines[0].Split(new[] { ' ' }, 3);
            if (st.Length < 2 || st[0] != "HTTP/1.1" || st[1] != "101")
            {
                // server proto_unsupported kabi kodni faqat X-DK-Error sarlavhasida yuboradi (tana bo'sh), kutish vaqtini Retry-After'da
                string? dkErr = null;
                long retryS = 0;
                for (int j = 1; j < lines.Length; j++)
                {
                    int cc = lines[j].IndexOf(':');
                    if (cc <= 0) continue;
                    string hk = lines[j].Substring(0, cc).Trim().ToLowerInvariant(), hv = lines[j].Substring(cc + 1).Trim();
                    if (hk == "x-dk-error" && SafeCode(hv)) dkErr = hv;
                    else if (hk == "retry-after" && long.TryParse(hv, NumberStyles.None, CultureInfo.InvariantCulture, out long ra)) retryS = Math.Min(ra, 86400);
                }
                throw new WsUpgradeRejectedException(st.Length >= 2 && int.TryParse(st[1], out int code) ? code : 0, dkErr, retryS, "server upgrade rad etdi: " + lines[0]);
            }
            string? accept = null, upgrade = null, conn = null;
            for (int i = 1; i < lines.Length; i++)
            {
                int c = lines[i].IndexOf(':');
                if (c <= 0) continue;
                string k = lines[i].Substring(0, c).Trim().ToLowerInvariant();
                string v = lines[i].Substring(c + 1).Trim();
                if (k == "sec-websocket-accept") accept = v;
                else if (k == "upgrade") upgrade = v;
                else if (k == "connection") conn = v;
                else if (k == "sec-websocket-extensions" && v.Length > 0) throw new WsProtocolException("kengaytma kutilmagan");
            }
            if (!HeaderHasToken(upgrade, "websocket") || !HeaderHasToken(conn, "upgrade")) throw new WsProtocolException("upgrade sarlavhalari yo'q");
            if (accept != AcceptKey(key)) throw new WsProtocolException("Sec-WebSocket-Accept mos emas");
        }
    }

    /// <summary>
    /// Matnli xabarlar uchun WebSocket ulanishi (oqim ustida). Ping'ga avtomatik pong, fragmentlarni yig'ish,
    /// UTF-8 qat'iy tekshiruvi, xabar hajmi chegarasi. Yuborish ketma-ket (semafor).
    /// </summary>
    public sealed class WsConnection : IDisposable
    {
        private readonly Stream _s;
        private readonly bool _isServer;
        private readonly int _maxMessage;
        private readonly SemaphoreSlim _send = new SemaphoreSlim(1, 1);
        private bool _closeSent;

        public WsConnection(Stream s, bool isServer, int maxMessage)
        {
            _s = s;
            _isServer = isServer;
            _maxMessage = maxMessage;
        }

        public bool CloseSent => _closeSent;
        public int? CloseCodeReceived { get; private set; }
        /// <summary>Server yopish sababi matni (RFC 6455 §5.5.1, UTF-8, &lt;= 123 bayt), masalan "proto_unsupported"; yo'q bo'lsa "".</summary>
        public string CloseReasonReceived { get; private set; } = "";

        /// <summary>Oxirgi pong vaqti (Environment.TickCount64 emas: netstandard2.0 uchun DateTime UTC).</summary>
        public DateTime LastPongUtc { get; private set; } = DateTime.UtcNow;

        /// <summary>Keyingi matnli xabar; ulanish yopilsa null.</summary>
        public async Task<string?> ReceiveTextAsync(CancellationToken ct)
        {
            var parts = new List<byte[]>();
            int total = 0;
            WsOpcode? msgOp = null;
            while (true)
            {
                var f = await WsFrameCodec.ReadAsync(_s, _isServer, _maxMessage, ct).ConfigureAwait(false);
                switch (f.Opcode)
                {
                    case WsOpcode.Ping:
                        await SendFrameAsync(WsOpcode.Pong, f.Payload, ct).ConfigureAwait(false);
                        continue;
                    case WsOpcode.Pong:
                        LastPongUtc = DateTime.UtcNow;
                        continue;
                    case WsOpcode.Close:
                        CloseCodeReceived = f.Payload.Length >= 2 ? (f.Payload[0] << 8) | f.Payload[1] : 1005;
                        if (f.Payload.Length == 1) throw new WsProtocolException("close freymi noto'g'ri");
                        if (f.Payload.Length > 2)
                        {
                            try { CloseReasonReceived = new System.Text.UTF8Encoding(false, true).GetString(f.Payload, 2, Math.Min(f.Payload.Length - 2, 123)); }
                            catch (ArgumentException) { CloseReasonReceived = ""; }
                        }
                        if (!_closeSent) await CloseAsync(CloseCodeReceived == 1005 ? 1000 : CloseCodeReceived.Value, ct).ConfigureAwait(false);
                        return null;
                    case WsOpcode.Text:
                    case WsOpcode.Binary:
                        if (msgOp != null) throw new WsProtocolException("fragment kutilgan edi");
                        msgOp = f.Opcode;
                        break;
                    case WsOpcode.Continuation:
                        if (msgOp == null) throw new WsProtocolException("kutilmagan continuation");
                        break;
                }
                total += f.Payload.Length;
                if (total > _maxMessage) throw new WsProtocolException("xabar juda katta", 1009);
                parts.Add(f.Payload);
                if (!f.Fin) continue;
                if (msgOp == WsOpcode.Binary) throw new WsProtocolException("binar xabar qabul qilinmaydi", 1003);
                var all = new byte[total];
                int off = 0;
                foreach (var p in parts) { Buffer.BlockCopy(p, 0, all, off, p.Length); off += p.Length; }
                try { return Codec.FromUtf8(all); }
                catch (DecoderFallbackException) { throw new WsProtocolException("UTF-8 noto'g'ri", 1007); }
                catch (ArgumentException) { throw new WsProtocolException("UTF-8 noto'g'ri", 1007); }
            }
        }

        public Task SendTextAsync(string text, CancellationToken ct) => SendFrameAsync(WsOpcode.Text, Codec.Utf8(text), ct);

        public Task PingAsync(CancellationToken ct) => SendFrameAsync(WsOpcode.Ping, Array.Empty<byte>(), ct);

        public async Task CloseAsync(int code, CancellationToken ct)
        {
            if (_closeSent) return;
            _closeSent = true;
            var p = new[] { (byte)(code >> 8), (byte)code };
            try { await SendFrameCoreAsync(WsOpcode.Close, p, ct).ConfigureAwait(false); }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
        }

        private async Task SendFrameAsync(WsOpcode op, byte[] payload, CancellationToken ct)
        {
            if (_closeSent) throw new IOException("ulanish yopilmoqda");
            await SendFrameCoreAsync(op, payload, ct).ConfigureAwait(false);
        }

        private async Task SendFrameCoreAsync(WsOpcode op, byte[] payload, CancellationToken ct)
        {
            byte[]? mask = _isServer ? null : Codec.Random(4);
            var bytes = WsFrameCodec.Encode(op, payload, true, mask);
            await _send.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await _s.WriteAsync(bytes, 0, bytes.Length, ct).ConfigureAwait(false);
                await _s.FlushAsync(ct).ConfigureAwait(false);
            }
            finally { _send.Release(); }
        }

        public void Dispose()
        {
            _send.Dispose();
            _s.Dispose();
        }
    }
}
