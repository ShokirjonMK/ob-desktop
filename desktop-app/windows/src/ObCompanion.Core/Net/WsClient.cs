using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Threading;
using System.Threading.Tasks;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Net
{
    /// <summary>
    /// Server WebSocket mijozi (base_url dan hosil bo'lgan manzil): TCP + SslStream (SChannel, pin tekshiruvi) + RFC 6455 (subprotocol ob-dk.v1, siqishsiz).
    /// ClientWebSocket ishlatilmaydi: net48 da sertifikat tekshiruvi global (ServicePointManager) bo'lardi.
    /// </summary>
    public static class WsClient
    {
        public const string Subprotocol = "ob-dk.v1";
        public const int MaxFrame = 16 * 1024;

        /// <param name="wsUrl">wss://host[:port][/prefiks]/api/desktop/v1/ws; ws:// faqat LAN/dev build base'idan (TLS yo'q, pins = null).</param>
        /// <param name="proxy">tizim proksisi (K9): berilsa HTTP CONNECT tunnel orqali (ws:// uchun ham). null = to'g'ridan-to'g'ri.</param>
        public static async Task<WsConnection> ConnectAsync(string wsUrl, TlsPins? pins, string appHeader, CancellationToken ct, Uri? proxy = null)
        {
            var u = new Uri(wsUrl, UriKind.Absolute);
            bool tls = u.Scheme == "wss";
            if (!tls && u.Scheme != "ws") throw new WsProtocolException("ws sxemasi");
            if (tls && pins == null) throw new WsProtocolException("pinsiz TLS taqiq");
            var (tcp, raw) = await TcpDial.ConnectAsync(u.DnsSafeHost, u.Port, proxy, ct).ConfigureAwait(false);
            Stream? stream = null;
            try
            {
                if (tls)
                {
                    var ssl = new SslStream(raw, false, (s, c, ch, e) => pins!.Validate(c, ch, e));
                    stream = ssl;
                    // Tls13 = 12288 (netstandard2.0 enumida yo'q); Windows 10 SChannel TLS 1.3 ni qo'llamaydi -> 1.2 (server siyosati hal qiladi)
                    var auth = ssl.AuthenticateAsClientAsync(u.Host, null, SslProtocols.Tls12 | (SslProtocols)12288, false);
                    if (await Task.WhenAny(auth, Task.Delay(TcpDial.ConnectTimeoutMs, ct)).ConfigureAwait(false) != auth)
                    {
                        _ = auth.ContinueWith(t => _ = t.Exception, TaskScheduler.Default);
                        throw new TimeoutException("tls handshake");
                    }
                    await auth.ConfigureAwait(false);
                }
                else stream = raw;
                string host = u.IsDefaultPort ? u.Host : u.Host + ":" + u.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
                var (request, key) = WsHandshake.BuildClientRequest(host, u.AbsolutePath, new[]
                {
                    new KeyValuePair<string, string>("Sec-WebSocket-Protocol", Subprotocol),
                    new KeyValuePair<string, string>("X-DK-Proto", "1"),
                    new KeyValuePair<string, string>("X-DK-App", appHeader),
                });
                var rb = Codec.Utf8(request);
                await stream.WriteAsync(rb, 0, rb.Length, ct).ConfigureAwait(false);
                await stream.FlushAsync(ct).ConfigureAwait(false);
                var read = WsHandshake.ReadHeadAsync(stream, 8192, ct);
                if (await Task.WhenAny(read, Task.Delay(TcpDial.ConnectTimeoutMs, ct)).ConfigureAwait(false) != read)
                {
                    _ = read.ContinueWith(t => _ = t.Exception, TaskScheduler.Default);
                    throw new TimeoutException("ws upgrade");
                }
                string head = await read.ConfigureAwait(false);
                try { WsHandshake.ValidateServerResponse(head, key); }
                catch (WsUpgradeRejectedException ur) when (ur.Status >= 400 && ur.Status <= 499)
                {
                    // O-6: rad javobi tanasidagi xato kodi (proto_unsupported = terminal "yangilash kerak", qayta urinilmaydi)
                    string? bodyCode = ur.ErrorCode ?? await ReadErrorCodeAsync(stream, ct).ConfigureAwait(false);
                    throw new WsUpgradeRejectedException(ur.Status, bodyCode, ur.RetryAfterS, ur.Message);
                }
                if (!HasSubprotocol(head)) throw new WsProtocolException("subprotocol ob-dk.v1 tasdiqlanmadi");
                return new WsConnection(new OwnedStream(stream, tcp), isServer: false, maxMessage: MaxFrame);
            }
            catch
            {
                stream?.Dispose();
                raw.Dispose();
                tcp.Dispose();
                throw;
            }
        }

        /// <summary>Rad javobining tanasidan (&lt;= 2 KiB, 2 s) `error.code`; o'qib bo'lmasa null.</summary>
        private static async Task<string?> ReadErrorCodeAsync(Stream stream, CancellationToken ct)
        {
            var buf = new byte[2048];
            int n = 0;
            try
            {
                using (var to = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    to.CancelAfter(2000);
                    using (to.Token.Register(stream.Dispose))
                    {
                        while (n < buf.Length)
                        {
                            int r = await stream.ReadAsync(buf, n, buf.Length - n, to.Token).ConfigureAwait(false);
                            if (r <= 0) break;
                            n += r;
                        }
                    }
                }
            }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
            catch (OperationCanceledException) { }
            return WsHandshake.ErrorCodeFromBody(System.Text.Encoding.UTF8.GetString(buf, 0, n));
        }

        private static bool HasSubprotocol(string head)
        {
            foreach (var line in head.Split(new[] { "\r\n" }, StringSplitOptions.None))
            {
                int c = line.IndexOf(':');
                if (c > 0 && string.Equals(line.Substring(0, c).Trim(), "Sec-WebSocket-Protocol", StringComparison.OrdinalIgnoreCase))
                    return line.Substring(c + 1).Trim() == Subprotocol;
            }
            return false;
        }

        /// <summary>Oqim yopilganda TcpClient ham yopiladi.</summary>
        private sealed class OwnedStream : Stream
        {
            private readonly Stream _inner;
            private readonly TcpClient _tcp;
            public OwnedStream(Stream inner, TcpClient tcp) { _inner = inner; _tcp = tcp; }
            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => true;
            public override long Length => throw new NotSupportedException();
            public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
            public override void Flush() => _inner.Flush();
            public override Task FlushAsync(CancellationToken ct) => _inner.FlushAsync(ct);
            public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
            public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => _inner.ReadAsync(buffer, offset, count, ct);
            public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
            public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken ct) => _inner.WriteAsync(buffer, offset, count, ct);
            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
            public override void SetLength(long value) => throw new NotSupportedException();
            protected override void Dispose(bool disposing)
            {
                if (disposing) { _inner.Dispose(); _tcp.Dispose(); }
                base.Dispose(disposing);
            }
        }
    }
}
