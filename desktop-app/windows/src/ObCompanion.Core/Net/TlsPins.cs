using System;
using System.Collections.Generic;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using ObCompanion.Core.Util;

namespace ObCompanion.Core.Net
{
    /// <summary>
    /// TLS SPKI pinlash (PROTOCOL.md §2.1): tizim CA tekshiruvi VA zanjirdagi kamida bitta sertifikatning
    /// sha256/&lt;b64u(SHA-256(SPKI DER))&gt; qiymati pin to'plamida. Pin to'plami = build pinlari ∪ config pinlari (faqat qo'shadi).
    /// Pinsiz zaxira yo'l YO'Q.
    /// </summary>
    public sealed class TlsPins
    {
        private readonly object _lock = new object();
        private readonly HashSet<string> _build;
        private HashSet<string> _all;

        /// <summary>Faqat testlar (o'z-imzoli mock server) uchun: tizim CA zanjiri talab qilinmaydi, pin baribir majburiy.</summary>
        public bool RequireSystemTrust { get; }

        public string? LastFailure { get; private set; }

        public TlsPins(IEnumerable<string> buildPins, bool requireSystemTrust = true)
        {
            _build = new HashSet<string>(StringComparer.Ordinal);
            foreach (var p in buildPins) if (IsPin(p)) _build.Add(p);
            if (_build.Count == 0) throw new ArgumentException("kamida bitta build pin kerak", nameof(buildPins));
            _all = new HashSet<string>(_build, StringComparer.Ordinal);
            RequireSystemTrust = requireSystemTrust;
        }

        public static bool IsPin(string p) => p != null && p.StartsWith("sha256/", StringComparison.Ordinal) && p.Length == 7 + 43;

        /// <summary>Config pinlari qo'shiladi; build pinlari hech qachon olib tashlanmaydi.</summary>
        public void SetConfigPins(IEnumerable<string> pins)
        {
            var n = new HashSet<string>(_build, StringComparer.Ordinal);
            foreach (var p in pins) if (IsPin(p)) n.Add(p);
            lock (_lock) _all = n;
        }

        public bool Contains(string pin) { lock (_lock) return _all.Contains(pin); }

        public static string PinOf(byte[] spki) => "sha256/" + Codec.B64Url(Codec.Sha256(spki));

        /// <summary>SslStream / HttpClientHandler tekshiruv chaqiruvi.</summary>
        public bool Validate(X509Certificate? cert, X509Chain? chain, SslPolicyErrors errors)
        {
            if (cert == null) { LastFailure = "no_cert"; return false; }
            if (RequireSystemTrust && errors != SslPolicyErrors.None) { LastFailure = "tls_untrusted:" + errors; return false; }
            if (!RequireSystemTrust && (errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0) { LastFailure = "tls_name"; return false; }
            var ders = new List<byte[]> { cert.GetRawCertData() };
            if (chain != null) foreach (var e in chain.ChainElements) ders.Add(e.Certificate.RawData);
            foreach (var der in ders)
            {
                byte[]? spki;
                try { spki = SpkiOfCertificate(der); }
                catch (FormatException) { continue; }
                if (spki != null && Contains(PinOf(spki))) { LastFailure = null; return true; }
            }
            LastFailure = "pin_mismatch";
            return false;
        }

        /// <summary>X.509 DER dan SubjectPublicKeyInfo TLV (Certificate -&gt; TBSCertificate -&gt; 7-element).</summary>
        public static byte[] SpkiOfCertificate(byte[] der)
        {
            int p = 0;
            var cert = Read(der, ref p, out _, 0x30);
            int q = 0;
            var tbs = Read(cert, ref q, out _, 0x30);
            int t = 0;
            if (tbs.Length > 0 && tbs[0] == 0xA0) Read(tbs, ref t, out _, 0xA0); // version [0]
            Read(tbs, ref t, out _, 0x02); // serialNumber
            Read(tbs, ref t, out _, 0x30); // signature
            Read(tbs, ref t, out _, 0x30); // issuer
            Read(tbs, ref t, out _, 0x30); // validity
            Read(tbs, ref t, out _, 0x30); // subject
            int start = t;
            Read(tbs, ref t, out _, 0x30); // subjectPublicKeyInfo
            var spki = new byte[t - start];
            Buffer.BlockCopy(tbs, start, spki, 0, spki.Length);
            return spki;
        }

        private static byte[] Read(byte[] b, ref int o, out int headerLen, byte tag)
        {
            int start = o;
            if (o + 2 > b.Length || b[o] != tag) throw new FormatException("DER teg");
            o++;
            int len = b[o++];
            if (len >= 0x80)
            {
                int n = len & 0x7F;
                if (n == 0 || n > 4 || o + n > b.Length) throw new FormatException("DER uzunlik");
                len = 0;
                for (int i = 0; i < n; i++) len = (len << 8) | b[o++];
            }
            headerLen = o - start;
            if (len < 0 || o + len > b.Length) throw new FormatException("DER qisqa");
            var r = new byte[len];
            Buffer.BlockCopy(b, o, r, 0, len);
            o += len;
            return r;
        }
    }
}
