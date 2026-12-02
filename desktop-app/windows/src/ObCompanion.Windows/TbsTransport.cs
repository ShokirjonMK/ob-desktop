using System;
using System.Collections.Generic;
using System.Globalization;
using ObCompanion.Core.Tpm;

namespace ObCompanion.Windows
{
    /// <summary>
    /// Xom TPM 2.0 transporti: o'z TBS konteksti (Tbsi_Context_Create, TPM 2.0). Transient handle'lar shu kontekstga xos
    /// (TBS virtualizatsiya qiladi). Oddiy foydalanuvchida TBS ayrim buyruqlarni bloklaydi (ActivateCredential: 0x80280400):
    /// ro'yxat LocalSystem xizmatida bajariladi.
    /// </summary>
    public sealed class TbsTransport : ITpmTransport, IDisposable
    {
        public const uint TbsEBlocked = 0x80280400;
        private IntPtr _ctx;

        public TbsTransport()
        {
            var p = new Native.TbsContextParams2 { version = 2, flags = 0x4 };
            uint rc = Native.Tbsi_Context_Create(ref p, out _ctx);
            if (rc != Native.TbsSuccess) throw new TbsException("tbs_context", rc);
        }

        public byte[] Submit(byte[] command)
        {
            if (_ctx == IntPtr.Zero) throw new ObjectDisposedException(nameof(TbsTransport));
            var resp = new byte[8192];
            uint len = (uint)resp.Length;
            uint rc = Native.Tbsip_Submit_Command(_ctx, 0, 200, command, (uint)command.Length, resp, ref len);
            if (rc != Native.TbsSuccess) throw new TbsException("tbs_submit", rc);
            Array.Resize(ref resp, (int)len);
            return resp;
        }

        public void Dispose()
        {
            if (_ctx != IntPtr.Zero) { Native.Tbsip_Context_Close(_ctx); _ctx = IntPtr.Zero; }
        }

        /// <summary>
        /// Xizmat uchun tayyor attestor (xom TBS). <paramref name="certFallback"/>: EK sertifikati NV'da bo'lmasa (masalan
        /// <c>() =&gt; { var c = new PcpAttestor().GetEkCertificates(out var s); return (c, s); }</c>: PCP_EKCERT do'koni, admin shart emas).
        /// Xatoda bo'sh ro'yxat qaytariladi (server sertifikatni o'zi oladi, CRYPTO §4.3).
        /// </summary>
        public static RawTpmAttestor OpenAttestor(Func<(IList<byte[]> certs, string source)>? certFallback = null)
            => new RawTpmAttestor(new TbsTransport(), certFallback == null ? null : () =>
            {
                try { return certFallback(); }
                catch (Exception e) when (!(e is OutOfMemoryException)) { return (new List<byte[]>(), "none"); }
            });
    }

    /// <summary>TBS xatosi (TPM javob kodi emas): 0x80280400 = buyruq bloklangan (huquq yetmaydi).</summary>
    public sealed class TbsException : Exception
    {
        public uint Code { get; }
        public bool Blocked => Code == TbsTransport.TbsEBlocked;
        public TbsException(string what, uint code) : base(what + " 0x" + code.ToString("X8", CultureInfo.InvariantCulture)) { Code = code; }
        public TbsException() : base("tbs") { }
        public TbsException(string message) : base(message) { }
        public TbsException(string message, Exception inner) : base(message, inner) { }
    }
}
