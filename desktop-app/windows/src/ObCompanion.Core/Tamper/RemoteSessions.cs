using System.Collections.Generic;

namespace ObCompanion.Core.Tamper
{
    /// <summary>WTS sessiyasi (WTSEnumerateSessions + WTSQuerySessionInformation): holat va mijoz protokoli.</summary>
    public sealed class WtsSession
    {
        /// <summary>WTS_CONNECTSTATE_CLASS: 0 Active, 1 Connected, 2 ConnectQuery, 3 Shadow, 4 Disconnected, 5 Idle, 6 Listen, 7 Reset, 8 Down, 9 Init.</summary>
        public int State { get; }
        /// <summary>WTSClientProtocolType: 0 konsol, 1 ICA (Citrix), 2 RDP; -1 = o'qib bo'lmadi.</summary>
        public int Protocol { get; }
        /// <summary>WTSIsRemoteSession (Windows 8+): true = masofaviy; null = o'qib bo'lmadi.</summary>
        public bool? IsRemote { get; }

        public WtsSession(int state, int protocol, bool? isRemote) { State = state; Protocol = protocol; IsRemote = isRemote; }
    }

    /// <summary>
    /// W-07: xizmat sessiya 0 da ishlaydi, GetSystemMetrics(SM_REMOTESESSION) u yerda doim 0. Shuning uchun barcha sessiyalar ko'rib
    /// chiqiladi: faol yoki ulangan (Active/Connected/Shadow) sessiyalardan birortasi konsol bo'lmasa (RDP/ICA yoki WTSIsRemoteSession)
    /// = remote_session. Ro'yxatni olib bo'lmasa yoki faol sessiya protokoli o'qilmasa = remote (fail-closed, eng qattiq).
    /// </summary>
    public static class RemoteSessions
    {
        public static bool AnyRemote(IList<WtsSession>? sessions)
        {
            if (sessions == null) return true;
            foreach (var s in sessions)
            {
                bool live = s.State == 0 || s.State == 1 || s.State == 3;
                if (!live) continue;
                if (s.IsRemote == true) return true;
                if (s.Protocol != 0) return true; // 1 ICA, 2 RDP, -1 o'qilmadi
            }
            return false;
        }
    }
}
