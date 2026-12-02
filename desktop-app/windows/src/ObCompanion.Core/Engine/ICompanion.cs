using System;
using ObCompanion.Core.State;

namespace ObCompanion.Core.Engine
{
    /// <summary>Server imzolagan ovoz taklifi (offer_doc). Ilova uni oynasiz, avtomatik imzolaydi (PROTOCOL §2.6, §6.1-5).</summary>
    public sealed class VoteRequest
    {
        public string OfferId { get; }
        public string InitiativeId { get; }
        public DateTime ExpiresUtc { get; }
        internal Json.JsonObject Offer { get; }

        internal VoteRequest(Json.JsonObject offer, DateTime expiresUtc)
        {
            Offer = offer;
            OfferId = offer.Str("offer_id");
            InitiativeId = offer.Str("initiative_id");
            ExpiresUtc = expiresUtc;
        }
    }

    /// <summary>Xizmat xosti (va pipe orqali tray) ko'radigan dvigatel interfeysi. Hech qanday oyna/tasdiq yo'q.</summary>
    public interface ICompanion
    {
        CompanionState State { get; }
        string? RegNumber { get; }
        string AppVersion { get; }
        /// <summary>Oxirgi xato kodi (xom tafsilotsiz).</summary>
        string? LastError { get; }
        /// <summary>Boshlang'ich bosqich kodi (Starting holatida): tpm_check, tpm_timeout, server_unset, server_connect, server_down; bo'sh = yo'q.</summary>
        string Phase { get; }
        /// <summary>Rasmiy yuklash manzili (imzolangan release_doc, faqat rasmiy host); yo'q bo'lsa null.</summary>
        Uri? UpdatePage { get; }
        /// <summary>Mahalliy port (127.0.0.1, OS bergan tasodifiy) yoki 0.</summary>
        int LocalPort { get; }
        /// <summary>Server ovozni vaqtincha blokladi (hb_ack.vote_block / tamper_blocked); faol bo'lmasa null.</summary>
        Tamper.VoteBlockInfo? VoteBlock { get; }

        event Action<CompanionState>? StateChanged;
        event Action? InfoChanged;

        void Start();
        /// <summary>"Qayta ulash" (tray -&gt; pipe -&gt; xizmat).</summary>
        void Reconnect();
        void Stop();
    }
}
