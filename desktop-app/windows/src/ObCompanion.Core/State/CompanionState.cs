using System;

namespace ObCompanion.Core.State
{
    /// <summary>Ilova holati (spec/PROTOCOL.md §7.1 ga mos; UI, tray va mahalliy port shu holatni ko'rsatadi).</summary>
    public enum CompanionState
    {
        /// <summary>Ishga tushmoqda / TPM tekshirilmoqda (CHECK_TPM).</summary>
        Starting,
        /// <summary>TPM 2.0 topilmadi yoki o'chiq (TPM_MISSING): bu kompyuterdan ovoz berib bo'lmaydi.</summary>
        NoTpm,
        /// <summary>Ro'yxatdan o'tmoqda (REGISTERING).</summary>
        Registering,
        /// <summary>Server doimiy rad etdi: tpm_untrusted, vm_detected, os_unsupported... (UNSUPPORTED).</summary>
        Unsupported,
        /// <summary>WS kanaliga ulanmoqda.</summary>
        Connecting,
        /// <summary>Kanal tayyor (ready + hb_ack oqimi) (ONLINE). Hisobga ulash ovoz paytida saytda (LOCAL-PORT §6).</summary>
        Online,
        /// <summary>Aloqa yo'q (OFFLINE): qayta ulanish kutilmoqda; ovoz yo'q.</summary>
        Offline,
        /// <summary>Qurilma bekor qilingan/bloklangan (REVOKED): terminal.</summary>
        Revoked,
        /// <summary>Karantin (QUARANTINED): faqat foydalanuvchi "qayta tekshirish" bosganda bitta urinish.</summary>
        Quarantined,
        /// <summary>Majburiy yangilash (OUTDATED).</summary>
        UpdateRequired,
        /// <summary>Kill-switch (DISABLED): config kuzatiladi.</summary>
        Disabled,
    }

    /// <summary>
    /// Holat mashinasi: ruxsatsiz o'tish e'tiborsiz (crash emas, false). Qoidalar: Online faqat Connecting dan;
    /// terminal holatlar (Revoked, UpdateRequired, Unsupported, NoTpm) faqat Starting ga (foydalanuvchi "qayta tekshirish").
    /// Thread-safe.
    /// </summary>
    public sealed class StateMachine
    {
        private readonly object _lock = new object();
        private CompanionState _state = CompanionState.Starting;

        public event Action<CompanionState, CompanionState>? Changed;

        public CompanionState Current { get { lock (_lock) return _state; } }

        public static bool Allowed(CompanionState from, CompanionState to)
        {
            if (from == to) return true;
            switch (from)
            {
                case CompanionState.Revoked:
                case CompanionState.UpdateRequired:
                case CompanionState.Unsupported:
                case CompanionState.NoTpm:
                    return to == CompanionState.Starting;
            }
            if (to == CompanionState.Online) return from == CompanionState.Connecting;
            return true;
        }

        public bool TryMove(CompanionState next)
        {
            CompanionState prev;
            lock (_lock)
            {
                prev = _state;
                if (prev == next) return true;
                if (!Allowed(prev, next)) return false;
                _state = next;
            }
            Changed?.Invoke(prev, next);
            return true;
        }

        /// <summary>Ovoz faqat Online holatida (PROTOCOL.md §7.1).</summary>
        public static bool VoteAvailable(CompanionState s) => s == CompanionState.Online;

        public static string Code(CompanionState s)
        {
            switch (s)
            {
                case CompanionState.Starting: return "starting";
                case CompanionState.NoTpm: return "no_tpm";
                case CompanionState.Registering: return "registering";
                case CompanionState.Unsupported: return "unsupported";
                case CompanionState.Connecting: return "connecting";
                case CompanionState.Online: return "online";
                case CompanionState.Offline: return "offline";
                case CompanionState.Revoked: return "revoked";
                case CompanionState.Quarantined: return "quarantined";
                case CompanionState.UpdateRequired: return "update_required";
                case CompanionState.Disabled: return "disabled";
                default: return "unknown";
            }
        }
    }
}
