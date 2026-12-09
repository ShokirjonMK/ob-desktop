namespace ObCompanion.Core.Ipc
{
    /// <summary>Fayl jurnali siyosati: OB_DEBUG (local) yoki DEMO build (strict TLS + key_channel=dev) da yoqiladi; haqiqiy prod va lan'da YO'Q.</summary>
    public static class LogPolicy
    {
        public static bool FileLogWanted(bool debugBuild, bool prodTls, bool devKeys) => debugBuild || (prodTls && devKeys);
    }
}
