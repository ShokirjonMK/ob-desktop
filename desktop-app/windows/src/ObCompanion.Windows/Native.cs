using System;
using System.Runtime.InteropServices;

namespace ObCompanion.Windows
{
    /// <summary>
    /// P/Invoke e'lonlari. Hammasi FAQAT O'QISH yoki ilovaning o'z kalitlari (PCP foydalanuvchi kaliti) uchun.
    /// Administrator huquqi talab qilinmaydigan API'lar tanlangan.
    /// </summary>
    internal static class Native
    {
        // ---------------- ncrypt.dll (CNG Key Storage, Microsoft Platform Crypto Provider) ----------------
        internal const string MsPlatformCryptoProvider = "Microsoft Platform Crypto Provider";
        internal const string BcryptRsaAlgorithm = "RSA";
        internal const string NcryptLengthProperty = "Length";
        internal const string PcpEkPub = "PCP_EKPUB";
        internal const string PcpRsaEkNvCert = "PCP_RSA_EKNVCERT";
        internal const string PcpEccEkNvCert = "PCP_ECC_EKNVCERT";
        internal const string PcpEkCert = "PCP_EKCERT";
        internal const string PcpEkNvCert = "PCP_EKNVCERT";
        internal const string PcpKeyUsagePolicy = "PCP_KEY_USAGE_POLICY";
        internal const string PcpIdBinding = "PCP_TPM12_IDBINDING";
        internal const string PcpIdActivation = "PCP_TPM12_IDACTIVATION";
        internal const string PcpPlatformType = "PCP_PLATFORM_TYPE";
        internal const string PcpProviderVersion = "PCP_PROVIDER_VERSION";
        internal const uint PcpIdentityKey = 0x00000008;
        internal const uint PcpSignatureKey = 0x00000001;
        internal const string PcpPlatformHandle = "PCP_PLATFORMHANDLE";
        internal const string NcryptKeyUsageProperty = "Key Usage";
        internal const uint NcryptAllowSigningFlag = 0x00000002;
        internal const uint NcryptClaimPlatform = 0x00010000;
        internal const uint NcryptBufferTpmPlatformClaimPcrMask = 80;
        internal const uint NcryptBufferTpmPlatformClaimNonce = 81;
        internal const uint NcryptOverwriteKeyFlag = 0x00000080;
        internal const uint NcryptSilentFlag = 0x00000040;
        internal const uint BcryptPadPkcs1 = 0x00000002;
        internal const int NteBadKeyset = unchecked((int)0x80090016);
        internal const int NteNotFound = unchecked((int)0x80090011);
        internal const int CryptENotFound = unchecked((int)0x80092004);
        internal const int NteExists = unchecked((int)0x8009000F);

        [StructLayout(LayoutKind.Sequential)]
        internal struct NCryptBuffer
        {
            public uint cbBuffer;
            public uint BufferType;
            public IntPtr pvBuffer;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct NCryptBufferDesc
        {
            public uint ulVersion;
            public uint cBuffers;
            public IntPtr pBuffers;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct BcryptPkcs1PaddingInfo
        {
            public string pszAlgId;
        }

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        internal static extern int NCryptOpenStorageProvider(out IntPtr phProvider, string pszProviderName, uint dwFlags);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        internal static extern int NCryptOpenKey(IntPtr hProvider, out IntPtr phKey, string pszKeyName, uint dwLegacyKeySpec, uint dwFlags);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        internal static extern int NCryptCreatePersistedKey(IntPtr hProvider, out IntPtr phKey, string pszAlgId, string pszKeyName, uint dwLegacyKeySpec, uint dwFlags);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        internal static extern int NCryptGetProperty(IntPtr hObject, string pszProperty, byte[]? pbOutput, int cbOutput, out int pcbResult, uint dwFlags);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode, EntryPoint = "NCryptGetProperty")]
        internal static extern int NCryptGetPropertyPtr(IntPtr hObject, string pszProperty, out IntPtr pbOutput, int cbOutput, out int pcbResult, uint dwFlags);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        internal static extern int NCryptSetProperty(IntPtr hObject, string pszProperty, byte[] pbInput, int cbInput, uint dwFlags);

        [DllImport("ncrypt.dll")]
        internal static extern int NCryptFinalizeKey(IntPtr hKey, uint dwFlags);

        [DllImport("ncrypt.dll")]
        internal static extern int NCryptDeleteKey(IntPtr hKey, uint dwFlags);

        [DllImport("ncrypt.dll")]
        internal static extern int NCryptFreeObject(IntPtr hObject);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        internal static extern int NCryptSignHash(IntPtr hKey, ref BcryptPkcs1PaddingInfo pPaddingInfo, byte[] pbHashValue, int cbHashValue, byte[]? pbSignature, int cbSignature, out int pcbResult, uint dwFlags);

        [DllImport("ncrypt.dll", CharSet = CharSet.Unicode)]
        internal static extern int NCryptExportKey(IntPtr hKey, IntPtr hExportKey, string pszBlobType, IntPtr pParameterList, byte[]? pbOutput, int cbOutput, out int pcbResult, uint dwFlags);

        [DllImport("ncrypt.dll")]
        internal static extern int NCryptCreateClaim(IntPtr hSubjectKey, IntPtr hAuthorityKey, uint dwClaimType, ref NCryptBufferDesc pParameterList, byte[]? pbClaimBlob, int cbClaimBlob, out int pcbResult, uint dwFlags);

        // ---------------- crypt32.dll (EK sertifikat do'koni) ----------------
        [StructLayout(LayoutKind.Sequential)]
        internal struct CertContext
        {
            public uint dwCertEncodingType;
            public IntPtr pbCertEncoded;
            public uint cbCertEncoded;
            public IntPtr pCertInfo;
            public IntPtr hCertStore;
        }

        [DllImport("crypt32.dll", SetLastError = true)]
        internal static extern IntPtr CertEnumCertificatesInStore(IntPtr hCertStore, IntPtr pPrevCertContext);

        [DllImport("crypt32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CertCloseStore(IntPtr hCertStore, uint dwFlags);

        // ---------------- tbs.dll (TPM Base Services) ----------------
        [StructLayout(LayoutKind.Sequential)]
        internal struct TpmDeviceInfo
        {
            public uint structVersion;
            public uint tpmVersion;        // 1 = TPM 1.2, 2 = TPM 2.0
            public uint tpmInterfaceType;
            public uint tpmImpRevision;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct TbsContextParams2
        {
            public uint version;           // TBS_CONTEXT_VERSION_TWO = 2
            public uint flags;             // includeTpm20 = 0x4
        }

        internal const uint TbsSuccess = 0;
        internal const uint TbsEDeviceNotReady = 0x80284006; // TPM yo'q yoki o'chirilgan (shunga o'xshash kodlar)
        internal const uint TbsETpmNotFound = 0x8028400F;

        [DllImport("tbs.dll")]
        internal static extern uint Tbsi_GetDeviceInfo(uint size, ref TpmDeviceInfo info);

        [DllImport("tbs.dll")]
        internal static extern uint Tbsi_Context_Create(ref TbsContextParams2 pContextParams, out IntPtr phContext);

        [DllImport("tbs.dll")]
        internal static extern uint Tbsip_Context_Close(IntPtr hContext);

        [DllImport("tbs.dll")]
        internal static extern uint Tbsip_Submit_Command(IntPtr hContext, uint locality, uint priority, byte[] pabCommand, uint cbCommand, byte[] pabResult, ref uint pcbResult);

        [DllImport("tbs.dll")]
        internal static extern uint Tbsi_Get_TCG_Log(IntPtr hContext, byte[]? pOutputBuf, ref uint pOutputBufLen);

        // ---------------- kernel32 / ntdll / user32 ----------------
        internal const uint Rsmb = 0x52534D42; // 'RSMB'

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern uint GetSystemFirmwareTable(uint firmwareTableProviderSignature, uint firmwareTableId, byte[]? pFirmwareTableBuffer, uint bufferSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetFirmwareType(out uint firmwareType); // 1 = BIOS, 2 = UEFI

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool IsWow64Process2(IntPtr hProcess, out ushort processMachine, out ushort nativeMachine);

        [DllImport("kernel32.dll")]
        internal static extern IntPtr GetCurrentProcess();

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct OsVersionInfoEx
        {
            public int dwOSVersionInfoSize;
            public int dwMajorVersion;
            public int dwMinorVersion;
            public int dwBuildNumber;
            public int dwPlatformId;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string szCSDVersion;
            public ushort wServicePackMajor;
            public ushort wServicePackMinor;
            public ushort wSuiteMask;
            public byte wProductType;
            public byte wReserved;
        }

        [DllImport("ntdll.dll")]
        internal static extern int RtlGetVersion(ref OsVersionInfoEx info);

        internal const int SmRemoteSession = 0x1000;

        [DllImport("user32.dll")]
        internal static extern int GetSystemMetrics(int index);

        [StructLayout(LayoutKind.Sequential)]
        internal struct StorageDeviceNumber
        {
            public uint DeviceType;
            public uint DeviceNumber;
            public uint PartitionNumber;
        }

        internal const uint IoctlStorageGetDeviceNumber = 0x002D1080;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool DeviceIoControl(Microsoft.Win32.SafeHandles.SafeFileHandle h, uint code, IntPtr inBuf, uint inSize, out StorageDeviceNumber outBuf, uint outSize, out uint returned, IntPtr overlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool AttachConsole(int processId);

        internal const int AttachParentProcess = -1;

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SetProcessDPIAware();

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SetProcessDpiAwarenessContext(IntPtr value);

        [DllImport("dwmapi.dll")]
        internal static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);
    }
}
