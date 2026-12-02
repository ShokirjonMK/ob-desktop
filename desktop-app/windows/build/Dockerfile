# obwin-builder: Open Budget Ovoz (Windows) uchun yig'ish muhiti. Faqat mahalliy, hech qayerga push qilinmaydi.
# Asos: Microsoft rasmiy .NET SDK (mcr). Qo'shimcha: msitools (wixl, msiinfo), osslsigncode (Authenticode), openssl,
# nodejs (mock server E2E uchun). net48 yig'ish Microsoft.NETFramework.ReferenceAssemblies NuGet paketi bilan.
FROM mcr.microsoft.com/dotnet/sdk:8.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends wixl msitools osslsigncode openssl nodejs python3 \
 && rm -rf /var/lib/apt/lists/*
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 NUGET_XMLDOC_MODE=skip
WORKDIR /src
