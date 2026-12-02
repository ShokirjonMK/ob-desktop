# UI Automation: berilgan jarayon (PID) oynalaridan nomi Names ro'yxatida bo'lgan tugmani bosadi (Invoke). Topilsa 0, aks holda 1.
# Real-TPM E2E (real-tpm-e2e.sh) rozilik / juftlash / ovoz oynalarini shu bilan bosadi (ilova kodi o'zgartirilmaydi).
param([Parameter(Mandatory)][int]$ProcessId, [Parameter(Mandatory)][string[]]$Names, [int]$TimeoutSec = 30)
$Names = @($Names | ForEach-Object { $_ -split '\|'})
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$deadline = (Get-Date).AddSeconds($TimeoutSec)
$pidCond = New-Object Windows.Automation.PropertyCondition ([Windows.Automation.AutomationElement]::ProcessIdProperty), $ProcessId
while ((Get-Date) -lt $deadline) {
    $wins = [Windows.Automation.AutomationElement]::RootElement.FindAll([Windows.Automation.TreeScope]::Children, $pidCond)
    foreach ($w in $wins) {
        # Modal dialoglar (rozilik, juftlash, ovoz) holat oynasining ichida ControlType.Window yoki alohida top-level oyna bo'lib chiqadi.
        # Holat oynasining o'z "Ulash" (kod kiritish) tugmasi bosilmasin: ComboBox bor oyna faqat ichki dialoglari bilan qaraladi.
        $roots = @()
        $hasCombo = $false
        $all = $w.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition)
        foreach ($x in $all) {
            if ($x.Current.ControlType -eq [Windows.Automation.ControlType]::ComboBox) { $hasCombo = $true }
            if ($x.Current.ControlType -eq [Windows.Automation.ControlType]::Window) { $roots += $x }
        }
        if (-not $hasCombo) { $roots += $w }
        $btns = @()
        foreach ($r in $roots) { $btns += @($r.FindAll([Windows.Automation.TreeScope]::Descendants, [Windows.Automation.Condition]::TrueCondition)) }
        foreach ($b in $btns) {
            $nm = $b.Current.Name
            if ($Names -contains $nm) {
                # Tugma UIA'da Button yoki Pane (Theme.Apply FlatStyle) bo'lib ko'rinadi: InvokePattern (MSAA proksi orqali)
                $pat = $null
                if ($b.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$pat)) { try { $pat.Invoke() } catch { } }   # dialog yopilganda element yo'qoladi: bu muvaffaqiyat
                else { continue }
                Write-Output ("clicked: " + $nm)
                exit 0
            }
        }
    }
    Start-Sleep -Milliseconds 400
}
Write-Output ("not found: " + ($Names -join ','))
exit 1
