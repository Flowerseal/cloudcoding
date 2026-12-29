<#
.SYNOPSIS
    VMHarden - гостевая зачистка VMware-артефактов для анализной VM.

.DESCRIPTION
    Прячет внутри гостевой Windows следы VMware, по которым малварь
    понимает, что запущена в виртуалке. Меняет строки в реестре, имена
    устройств в Диспетчере устройств, гасит службы/процессы VMware Tools,
    подменяет MAC, создаёт "обжитые" артефакты.

    ВАЖНО - что НЕЛЬЗЯ убрать изнутри гостя (только через .vmx на хосте):
      * "Виртуальная машина: Да" в Диспетчере задач (вкладка ЦП)
      * бит гипервизора в CPUID
      * SMBIOS-таблицы на уровне железа
      * backdoor-порт 0x5658
    Для этого правь <VM>.vmx: hypervisor.cpuid.v0 = "FALSE" и др.
    Смотри vmware-vmx-hardening.txt.

    ПЕРЕД ЗАПУСКОМ: сделай снапшот VM и запусти PowerShell от Администратора.

.PARAMETER All
    Включить все блоки (кроме -Aggressive).

.PARAMETER Smbios      Подмена строк производителя/модели/BIOS/диска в реестре.
.PARAMETER Devices     Переименование устройств в Диспетчере устройств.
.PARAMETER Services    Отключить пользовательские службы VMware Tools.
.PARAMETER Aggressive  Доп. гасит драйверы VMware (может отвалиться сеть/мышь/экран).
.PARAMETER Mac         Сменить MAC на не-VMware OUI.
.PARAMETER Artifacts   Удалить ключи VMware в реестре + создать артефакты активности.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\VMHarden.ps1 -All

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\VMHarden.ps1 -Devices -Smbios
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$All,
    [switch]$Smbios,
    [switch]$Devices,
    [switch]$Services,
    [switch]$Aggressive,
    [switch]$Mac,
    [switch]$Artifacts,
    [switch]$NoBackup,

    # Личность, под которую маскируемся (ноутбук с RTX 4050 - всё согласовано).
    [string]$Vendor      = 'ASUSTeK COMPUTER INC.',
    [string]$Model       = 'ASUS TUF Gaming F15 FX507ZC4',
    [string]$BiosVendor  = 'American Megatrends International, LLC.',
    [string]$BiosVersion = 'FX507ZC4.312',
    [string]$Gpu         = 'NVIDIA GeForce RTX 4050 Laptop GPU',
    [string]$Disk        = 'Transcend TS64GMTS400',   # реальная 64 ГБ M.2 SSD модель
    [string]$Dvd         = 'HL-DT-ST DVDRAM GUD0N',
    [string]$MacOui      = 'F8B156'
)

# ---------------------------------------------------------------------------
# Проверки окружения
# ---------------------------------------------------------------------------
$admin = ([Security.Principal.WindowsPrincipal] `
          [Security.Principal.WindowsIdentity]::GetCurrent()
         ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) {
    Write-Error "Нужны права Администратора. Запусти PowerShell от админа."
    exit 1
}

if ($All) { $Smbios = $Devices = $Services = $Mac = $Artifacts = $true }
if (-not ($Smbios -or $Devices -or $Services -or $Aggressive -or $Mac -or $Artifacts)) {
    Write-Host "Ничего не выбрано. Используй -All или конкретные ключи. Справка: Get-Help .\VMHarden.ps1" -ForegroundColor Yellow
    exit 0
}

# ---------------------------------------------------------------------------
# Бэкап реестра (reg export -> папка backup_<дата>). Откат: reg import *.reg
# ---------------------------------------------------------------------------
$backupDir = Join-Path $PSScriptRoot ("backup_" + (Get-Date -Format 'yyyyMMdd_HHmmss'))
function Backup-Key([string]$hiveKey) {
    if ($NoBackup) { return }
    if (-not (Test-Path $backupDir)) { New-Item -ItemType Directory -Path $backupDir | Out-Null }
    $safe = ($hiveKey -replace '[\\:/&* ]', '_')
    if ($safe.Length -gt 150) { $safe = $safe.Substring(0,150) }
    reg export $hiveKey (Join-Path $backupDir "$safe.reg") /y 2>$null | Out-Null
}

function Set-Reg([string]$path, [string]$name, $value, [string]$type = 'String') {
    if ($PSCmdlet.ShouldProcess("$path\$name", "set = $value")) {
        if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
        New-ItemProperty -Path $path -Name $name -Value $value -PropertyType $type -Force | Out-Null
        Write-Host "  [reg] $path\$name = $value" -ForegroundColor DarkGray
    }
}

Write-Host "`n=== VMHarden ===" -ForegroundColor Cyan
Write-Host "Бэкап реестра: $(if($NoBackup){'ВЫКЛ'}else{$backupDir})`n" -ForegroundColor DarkGray

# ---------------------------------------------------------------------------
# 1. SMBIOS / строки производителя
# ---------------------------------------------------------------------------
if ($Smbios) {
    Write-Host "[1] Подмена SMBIOS-строк..." -ForegroundColor Green
    Backup-Key 'HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation'
    Backup-Key 'HKLM\HARDWARE\DESCRIPTION\System\BIOS'
    Backup-Key 'HKLM\SYSTEM\CurrentControlSet\Services\Disk\Enum'

    $sysInfo = 'HKLM:\SYSTEM\CurrentControlSet\Control\SystemInformation'
    Set-Reg $sysInfo 'SystemManufacturer' $Vendor
    Set-Reg $sysInfo 'SystemProductName'  $Model
    Set-Reg $sysInfo 'BIOSVendor'         $BiosVendor
    Set-Reg $sysInfo 'BIOSVersion'        $BiosVersion

    $biosKey = 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS'
    Set-Reg $biosKey 'SystemManufacturer'    $Vendor
    Set-Reg $biosKey 'SystemProductName'     $Model
    Set-Reg $biosKey 'BaseBoardManufacturer' $Vendor
    Set-Reg $biosKey 'BaseBoardProduct'      $Model
    Set-Reg $biosKey 'BIOSVendor'            $BiosVendor
    Set-Reg $biosKey 'BIOSVersion'           $BiosVersion

    Set-Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\Disk\Enum' '0' $Disk 'String'
}

# ---------------------------------------------------------------------------
# 5-helper. C#-хелпер: взять владение Enum-ключом и сменить FriendlyName
#   (Enum-ключи принадлежат TrustedInstaller, админ по умолчанию без записи)
# ---------------------------------------------------------------------------
function Initialize-RegHelper {
    if ("VmHide.Reg" -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using System.Security.AccessControl;
using System.Security.Principal;
namespace VmHide {
  public static class Reg {
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool OpenProcessToken(IntPtr h, uint a, out IntPtr t);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool LookupPrivilegeValue(string s, string n, out long l);
    [DllImport("advapi32.dll", SetLastError=true)] static extern bool AdjustTokenPrivileges(IntPtr t, bool d, ref TP np, int len, IntPtr p, IntPtr r);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [StructLayout(LayoutKind.Sequential)] struct TP { public int Count; public long Luid; public int Attr; }
    static void En(string p){ IntPtr t; OpenProcessToken(GetCurrentProcess(),0x28,out t); long l; LookupPrivilegeValue(null,p,out l); TP tp=new TP(); tp.Count=1; tp.Luid=l; tp.Attr=0x2; AdjustTokenPrivileges(t,false,ref tp,0,IntPtr.Zero,IntPtr.Zero); }
    public static string SetFriendly(string inst, string name){
      string sub = "SYSTEM\\CurrentControlSet\\Enum\\" + inst;
      try {
        En("SeTakeOwnershipPrivilege"); En("SeRestorePrivilege");
        var adm = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        using (RegistryKey ko = Registry.LocalMachine.OpenSubKey(sub, RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryRights.TakeOwnership)) {
          RegistrySecurity s = new RegistrySecurity(); s.SetOwner(adm); ko.SetAccessControl(s);
        }
        using (RegistryKey kp = Registry.LocalMachine.OpenSubKey(sub, RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryRights.ReadPermissions|RegistryRights.ChangePermissions)) {
          RegistrySecurity s = kp.GetAccessControl();
          s.AddAccessRule(new RegistryAccessRule(adm, RegistryRights.FullControl, AccessControlType.Allow));
          kp.SetAccessControl(s);
        }
        string old = "";
        using (RegistryKey kw = Registry.LocalMachine.OpenSubKey(sub, true)) {
          old = (kw.GetValue("FriendlyName") as string) ?? "";
          kw.SetValue("FriendlyName", name, RegistryValueKind.String);
        }
        return old;
      } catch (Exception e) { return "ERR:" + e.Message; }
    }
  }
}
'@
}

# ---------------------------------------------------------------------------
# 5. Переименование устройств в Диспетчере устройств (FriendlyName)
# ---------------------------------------------------------------------------
if ($Devices) {
    Write-Host "[5] Переименование устройств в Диспетчере устройств..." -ForegroundColor Green
    Initialize-RegHelper

    $vmRe = 'VMware|VMW|NECVMWar|Virtual NVMe|VMware20|Virtual Disk|VMCI|VMX'
    $devs = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName }

    foreach ($d in $devs) {
        $fn  = $d.FriendlyName
        $new = $null
        switch ($d.Class) {
            'DiskDrive' { if ($fn -match $vmRe) { $new = $Disk } }
            'CDROM'     { if ($fn -match $vmRe) { $new = $Dvd } }
            'Display'   { if ($fn -match $vmRe -or $fn -match 'Basic Display|Базовый видеоадаптер|Microsoft Basic') { $new = $Gpu } }
            'Computer'  { if ($fn -match $vmRe) { $new = "$Vendor $Model" } }
            'Net'       { if ($fn -match $vmRe) { $new = 'Intel(R) Ethernet Connection (7) I219-V' } }
            'Mouse'     { if ($fn -match $vmRe) { $new = 'HID-compliant mouse' } }
            default     {
                if ($fn -match $vmRe) {
                    if ($fn -match 'VMware20|VMware,\s*Inc\.') {
                        $new = "$Vendor $Model"
                    } else {
                        $new = ((($fn -replace 'VMware,?\s*(Inc\.?)?\s*','') -replace 'VMware','') -replace '\s+',' ').Trim()
                        if (-not $new -or $new.Length -lt 3) { $new = 'Standard system device' }
                    }
                }
            }
        }
        if ($new -and $new -ne $fn) {
            Backup-Key "HKLM\SYSTEM\CurrentControlSet\Enum\$($d.InstanceId)"
            if ($PSCmdlet.ShouldProcess($d.InstanceId, "FriendlyName -> $new")) {
                $res = [VmHide.Reg]::SetFriendly($d.InstanceId, $new)
                if ($res -like 'ERR:*') {
                    Write-Host "  [dev] НЕ удалось [$($d.Class)] '$fn': $res" -ForegroundColor Yellow
                } else {
                    Write-Host "  [dev] [$($d.Class)] '$fn' -> '$new'" -ForegroundColor DarkGray
                }
            }
        }
    }
    Write-Host "  Применить: перезагрузи VM (или 'Действие -> Обновить конфигурацию оборудования')" -ForegroundColor DarkGray
}

# ---------------------------------------------------------------------------
# 2. Службы и процессы VMware Tools (пользовательская часть)
# ---------------------------------------------------------------------------
if ($Services) {
    Write-Host "[2] Гашу пользовательские службы/процессы VMware..." -ForegroundColor Green

    $userProcs = 'vmtoolsd','vmwaretray','vmwareuser','VGAuthService','vm3dservice','vmacthlp'
    Get-Process | Where-Object { $_.Name -in $userProcs } | ForEach-Object {
        if ($PSCmdlet.ShouldProcess($_.Name, 'Stop-Process')) {
            Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
            Write-Host "  [proc] убит $($_.Name)" -ForegroundColor DarkGray
        }
    }

    $userSvc = 'VMTools','VGAuthService','vm3dservice','vmvss'
    foreach ($svc in $userSvc) {
        $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
        if ($s) {
            Backup-Key "HKLM\SYSTEM\CurrentControlSet\Services\$svc"
            if ($PSCmdlet.ShouldProcess($svc, 'disable service')) {
                Stop-Service $svc -Force -ErrorAction SilentlyContinue
                Set-Service  $svc -StartupType Disabled -ErrorAction SilentlyContinue
                Write-Host "  [svc] отключена $svc" -ForegroundColor DarkGray
            }
        }
    }
}

# ---------------------------------------------------------------------------
# 2b. Драйверы VMware (агрессивно, ломает функциональность)
# ---------------------------------------------------------------------------
if ($Aggressive) {
    Write-Host "[2b] AGGRESSIVE: гашу драйверы VMware (возможны потери сети/мыши/экрана)..." -ForegroundColor Red
    $drvSvc = 'vmhgfs','vmmemctl','vmmouse','vmrawdsk','vmusbmouse','vmxnet','vmxnet3',
              'vmx_svga','vm3dmp','vmci','vsepflt','vmaudio'
    foreach ($svc in $drvSvc) {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$svc"
        if (Test-Path $key) {
            Backup-Key "HKLM\SYSTEM\CurrentControlSet\Services\$svc"
            if ($PSCmdlet.ShouldProcess($svc, 'driver Start=4')) {
                Set-Reg $key 'Start' 4 'DWord'
                Write-Host "  [drv] $svc -> disabled" -ForegroundColor DarkGray
            }
        }
    }
}

# ---------------------------------------------------------------------------
# 3. MAC-адрес -> не-VMware OUI
# ---------------------------------------------------------------------------
if ($Mac) {
    Write-Host "[3] Смена MAC..." -ForegroundColor Green
    $oct = '{0:X2}{1:X2}{2:X2}' -f (Get-Random -Max 256),(Get-Random -Max 256),(Get-Random -Max 256)
    $newMac = ($MacOui.ToUpper() + $oct)
    Write-Host "  новый MAC: $newMac" -ForegroundColor DarkGray

    $adapter = Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | Select-Object -First 1
    if ($adapter) {
        $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
        Get-ChildItem $base -ErrorAction SilentlyContinue | ForEach-Object {
            $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
            if ($p.NetCfgInstanceId -eq $adapter.InterfaceGuid) {
                Backup-Key ($_.Name -replace 'HKEY_LOCAL_MACHINE','HKLM')
                Set-Reg $_.PSPath 'NetworkAddress' $newMac
                if ($PSCmdlet.ShouldProcess($adapter.Name, 'restart adapter')) {
                    Restart-NetAdapter -Name $adapter.Name -ErrorAction SilentlyContinue
                }
            }
        }
    } else {
        Write-Host "  активный адаптер не найден" -ForegroundColor Yellow
    }
}

# ---------------------------------------------------------------------------
# 4. Удаление ключей VMware + "обжитые" артефакты
# ---------------------------------------------------------------------------
if ($Artifacts) {
    Write-Host "[4] Чищу ключи VMware и создаю артефакты активности..." -ForegroundColor Green

    $vmwareKeys = @(
        'HKLM:\SOFTWARE\VMware, Inc.',
        'HKLM:\SOFTWARE\WOW6432Node\VMware, Inc.',
        'HKCU:\SOFTWARE\VMware, Inc.'
    )
    foreach ($k in $vmwareKeys) {
        if (Test-Path $k) {
            Backup-Key ($k -replace '^HKLM:','HKLM' -replace '^HKCU:','HKCU')
            if ($PSCmdlet.ShouldProcess($k, 'remove')) {
                Remove-Item $k -Recurse -Force -ErrorAction SilentlyContinue
                Write-Host "  [reg] удалён $k" -ForegroundColor DarkGray
            }
        }
    }

    # Имитация живого пользователя: документы с "возрастом"
    $docs = [Environment]::GetFolderPath('MyDocuments')
    $names = 'otchet_q4.docx','smeta.xlsx','prezentaciya.pptx','zametki.txt','foto_otpusk.jpg'
    foreach ($n in $names) {
        $fp = Join-Path $docs $n
        if ($PSCmdlet.ShouldProcess($fp, 'create')) {
            "placeholder" | Out-File $fp -Encoding utf8 -ErrorAction SilentlyContinue
            (Get-Item $fp).LastWriteTime = (Get-Date).AddDays(-(Get-Random -Min 5 -Max 400))
        }
    }
    Write-Host "  [files] создано $($names.Count) документов в $docs" -ForegroundColor DarkGray
}

Write-Host "`nГотово. ПЕРЕЗАГРУЗИ VM, затем прогони VMCheck.ps1 для сверки." -ForegroundColor Cyan
Write-Host "Откат: reg import всех .reg из папки '$backupDir'." -ForegroundColor DarkGray
Write-Host "НАПОМИНАНИЕ: 'Виртуальная машина: Да' в Диспетчере задач и CPUID" -ForegroundColor Yellow
Write-Host "убираются ТОЛЬКО правкой .vmx на хосте (см. vmware-vmx-hardening.txt).`n" -ForegroundColor Yellow
