<#
.SYNOPSIS
    VMCheck - сканер anti-VM артефактов VMware внутри гостевой Windows.

.DESCRIPTION
    Проверяет те же индикаторы, которые ищет малварь, когда определяет
    факт запуска в виртуалке (VMware). Ничего не меняет - только читает.
    Запусти ДО и ПОСЛЕ VMHarden.ps1, чтобы увидеть разницу.

    Чем меньше итоговый счёт (score) - тем «чище» выглядит машина.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\VMCheck.ps1
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'SilentlyContinue'

$found   = New-Object System.Collections.Generic.List[string]
$clean   = New-Object System.Collections.Generic.List[string]

function Flag([bool]$hit, [string]$name, [string]$detail) {
    if ($hit) { $script:found.Add("{0,-28} -> {1}" -f $name, $detail) }
    else      { $script:clean.Add($name) }
}

Write-Host "`n=== VMCheck: поиск следов VMware ===`n" -ForegroundColor Cyan

# --- 1. WMI / SMBIOS: BIOS, материнка, система ------------------------------
$bios = Get-CimInstance Win32_BIOS
$cs   = Get-CimInstance Win32_ComputerSystem
$bb   = Get-CimInstance Win32_BaseBoard

$vmWords = 'vmware|virtual|vbox|qemu|xen|parallels|bochs|innotek'

Flag ($bios.Manufacturer  -match $vmWords) 'BIOS.Manufacturer'    $bios.Manufacturer
Flag ($bios.SerialNumber  -match 'VMware|^VMW') 'BIOS.SerialNumber' $bios.SerialNumber
Flag ($bios.SMBIOSBIOSVersion -match $vmWords) 'BIOS.Version'     $bios.SMBIOSBIOSVersion
Flag ($cs.Manufacturer    -match $vmWords) 'System.Manufacturer'  $cs.Manufacturer
Flag ($cs.Model           -match $vmWords) 'System.Model'         $cs.Model
Flag ($bb.Manufacturer    -match $vmWords) 'BaseBoard.Manufacturer' $bb.Manufacturer
Flag ($bb.Product         -match $vmWords) 'BaseBoard.Product'    $bb.Product

# --- 2. Видеоадаптер и диски ------------------------------------------------
foreach ($v in Get-CimInstance Win32_VideoController) {
    Flag ($v.Name -match $vmWords) 'VideoController' $v.Name
}
foreach ($d in Get-CimInstance Win32_DiskDrive) {
    Flag ($d.Model -match $vmWords) 'DiskDrive.Model' $d.Model
}
foreach ($cd in Get-CimInstance Win32_CDROMDrive) {
    Flag ($cd.Name -match $vmWords) 'CDROM.Name' $cd.Name
}

# Гипервизор (это и есть источник "Виртуальная машина: Да" в Диспетчере задач)
$hv = (Get-CimInstance Win32_ComputerSystem).HypervisorPresent
Flag ($hv -eq $true) 'Hypervisor present (CPUID)' "$hv  -> лечится только .vmx: hypervisor.cpuid.v0=FALSE"

# --- 3. MAC-адреса (OUI VMware) --------------------------------------------
$vmwareOui = '^00:(05:69|0C:29|1C:14|50:56)'
foreach ($nic in Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=TRUE') {
    if ($nic.MACAddress) {
        Flag ($nic.MACAddress -match $vmwareOui) 'MAC.OUI' $nic.MACAddress
    }
}

# --- 4. Реестр --------------------------------------------------------------
Flag (Test-Path 'HKLM:\SOFTWARE\VMware, Inc.') 'Reg: SOFTWARE\VMware,Inc.' 'ключ существует'

$diskEnum = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Disk\Enum' -Name '0').'0'
Flag ($diskEnum -match $vmWords) 'Reg: Disk\Enum\0' $diskEnum

# --- 5. Службы и драйверы ---------------------------------------------------
$vmServices = Get-Service | Where-Object { $_.Name -match '^(vm|vmware|VGAuth|vmtools|vmhgfs|vmmemctl|vmrawdsk|vmvss|vm3d|vmusbmouse|vmmouse|vmxnet)' }
foreach ($s in $vmServices) {
    Flag $true 'Service' ("{0} ({1})" -f $s.Name, $s.Status)
}

$vmDrivers = Get-ChildItem "$env:windir\System32\drivers\vm*.sys"
foreach ($f in $vmDrivers) {
    Flag $true 'Driver file' $f.Name
}

# --- 6. Процессы ------------------------------------------------------------
$vmProcs = Get-Process | Where-Object { $_.Name -match '^(vmtoolsd|vmwaretray|vmwareuser|VGAuthService|vm3dservice|vmacthlp)' }
foreach ($p in $vmProcs) {
    Flag $true 'Process' $p.Name
}

# --- 6b. Имена устройств в Диспетчере устройств -----------------------------
$pnp = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
       Where-Object { $_.FriendlyName -match $vmWords -or $_.FriendlyName -match 'NECVMWar|VMCI' }
foreach ($p in $pnp) {
    Flag $true "DevMgr [$($p.Class)]" $p.FriendlyName
}

# --- 7. "Слабое железо" (частый маркер песочницы) ---------------------------
$cores = $cs.NumberOfLogicalProcessors
$ramGB = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
$diskGB = [math]::Round(((Get-CimInstance Win32_DiskDrive | Measure-Object Size -Sum).Sum) / 1GB, 0)

Flag ($cores -lt 4)  'CPU cores < 4'   "$cores"
Flag ($ramGB -lt 4)  'RAM < 4 GB'      "$ramGB GB"
Flag ($diskGB -lt 100) 'Disk < 100 GB' "$diskGB GB"

# --- Отчёт ------------------------------------------------------------------
Write-Host "НАЙДЕНЫ СЛЕДЫ ($($found.Count)):" -ForegroundColor Red
if ($found.Count -eq 0) { Write-Host "  (нет)" -ForegroundColor Green }
$found | ForEach-Object { Write-Host "  [!] $_" -ForegroundColor Yellow }

Write-Host "`nЧисто ($($clean.Count)):" -ForegroundColor Green
$clean | ForEach-Object { Write-Host "  [ok] $_" -ForegroundColor DarkGray }

$score = $found.Count
Write-Host ("`nИТОГО score = {0}  (0 = идеально чисто)`n" -f $score) -ForegroundColor Cyan
