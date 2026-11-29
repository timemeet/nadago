param(
    [Parameter(Mandatory = $true)]
    [string] $Executable
)

$ErrorActionPreference = 'Stop'
$app = Get-Item -LiteralPath $Executable
if ($app.PSIsContainer -or $app.Name -ne 'nadago.exe') {
    throw 'Choose the nadago.exe from the installed or built Windows app.'
}

$sendTo = [Environment]::GetFolderPath([Environment+SpecialFolder]::SendTo)
if (-not $sendTo -or -not (Test-Path -LiteralPath $sendTo -PathType Container)) {
    throw 'The current Windows user does not have an accessible Send To folder.'
}

$shortcutPath = Join-Path $sendTo 'Nadago.lnk'
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
if ((Test-Path -LiteralPath $shortcutPath) -and $shortcut.Arguments -ne '--send-files') {
    throw "A different shortcut already exists at $shortcutPath."
}

$shortcut.TargetPath = $app.FullName
$shortcut.Arguments = '--send-files'
$shortcut.WorkingDirectory = $app.DirectoryName
$shortcut.Description = 'Open selected files in Nadago'
$shortcut.Save()
Write-Output $shortcutPath
