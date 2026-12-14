param([string]$OutputName = 'MusicCleaner.exe')
$ErrorActionPreference = 'Stop'
if ([System.IO.Path]::GetFileName($OutputName) -ne $OutputName -or -not $OutputName.EndsWith('.exe')) { throw 'OutputName должен быть именем EXE без пути.' }
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $compiler)) { throw 'Требуется .NET Framework 4.x (входит в Windows 10/11).' }
Push-Location $PSScriptRoot
try {
    & $compiler /nologo /target:winexe /platform:anycpu /optimize+ /utf8output "/out:$OutputName" /reference:System.Windows.Forms.dll /reference:System.Drawing.dll MusicCleaner.cs DriveSelectionForm.cs RegistryCleaner.cs RegistryTests.cs SelfTests.cs
    if ($LASTEXITCODE -ne 0) { throw 'Ошибка сборки' }
    Write-Output "Собрано: $PSScriptRoot\$OutputName"
} finally { Pop-Location }
