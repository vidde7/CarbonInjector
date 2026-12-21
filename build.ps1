param([switch]$Verify)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$distRoot = Join-Path $root 'dist'
$buildRoot = Join-Path $root 'Build'
$publishRoot = Join-Path $buildRoot 'publish'

function Invoke-DotNet([string[]]$Arguments) {
    & dotnet @Arguments
    if ($LASTEXITCODE -ne 0) { throw "dotnet failed with exit code $LASTEXITCODE" }
}

$publishOptions = @(
    '-c', 'Release',
    '--self-contained', 'true',
    '-p:PublishSingleFile=true',
    '-p:IncludeNativeLibrariesForSelfExtract=true',
    '-p:EnableCompressionInSingleFile=true',
    '-p:DebugType=none',
    '-p:DebugSymbols=false',
    '--nologo'
)

New-Item -ItemType Directory -Force -Path $distRoot | Out-Null
Invoke-DotNet -Arguments (@('publish', (Join-Path $root 'Slate.Worker\Slate.Worker.csproj'), '-r', 'win-x86', '-o', (Join-Path $distRoot 'Helpers')) + $publishOptions)
Invoke-DotNet -Arguments (@('publish', (Join-Path $root 'Slate.Injector\Slate.Injector.csproj'), '-r', 'win-x64', '-o', $publishRoot) + $publishOptions)
Get-ChildItem -LiteralPath $publishRoot -File | Copy-Item -Destination $distRoot -Force

if ($Verify) {
    $hostRoot = Join-Path $buildRoot 'x86-host'
    Invoke-DotNet -Arguments @('publish', (Join-Path $root 'Slate.Verify\Slate.Verify.csproj'), '-c', 'Release', '-r', 'win-x86', '--self-contained', 'true', '-o', $hostRoot, '--nologo')
    Invoke-DotNet -Arguments @('run', '--project', (Join-Path $root 'Slate.Verify\Slate.Verify.csproj'), '-c', 'Release', '--', (Join-Path $buildRoot 'verification'), (Join-Path $hostRoot 'Slate.Verify.exe'), (Join-Path $distRoot 'Carbon.Injector.exe'), (Join-Path $distRoot 'Helpers\Slate.Worker.exe'))
}
