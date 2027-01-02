# Build on Windows using the same compiler as the offline preparer. Visual Studio supplies the SDK, CRT and linker.
param(
    [string]$Build = 'build',
    [string]$QtPrefix
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'The Windows build needs Visual Studio C++ tools and the Windows SDK.' }
Import-Module "$vs\Common7\Tools\Microsoft.VisualStudio.DevShell.dll"
Enter-VsDevShell -VsInstallPath $vs -SkipAutomaticLocation -DevCmdArguments '-arch=x64 -host_arch=x64' | Out-Null

# The installed driver has one binary. CMake detects its MSVC frontend by the clang-cl name.
$install = @'
import sys
sys.path.insert(0, sys.argv[1])
import toolchain
print(toolchain.install(toolchain.CLANG) / toolchain.CLANG_PROGRAM)
'@
$clang = python -c $install $PSScriptRoot | Select-Object -Last 1
if ($LASTEXITCODE -ne 0 -or -not $clang) { throw 'Could not install the pinned LLVM compiler.' }
$driver = Join-Path (Split-Path -Parent $clang) 'clang-cl.exe'
if (-not (Test-Path -LiteralPath $driver)) {
    New-Item -ItemType HardLink -Path $driver -Target $clang | Out-Null
}
$version = (Get-Content -Raw -LiteralPath "$PSScriptRoot/toolchain.json" | ConvertFrom-Json).llvm.version
$banner = (& $driver --version)[0]
if ($LASTEXITCODE -ne 0 -or -not $banner.StartsWith("clang version $version ")) {
    throw "Expected LLVM $version at $driver"
}
$tools = Split-Path -Parent (Get-Command cl.exe).Source
$options = @('-DPSVITA_NATIVE_LAUNCHER=OFF')
if ($QtPrefix) { $options = @('-DPSVITA_NATIVE_LAUNCHER=ON', "-DCMAKE_PREFIX_PATH=$QtPrefix") }
# Keep build and test commands on this same toolchain after entering the VS shell.
$cmakeBin = & python -B "$PSScriptRoot/bootstrap_cmake.py"
if ($LASTEXITCODE -ne 0 -or -not $cmakeBin) { throw 'Could not verify Kitware CMake.' }
$env:PATH = "$cmakeBin;$env:PATH"
& "$cmakeBin/cmake.exe" -S $root -B $Build -G Ninja -DCMAKE_BUILD_TYPE=Release `
    "-DCMAKE_C_COMPILER=$driver" "-DCMAKE_CXX_COMPILER=$driver" `
    "-DCMAKE_LINKER=$tools/link.exe" "-DCMAKE_AR=$tools/lib.exe" @options
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
