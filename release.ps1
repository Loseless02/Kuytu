# Build, sign and publish a release that /guncelle can install.
# Usage: .\release.ps1            (version comes from Cargo.toml)
# Needs: cargo, gh (logged in), the release key in %USERPROFILE%\.kuytu\release-signing.key
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$version = (Select-String -Path Cargo.toml -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
$tag = "v$version"
if (git status --porcelain) { throw 'Commit everything first: the release is built from the committed code.' }
if (git tag -l $tag) { throw "$tag already exists. Raise the version in Cargo.toml." }

cargo build --release
if ($LASTEXITCODE) { throw 'build failed' }
$exe = 'target\release\kuytu.exe'
& $exe imzala $exe
if ($LASTEXITCODE) { throw 'signing failed' }

# Release notes: the commit subjects since the previous release.
$prev = git describe --tags --abbrev=0 2>$null
$range = if ($prev) { "$prev..HEAD" } else { 'HEAD' }
$notes = (git log $range --no-merges --pretty=format:'- %s') -join "`n"
if (-not $notes) { $notes = '- Small fixes' }
$notesFile = Join-Path $env:TEMP "kuytu-notes-$version.md"
[IO.File]::WriteAllText($notesFile, $notes, (New-Object Text.UTF8Encoding $false))

git tag $tag
git push origin $tag
gh release create $tag $exe "$exe.sig" --title "Kuytu $version" --notes-file $notesFile
if ($LASTEXITCODE) { throw 'release failed' }
Remove-Item $notesFile
Write-Host "Published $tag"
