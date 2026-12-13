# Build, sign and publish a release that /guncelle can install.
# Usage: .\release.ps1            (version comes from Cargo.toml)
# Needs: cargo, gh (logged in), the release key in %USERPROFILE%\.kuytu\release-signing.key
Set-Location $PSScriptRoot
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
function Stop-Release($msg) { Write-Host $msg -ForegroundColor Red; exit 1 }

$version = (Select-String -Path Cargo.toml -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
$tag = "v$version"
if (git status --porcelain) { Stop-Release 'Commit everything first: the release is built from the committed code.' }
if (git tag --list $tag) { Stop-Release "$tag already exists. Raise the version in Cargo.toml." }

cargo build --release
if ($LASTEXITCODE) { Stop-Release 'build failed' }
$exe = 'target\release\kuytu.exe'
& $exe imzala $exe
if ($LASTEXITCODE) { Stop-Release 'signing failed' }

# Release notes: the commits (subject, body indented) since the previous release.
$prev = git tag --list 'v*' --sort=-v:refname | Select-Object -First 1
$range = if ($prev) { "$prev..HEAD" } else { 'HEAD' }
$notes = (git log $range --no-merges --pretty=format:'@@%s%n%b' | ForEach-Object {
    if ($_ -like '@@*') { '- ' + $_.Substring(2) } elseif ($_.Trim()) { '  ' + $_ } else { '' }
}) -join "`n"
if (-not $notes.Trim()) { $notes = '- Small fixes' }
$notesFile = Join-Path $env:TEMP "kuytu-notes-$version.md"
[IO.File]::WriteAllText($notesFile, $notes, (New-Object Text.UTF8Encoding $false))

git tag $tag
git push origin $tag
if ($LASTEXITCODE) { Stop-Release 'tag push failed' }
gh release create $tag $exe "$exe.sig" --title "Kuytu $version" --notes-file $notesFile
if ($LASTEXITCODE) { Stop-Release 'release failed' }
Remove-Item $notesFile
Write-Host "Published $tag" -ForegroundColor Green
