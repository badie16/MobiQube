$ErrorActionPreference = 'Stop'

Push-Location -LiteralPath $PSScriptRoot
try {
    $staged = git diff --cached --name-only
    if ($LASTEXITCODE -ne 0) { throw 'Unable to inspect staged files.' }
    if ($staged) { throw 'Review the staged files before running this script.' }

    $tag = git tag --list pre-desktop-ux
    if ($LASTEXITCODE -ne 0) { throw 'Unable to list Git tags.' }
    if ($tag) { throw 'The pre-desktop-ux tag already exists.' }

    git add -u
    if ($LASTEXITCODE -ne 0) { throw 'Unable to stage tracked changes.' }

    git add -- src/mobiqube/engines/project_compare.py src/mobiqube/gui/project_view.py
    if ($LASTEXITCODE -ne 0) { throw 'Unable to stage the new source files.' }

    git diff --cached --check
    if ($LASTEXITCODE -ne 0) { throw 'Review the staged diff errors.' }

    git diff --cached --stat
    if ($LASTEXITCODE -ne 0) { throw 'Unable to display the staged diff.' }
    if ((Read-Host 'Type oui to create the commit and tag') -ne 'oui') { return }

    git commit -m 'chore: checkpoint MobiQube before desktop UX redesign'
    if ($LASTEXITCODE -ne 0) { throw 'Commit failed.' }

    git tag -a pre-desktop-ux -m 'MobiQube baseline before desktop UX redesign'
    if ($LASTEXITCODE -ne 0) { throw 'Commit created, but tag creation failed.' }

    git show --no-patch --oneline pre-desktop-ux
    git status --short
} finally {
    Pop-Location
}
