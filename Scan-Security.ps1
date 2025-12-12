# Scan-Security.ps1
# Static Analysis Security Script for CI/CD

param (
    [string]$TargetDir = "$PSScriptRoot"
)

$risksFound = 0
$files = Get-ChildItem -Path $TargetDir -Recurse -Include "*.cs"

Write-Host "Starting Security Scan on $TargetDir..." -ForegroundColor Cyan

# Define Patterns to Look For
$patterns = @{
    "Weak Hashing (MD5)"      = "MD5\.Create"
    "Weak Hashing (SHA1)"     = "SHA1\.Create"
    "Hardcoded Password"      = 'password\s*=\s*".+"'
    "Disable Cert Validation" = "return true;\s*//.*allowed" 
    "Empty Catch Block"       = "catch\s*\(Exception.*\)\s*\{\s*\}"
    "Private Key Exposure"    = "\.pfx"
}

foreach ($file in $files) {
    if ($file.FullName -match "ExcludeMe") { continue }
    
    $content = Get-Content $file.FullName
    $lineNum = 0

    foreach ($line in $content) {
        $lineNum++
        foreach ($risk in $patterns.Keys) {
            $regex = $patterns[$risk]
            if ($line -match $regex) {
                # Ignore specific suppressions or test files if needed
                if ($line -match "NO_SCAN") { continue }

                Write-Host "[RISK] $risk found in $($file.Name):$lineNum" -ForegroundColor Red
                Write-Host "       Line: $line" -ForegroundColor Gray
                $risksFound++
            }
        }
    }
}

Write-Host "Scan Complete."
if ($risksFound -gt 0) {
    Write-Host "FAILED: $risksFound potential security issues found." -ForegroundColor Red
    exit 1
}
else {
    Write-Host "PASSED: No obvious issues found." -ForegroundColor Green
    exit 0
}
