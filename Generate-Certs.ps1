# Generate-Certs.ps1
$certPassword = ConvertTo-SecureString -String "Password123!" -Force -AsPlainText
$certName = "SecureServerCert"

# Create a self-signed certificate
$cert = New-SelfSignedCertificate -CertStoreLocation Cert:\CurrentUser\My -Subject "CN=$certName" -KeyExportPolicy Exportable -KeySpec Signature

# Export certificate to PFX
$pfxPath = Join-Path -Path $PSScriptRoot -ChildPath "server.pfx"
Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $certPassword

# Export public key for client
$cerPath = Join-Path -Path $PSScriptRoot -ChildPath "server.cer"
Export-Certificate -Cert $cert -FilePath $cerPath -Type CERT

Write-Host "Certificates generated successfully!"
Write-Host "PFX (Private Key): $pfxPath"
Write-Host "CER (Public Key): $cerPath"
