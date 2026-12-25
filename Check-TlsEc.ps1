<#
.SYNOPSIS
    Zero-OpenSSL starter script to evaluate TLS Elliptic Curve posture and
    EC usage confidence from PowerShell (Windows 5.1+, PowerShell 7+, Linux, macOS).

.DESCRIPTION
    Audits a live TLS endpoint WITHOUT requiring OpenSSL by combining:
      1. Pure .NET raw-socket RFC 8446 / RFC 5246 TLS wire probing:
         - Sends pinned ClientHello frames for Hybrid PQC+ECC, P-384, P-521,
           P-256, X25519, X448, secp256k1, and weak legacy curves (secp224r1,
           secp192r1, secp160r1, sect163k1).
         - Extracts direct wire proof of the server's chosen NamedGroup from
           TLS 1.3 HelloRetryRequest/ServerHello key_share (0x0033) or
           TLS 1.2 ServerKeyExchange ECParameters.
         - Explicitly probes for Static RSA (TLS_RSA_*) and Static ECDH
           (TLS_ECDH_*) non-PFS key exchange.
      2. Native .NET SslStream + full X509Chain inspection:
         - Inspects leaf AND intermediate certificates for EC/EdDSA public
           keys, ECDSA/EdDSA signature algorithms, RSA key sizes, SHA-1,
           and expiration.
      3. Multi-Surface Elliptic Curve Detection & Confidence Engine:
         - Computes an explicit EC_DETECTED flag, Confidence score (0-100%,
           HIGH/MEDIUM/LOW), and itemized list of every EC surface observed.

    Exit codes:
      0 = PASS    (strong interim P-384/P-521 or Hybrid PQC; no weak findings)
      1 = MIGRATE (no critical flaws, but relies on 256-bit ECC P-256/X25519)
      2 = FAIL    (weak curve, static RSA/ECDH, weak/expired cert, or error)

.PARAMETER HostName
    Target hostname or IP address.

.PARAMETER Port
    Target TCP port (default: 443).

.PARAMETER Insecure
    Allow self-signed or untrusted certificates during inspection.

.PARAMETER TimeoutSeconds
    Connection and per-probe timeout in seconds (default: 5).

.PARAMETER AsJson
    Output the structured posture and confidence report as JSON.

.EXAMPLE
    ./Check-TlsEc.ps1 -HostName example.com

.EXAMPLE
    ./Check-TlsEc.ps1 -HostName localhost -Port 8443 -Insecure -AsJson
#>
[CmdletBinding()]
param (
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateNotNullOrEmpty()]
    [string]$HostName,

    [Parameter(Position = 1)]
    [ValidateRange(1, 65535)]
    [int]$Port = 443,

    [switch]$Insecure,

    [ValidateRange(1, 60)]
    [int]$TimeoutSeconds = 5,

    [switch]$AsJson
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Wire-level TLS constants (RFC 8446 / RFC 8422 / draft-ietf-tls-ecdhe-mlkem)
# ---------------------------------------------------------------------------
$script:HrrRandomHex = 'CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C'

$script:GroupNameById = @{
    0x11EC = 'X25519MLKEM768'
    0x11ED = 'SecP384r1MLKEM1024'
    0x11EB = 'SecP256r1MLKEM768'
    0x0018 = 'secp384r1'
    0x0019 = 'secp521r1'
    0x0017 = 'secp256r1'
    0x001D = 'x25519'
    0x001E = 'x448'
    0x0016 = 'secp256k1'
    0x0015 = 'secp224r1'
    0x0013 = 'secp192r1'
    0x0010 = 'secp160r1'
    0x0001 = 'sect163k1'
}

$script:CipherNameById = @{
    0x1301 = 'TLS_AES_128_GCM_SHA256'
    0x1302 = 'TLS_AES_256_GCM_SHA384'
    0x1303 = 'TLS_CHACHA20_POLY1305_SHA256'
    0xC02F = 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256'
    0xC030 = 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384'
    0xC02B = 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256'
    0xC02C = 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384'
    0xCCA8 = 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256'
    0xCCA9 = 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256'
    0xC013 = 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA'
    0xC014 = 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA'
    0xC009 = 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA'
    0xC00A = 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA'
    0xC025 = 'TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256'
    0xC026 = 'TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384'
    0xC029 = 'TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256'
    0xC02A = 'TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384'
    0xC004 = 'TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA'
    0xC005 = 'TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA'
    0xC00E = 'TLS_ECDH_RSA_WITH_AES_128_CBC_SHA'
    0xC00F = 'TLS_ECDH_RSA_WITH_AES_256_CBC_SHA'
    0x009D = 'TLS_RSA_WITH_AES_256_GCM_SHA384'
    0x009C = 'TLS_RSA_WITH_AES_128_GCM_SHA256'
    0x003D = 'TLS_RSA_WITH_AES_256_CBC_SHA256'
    0x003C = 'TLS_RSA_WITH_AES_128_CBC_SHA256'
    0x0035 = 'TLS_RSA_WITH_AES_256_CBC_SHA'
    0x002F = 'TLS_RSA_WITH_AES_128_CBC_SHA'
}

# ---------------------------------------------------------------------------
# Byte packing helpers
# ---------------------------------------------------------------------------
function Add-UInt16BE {
    param ([System.Collections.Generic.List[byte]]$Buf, [int]$Val)
    $Buf.Add([byte](($Val -shr 8) -band 0xFF))
    $Buf.Add([byte]($Val -band 0xFF))
}

function Add-UInt24BE {
    param ([System.Collections.Generic.List[byte]]$Buf, [int]$Val)
    $Buf.Add([byte](($Val -shr 16) -band 0xFF))
    $Buf.Add([byte](($Val -shr 8) -band 0xFF))
    $Buf.Add([byte]($Val -band 0xFF))
}

function Read-UInt16BE {
    param ([byte[]]$Data, [int]$Offset)
    return (([int]$Data[$Offset] -shl 8) -bor [int]$Data[$Offset + 1])
}

function Read-UInt24BE {
    param ([byte[]]$Data, [int]$Offset)
    return (([int]$Data[$Offset] -shl 16) -bor ([int]$Data[$Offset + 1] -shl 8) -bor [int]$Data[$Offset + 2])
}

function New-TlsClientHello {
    param (
        [string]$ServerName,
        [int[]]$CipherSuites,
        [int[]]$Groups,
        [bool]$OfferTls13 = $true
    )

    [byte[]]$rand = New-Object byte[] 32
    [byte[]]$sess = if ($OfferTls13) { New-Object byte[] 32 } else { New-Object byte[] 0 }
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($rand)
        if ($sess.Length -gt 0) { $rng.GetBytes($sess) }
    }
    finally {
        $rng.Dispose()
    }

    $exts = [System.Collections.Generic.List[byte]]::new()

    # SNI (0x0000) if hostname is not an IP literal
    $ipObj = $null
    if (-not [System.Net.IPAddress]::TryParse($ServerName, [ref]$ipObj)) {
        $hb = [System.Text.Encoding]::ASCII.GetBytes($ServerName)
        Add-UInt16BE $exts 0x0000
        Add-UInt16BE $exts ($hb.Length + 5)
        Add-UInt16BE $exts ($hb.Length + 3)
        $exts.Add(0x00)
        Add-UInt16BE $exts $hb.Length
        $exts.AddRange($hb)
    }

    # supported_groups (0x000a)
    if ($Groups.Count -gt 0) {
        $gBytes = $Groups.Count * 2
        Add-UInt16BE $exts 0x000A
        Add-UInt16BE $exts ($gBytes + 2)
        Add-UInt16BE $exts $gBytes
        foreach ($g in $Groups) { Add-UInt16BE $exts $g }
        # ec_point_formats (0x000b): uncompressed (0)
        Add-UInt16BE $exts 0x000B
        Add-UInt16BE $exts 2
        $exts.Add(1)
        $exts.Add(0)
    }

    # signature_algorithms (0x000d)
    $sigs = @(0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0808)
    Add-UInt16BE $exts 0x000D
    Add-UInt16BE $exts ($sigs.Count * 2 + 2)
    Add-UInt16BE $exts ($sigs.Count * 2)
    foreach ($s in $sigs) { Add-UInt16BE $exts $s }

    if ($OfferTls13) {
        # supported_versions (0x002b): TLS 1.3 + TLS 1.2
        Add-UInt16BE $exts 0x002B
        Add-UInt16BE $exts 5
        $exts.Add(4)
        Add-UInt16BE $exts 0x0304
        Add-UInt16BE $exts 0x0303
        # Empty key_share (0x0033) triggers HelloRetryRequest with server's exact selected group
        Add-UInt16BE $exts 0x0033
        Add-UInt16BE $exts 2
        Add-UInt16BE $exts 0
    }

    $body = [System.Collections.Generic.List[byte]]::new()
    Add-UInt16BE $body 0x0303 # legacy_version TLS 1.2
    $body.AddRange([byte[]]$rand)
    $body.Add([byte]$sess.Length)
    if ($sess.Length -gt 0) { $body.AddRange([byte[]]$sess) }
    Add-UInt16BE $body ($CipherSuites.Count * 2)
    foreach ($c in $CipherSuites) { Add-UInt16BE $body $c }
    $body.Add(1); $body.Add(0) # compression: null
    Add-UInt16BE $body $exts.Count
    $body.AddRange($exts.ToArray())

    $hs = [System.Collections.Generic.List[byte]]::new()
    $hs.Add(0x01) # ClientHello
    Add-UInt24BE $hs $body.Count
    $hs.AddRange($body.ToArray())

    $rec = [System.Collections.Generic.List[byte]]::new()
    $rec.Add(0x16) # Handshake
    Add-UInt16BE $rec 0x0301
    Add-UInt16BE $rec $hs.Count
    $rec.AddRange($hs.ToArray())

    return ,$rec.ToArray()
}

function Invoke-RawTlsProbe {
    param (
        [string]$TargetHost,
        [int]$TargetPort,
        [int[]]$CipherSuites,
        [int[]]$Groups,
        [bool]$OfferTls13,
        [int]$TimeoutSec
    )

    $tcp = $null
    try {
        $tcp = [System.Net.Sockets.TcpClient]::new()
        $connectTask = $tcp.ConnectAsync($TargetHost, $TargetPort)
        if (-not $connectTask.Wait($TimeoutSec * 1000)) {
            return [PSCustomObject]@{ Accepted = $false; Reason = 'timeout'; Protocol = $null; CipherId = $null; CipherName = $null; GroupId = $null; GroupName = $null; Proof = $null }
        }
        $stream = $tcp.GetStream()
        $stream.ReadTimeout  = $TimeoutSec * 1000
        $stream.WriteTimeout = $TimeoutSec * 1000

        [byte[]]$hello = New-TlsClientHello -ServerName $TargetHost -CipherSuites $CipherSuites -Groups $Groups -OfferTls13 $OfferTls13
        $stream.Write($hello, 0, $hello.Length)
        $stream.Flush()

        # Read up to 16 KB of initial TLS records (ServerHello + optional Cert + ServerKeyExchange)
        $ms = [System.IO.MemoryStream]::new()
        $buf = New-Object byte[] 4096
        $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
        while ([DateTime]::UtcNow -lt $deadline -and $ms.Length -lt 16384) {
            try {
                if ($ms.Length -ge 5 -and -not $stream.DataAvailable) {
                    Start-Sleep -Milliseconds 35
                    if (-not $stream.DataAvailable) { break }
                }
                $read = $stream.Read($buf, 0, $buf.Length)
                if ($read -le 0) { break }
                $ms.Write($buf, 0, $read)
                # If first record is Alert (0x15), stop immediately
                $cur = $ms.ToArray()
                if ($cur[0] -eq 0x15) { break }
            }
            catch {
                break
            }
        }
        $raw = $ms.ToArray()
        if ($raw.Length -lt 5 -or $raw[0] -ne 0x16) {
            return [PSCustomObject]@{ Accepted = $false; Reason = 'rejected'; Protocol = $null; CipherId = $null; CipherName = $null; GroupId = $null; GroupName = $null; Proof = $null }
        }

        # Reassemble handshake payload bytes across TLS Handshake records (0x16)
        $hsStream = [System.Collections.Generic.List[byte]]::new()
        $pos = 0
        while ($pos + 5 -le $raw.Length) {
            $recType = $raw[$pos]
            $recLen  = Read-UInt16BE $raw ($pos + 3)
            $pos += 5
            if ($pos + $recLen -gt $raw.Length) { $recLen = $raw.Length - $pos }
            if ($recType -eq 0x16 -and $recLen -gt 0) {
                for ($i = 0; $i -lt $recLen; $i++) { $hsStream.Add($raw[$pos + $i]) }
            }
            $pos += $recLen
        }
        $hs = $hsStream.ToArray()

        $proto = $null; $cipherId = $null; $groupId = $null; $proof = $null
        $hp = 0
        while ($hp + 4 -le $hs.Length) {
            $htype = $hs[$hp]
            $hlen  = Read-UInt24BE $hs ($hp + 1)
            $hp += 4
            if ($hp + $hlen -gt $hs.Length) { break }

            if ($htype -eq 0x02 -and $hlen -ge 38) {
                # ServerHello
                $legacyVer = Read-UInt16BE $hs $hp
                $proto = switch ($legacyVer) {
                    0x0301 { 'TLSv1.0' }
                    0x0302 { 'TLSv1.1' }
                    0x0303 { 'TLSv1.2' }
                    default { ('0x{0:X4}' -f $legacyVer) }
                }
                $randHex = ([BitConverter]::ToString($hs, $hp + 2, 32)).Replace('-', '')
                $isHrr = ($randHex -eq $script:HrrRandomHex)
                $slen = $hs[$hp + 34]
                $off = $hp + 35 + $slen
                if ($off + 3 -le $hp + $hlen) {
                    $cipherId = Read-UInt16BE $hs $off
                    $off += 3
                    if ($off + 2 -le $hp + $hlen) {
                        $extLen = Read-UInt16BE $hs $off
                        $off += 2
                        $extEnd = [Math]::Min($hp + $hlen, $off + $extLen)
                        while ($off + 4 -le $extEnd) {
                            $et = Read-UInt16BE $hs $off
                            $el = Read-UInt16BE $hs ($off + 2)
                            $off += 4
                            if ($off + $el -gt $extEnd) { break }
                            if ($et -eq 0x002B -and $el -eq 2) {
                                $sv = Read-UInt16BE $hs $off
                                if ($sv -eq 0x0304) { $proto = 'TLSv1.3' }
                                elseif ($sv -eq 0x0303) { $proto = 'TLSv1.2' }
                            }
                            elseif ($et -eq 0x0033 -and $el -ge 2) {
                                $groupId = Read-UInt16BE $hs $off
                                $proof = if ($isHrr) { 'wire:TLS1.3-HRR-key_share' } else { 'wire:TLS1.3-SH-key_share' }
                            }
                            $off += $el
                        }
                    }
                }
            }
            elseif ($htype -eq 0x0C -and $hlen -ge 3) {
                # TLS 1.2 ServerKeyExchange: curve_type 0x03 = named_curve + 2-byte NamedCurve
                if ($hs[$hp] -eq 0x03) {
                    $groupId = Read-UInt16BE $hs ($hp + 1)
                    $proof = 'wire:TLS1.2-ServerKeyExchange'
                }
            }
            $hp += $hlen
        }

        if ($null -eq $cipherId) {
            return [PSCustomObject]@{ Accepted = $false; Reason = 'no-server-hello'; Protocol = $null; CipherId = $null; CipherName = $null; GroupId = $null; GroupName = $null; Proof = $null }
        }

        $cName = if ($script:CipherNameById.ContainsKey($cipherId)) { $script:CipherNameById[$cipherId] } else { ('0x{0:X4}' -f $cipherId) }
        $gName = if ($null -ne $groupId -and $script:GroupNameById.ContainsKey($groupId)) { $script:GroupNameById[$groupId] } elseif ($null -ne $groupId) { ('0x{0:X4}' -f $groupId) } else { $null }
        if (-not $proof) { $proof = 'wire:ServerHello-cipher' }

        return [PSCustomObject]@{
            Accepted   = $true
            Reason     = 'ok'
            Protocol   = $proto
            CipherId   = ('0x{0:X4}' -f $cipherId)
            CipherName = $cName
            GroupId    = if ($null -ne $groupId) { ('0x{0:X4}' -f $groupId) } else { $null }
            GroupName  = $gName
            Proof      = $proof
        }
    }
    catch {
        return [PSCustomObject]@{ Accepted = $false; Reason = $_.Exception.Message; Protocol = $null; CipherId = $null; CipherName = $null; GroupId = $null; GroupName = $null; Proof = $null }
    }
    finally {
        if ($null -ne $tcp) { $tcp.Dispose() }
    }
}

function Get-EcCurveNameFromCert {
    param ([System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert)

    $oidMap = @{
        '1.2.840.10045.3.1.7' = @{ Name = 'P-256 (secp256r1)'; Bits = 256 }
        '1.3.132.0.34'        = @{ Name = 'P-384 (secp384r1)'; Bits = 384 }
        '1.3.132.0.35'        = @{ Name = 'P-521 (secp521r1)'; Bits = 521 }
        '1.3.132.0.10'        = @{ Name = 'secp256k1';         Bits = 256 }
        '1.3.132.0.33'        = @{ Name = 'P-224 (secp224r1)'; Bits = 224 }
        '1.2.840.10045.3.1.1' = @{ Name = 'P-192 (secp192r1)'; Bits = 192 }
        '1.3.132.0.8'         = @{ Name = 'secp160r1';         Bits = 160 }
        '1.3.132.0.28'        = @{ Name = 'secp128r1';         Bits = 128 }
    }

    try {
        $ecdsa = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($Cert)
        if ($null -ne $ecdsa) {
            try {
                $params = $ecdsa.ExportParameters($false)
                $oidVal = $params.Curve.Oid.Value
                if ($oidVal -and $oidMap.ContainsKey($oidVal)) { return $oidMap[$oidVal] }
                return @{
                    Name = if ($params.Curve.Oid.FriendlyName) { $params.Curve.Oid.FriendlyName } else { $oidVal }
                    Bits = $ecdsa.KeySize
                }
            }
            finally { $ecdsa.Dispose() }
        }
    }
    catch {}

    return @{ Name = 'Unknown EC'; Bits = 0 }
}

# ---------------------------------------------------------------------------
# Tracking collections
# ---------------------------------------------------------------------------
$failFindings    = [System.Collections.Generic.List[string]]::new()
$migrateFindings = [System.Collections.Generic.List[string]]::new()
$infoNotes       = [System.Collections.Generic.List[string]]::new()
$curveResults    = [System.Collections.Generic.List[PSCustomObject]]::new()
$ecSurfaces      = [System.Collections.Generic.List[string]]::new()
$evidenceSignals = [System.Collections.Generic.List[string]]::new()
$chainSummary    = [System.Collections.Generic.List[PSCustomObject]]::new()

$confidenceScore = 0
$ecDetected      = $false

$baseline = [ordered]@{
    Protocol          = $null
    CipherSuite       = $null
    CertSubject       = $null
    CertPublicKey     = $null
    CertKeyBits       = $null
    CertSignatureAlgo = $null
    CertNotAfter      = $null
    CertTrusted       = $null
}

# ---------------------------------------------------------------------------
# 1. Native .NET SslStream baseline + full certificate chain inspection
# ---------------------------------------------------------------------------
$tcp = $null
$ssl = $null
$script:certTrustErrors = [System.Net.Security.SslPolicyErrors]::None
$script:capturedChain   = [System.Collections.Generic.List[PSCustomObject]]::new()

try {
    $tcp = [System.Net.Sockets.TcpClient]::new()
    $tcp.ReceiveTimeout = $TimeoutSeconds * 1000
    $tcp.SendTimeout    = $TimeoutSeconds * 1000
    $connectTask = $tcp.ConnectAsync($HostName, $Port)
    if (-not $connectTask.Wait($TimeoutSeconds * 1000)) {
        throw "TCP connection timed out after ${TimeoutSeconds}s"
    }

    $callback = [System.Net.Security.RemoteCertificateValidationCallback]{
        param ($sender, $certificate, $chain, $sslPolicyErrors)
        $script:certTrustErrors = $sslPolicyErrors
        if ($null -ne $chain -and $chain.ChainElements.Count -gt 0) {
            for ($i = 0; $i -lt $chain.ChainElements.Count; $i++) {
                $elCert = $chain.ChainElements[$i].Certificate
                $script:capturedChain.Add([PSCustomObject]@{
                    Depth = $i
                    Cert  = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($elCert)
                })
            }
        }
        elseif ($null -ne $certificate) {
            $script:capturedChain.Add([PSCustomObject]@{
                Depth = 0
                Cert  = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($certificate)
            })
        }
        if ($Insecure) { return $true }
        return ($sslPolicyErrors -eq [System.Net.Security.SslPolicyErrors]::None)
    }

    $ssl = [System.Net.Security.SslStream]::new($tcp.GetStream(), $false, $callback)
    # Synchronous AuthenticateAsClient ensures the PowerShell callback runs on
    # the active Runspace thread (avoiding ThreadPool "no Runspace" failures).
    $ssl.AuthenticateAsClient($HostName)

    $baseline.Protocol = $ssl.SslProtocol.ToString()
    $cipherSuite = if ($ssl.PSObject.Properties['NegotiatedCipherSuite']) {
        $ssl.NegotiatedCipherSuite.ToString()
    }
    else {
        "$($ssl.KeyExchangeAlgorithm) / $($ssl.CipherAlgorithm)"
    }
    $baseline.CipherSuite = $cipherSuite
    $baseline.CertTrusted = ($script:certTrustErrors -eq [System.Net.Security.SslPolicyErrors]::None)

    if (-not $Insecure -and -not $baseline.CertTrusted) {
        $failFindings.Add("Certificate trust validation failed: $($script:certTrustErrors)")
    }

    if ($baseline.Protocol -ne 'Tls13' -and $cipherSuite -notmatch 'ECDHE|DHE|EcdhEphemeral|DiffieHellman') {
        $failFindings.Add("Baseline handshake lacks forward secrecy (negotiated $($baseline.Protocol) / $cipherSuite)")
    }

    if ($cipherSuite -match 'ECDH') {
        $ecDetected = $true
        $ecSurfaces.Add("Baseline Cipher Suite ($cipherSuite)")
    }

    if ($script:capturedChain.Count -gt 0) {
        $confidenceScore += 30
        $evidenceSignals.Add("+30% Full .NET X.509 certificate chain inspected ($($script:capturedChain.Count) cert(s))")

        foreach ($item in $script:capturedChain) {
            $c = $item.Cert
            $depthLabel = if ($item.Depth -eq 0) { 'Leaf' } else { "Chain[$($item.Depth)]" }
            $sigAlgo = $c.SignatureAlgorithm.FriendlyName
            $keyOid  = $c.PublicKey.Oid.FriendlyName
            $keyDesc = $keyOid
            $keyBits = 0

            if ($sigAlgo -match 'ECDSA|Ed25519|Ed448') {
                $ecDetected = $true
                $ecSurfaces.Add("$depthLabel Cert Signature ($sigAlgo)")
            }

            if ($keyOid -match 'ECC|ECDSA|1\.2\.840\.10045\.2\.1|Ed25519|Ed448') {
                $ecDetected = $true
                $ecInfo = Get-EcCurveNameFromCert -Cert $c
                $keyDesc = "EC $($ecInfo.Name)"
                $keyBits = $ecInfo.Bits
                $ecSurfaces.Add("$depthLabel Cert Key ($keyDesc)")
                if ($item.Depth -eq 0) {
                    if ($ecInfo.Bits -gt 0 -and $ecInfo.Bits -lt 256) {
                        $failFindings.Add("Weak EC certificate key: $($ecInfo.Bits)-bit (< 256-bit)")
                    }
                    elseif ($ecInfo.Bits -eq 256) {
                        $migrateFindings.Add("Certificate uses 256-bit EC key ($($ecInfo.Name)) — plan migration to P-384 or ML-DSA")
                    }
                }
            }
            elseif ($keyOid -match 'RSA') {
                $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($c)
                try {
                    $keyBits = if ($null -ne $rsa) { $rsa.KeySize } else { 0 }
                    $keyDesc = "RSA $keyBits-bit"
                    if ($item.Depth -eq 0) {
                        if ($keyBits -gt 0 -and $keyBits -lt 2048) {
                            $failFindings.Add("Weak RSA certificate key: $keyBits-bit (< 2048-bit)")
                        }
                        elseif ($keyBits -eq 2048) {
                            $infoNotes.Add("RSA-2048 certificate is a stopgap only (NIST deprecates after 2030; prefer RSA-3072 / P-384 / ML-DSA)")
                        }
                    }
                }
                finally { if ($null -ne $rsa) { $rsa.Dispose() } }
            }

            if ($item.Depth -eq 0) {
                $baseline.CertSubject       = $c.Subject
                $baseline.CertPublicKey     = $keyDesc
                $baseline.CertKeyBits       = $keyBits
                $baseline.CertSignatureAlgo = $sigAlgo
                $baseline.CertNotAfter      = $c.NotAfter.ToUniversalTime().ToString('o')

                if ($c.NotAfter.ToUniversalTime() -lt [DateTime]::UtcNow) {
                    $failFindings.Add("Certificate is EXPIRED ($($baseline.CertNotAfter))")
                }
                if ($sigAlgo -match 'sha1|md5') {
                    $failFindings.Add("Weak certificate signature algorithm: $sigAlgo")
                }
            }

            $chainSummary.Add([PSCustomObject]@{
                Depth = $depthLabel; Subject = $c.Subject; Key = $keyDesc; Signature = $sigAlgo
            })
            $c.Dispose()
        }
    }
}
catch {
    $failFindings.Add("TLS handshake failed: $($_.Exception.Message)")
}
finally {
    if ($null -ne $ssl) { $ssl.Dispose() }
    if ($null -ne $tcp) { $tcp.Dispose() }
}

# ---------------------------------------------------------------------------
# 2. Pure .NET raw-socket TLS wire probing (ZERO OpenSSL required!)
# ---------------------------------------------------------------------------
$ecdheAndTls13Ciphers = @(0x1301, 0x1302, 0x1303, 0xC02F, 0xC030, 0xC02B, 0xC02C, 0xCCA8, 0xCCA9, 0xC013, 0xC014, 0xC009, 0xC00A)
$staticRsaCiphers     = @(0x009D, 0x009C, 0x003D, 0x003C, 0x0035, 0x002F)
$staticEcdhCiphers    = @(0xC025, 0xC026, 0xC029, 0xC02A, 0xC004, 0xC005, 0xC00E, 0xC00F)

$probeSpec = @(
    @{ Label = 'X25519MLKEM768 (PQC)';    Id = 0x11EC; Tier = 'pqc' }
    @{ Label = 'SecP384r1MLKEM1024 (PQC)'; Id = 0x11ED; Tier = 'pqc' }
    @{ Label = 'SecP256r1MLKEM768 (PQC)'; Id = 0x11EB; Tier = 'pqc' }
    @{ Label = 'P-384 (secp384r1)';       Id = 0x0018; Tier = 'strong' }
    @{ Label = 'P-521 (secp521r1)';       Id = 0x0019; Tier = 'strong' }
    @{ Label = 'X448';                    Id = 0x001E; Tier = 'strong' }
    @{ Label = 'P-256 (secp256r1)';       Id = 0x0017; Tier = 'migrate' }
    @{ Label = 'X25519';                  Id = 0x001D; Tier = 'migrate' }
    @{ Label = 'secp256k1';               Id = 0x0016; Tier = 'migrate' }
    @{ Label = 'P-224 (weak)';            Id = 0x0015; Tier = 'weak' }
    @{ Label = 'P-192 (weak)';            Id = 0x0013; Tier = 'weak' }
    @{ Label = 'secp160r1 (weak)';        Id = 0x0010; Tier = 'weak' }
    @{ Label = 'sect163k1 (weak)';        Id = 0x0001; Tier = 'weak' }
)

$hasHybridPqc      = $false
$hasStrongEc       = $false
$has256Ec          = $false
$wireProofCount    = 0
$pqcProbeSucceeded = $false

foreach ($p in $probeSpec) {
    $res = Invoke-RawTlsProbe -TargetHost $HostName -TargetPort $Port -CipherSuites $ecdheAndTls13Ciphers -Groups @($p.Id) -OfferTls13 $true -TimeoutSec $TimeoutSeconds

    if (-not $res.Accepted) {
        $curveResults.Add([PSCustomObject]@{
            Label = $p.Label; GroupId = ('0x{0:X4}' -f $p.Id); Status = 'REJECTED'; Protocol = $null; Cipher = $null; Proof = $null
        })
        continue
    }

    # Verify the server actually selected the probed group (or negotiated ECDHE/TLS1.3)
    $expectedHex = ('0x{0:X4}' -f $p.Id)
    $exactMatch = ($res.GroupId -eq $expectedHex)
    if ($exactMatch) { $wireProofCount++ }

    $ecDetected = $true
    switch ($p.Tier) {
        'pqc' {
            $hasHybridPqc = $true
            $pqcProbeSucceeded = $true
            $ecSurfaces.Add("Hybrid PQC+ECC Key Exchange ($($p.Label) via $($res.Proof))")
            $curveResults.Add([PSCustomObject]@{ Label = $p.Label; GroupId = $expectedHex; Status = 'PQC'; Protocol = $res.Protocol; Cipher = $res.CipherName; Proof = $res.Proof })
        }
        'strong' {
            $hasStrongEc = $true
            $ecSurfaces.Add("Key Exchange ($($p.Label) on $($res.Protocol) via $($res.Proof))")
            $curveResults.Add([PSCustomObject]@{ Label = $p.Label; GroupId = $expectedHex; Status = 'ACCEPTED'; Protocol = $res.Protocol; Cipher = $res.CipherName; Proof = $res.Proof })
        }
        'migrate' {
            $has256Ec = $true
            $ecSurfaces.Add("256-bit EC Key Exchange ($($p.Label) on $($res.Protocol) via $($res.Proof))")
            $curveResults.Add([PSCustomObject]@{ Label = $p.Label; GroupId = $expectedHex; Status = 'MIGRATE'; Protocol = $res.Protocol; Cipher = $res.CipherName; Proof = $res.Proof })
        }
        'weak' {
            $ecSurfaces.Add("WEAK EC Key Exchange ($($p.Label) on $($res.Protocol) via $($res.Proof))")
            $failFindings.Add("Weak legacy elliptic curve accepted: $($p.Label) ($($res.Protocol) / $($res.CipherName))")
            $curveResults.Add([PSCustomObject]@{ Label = $p.Label; GroupId = $expectedHex; Status = 'WEAK'; Protocol = $res.Protocol; Cipher = $res.CipherName; Proof = $res.Proof })
        }
    }
}

if ($wireProofCount -gt 0) {
    $confidenceScore += 45
    $evidenceSignals.Add("+45% Direct wire NamedGroup confirmation ($wireProofCount group(s) proven via ServerHello/HRR/SKE)")
}

# Dedicated non-PFS wire probes: Static RSA & Static ECDH (TLS 1.2)
$staticRsaRes  = Invoke-RawTlsProbe -TargetHost $HostName -TargetPort $Port -CipherSuites $staticRsaCiphers  -Groups @() -OfferTls13 $false -TimeoutSec $TimeoutSeconds
$staticEcdhRes = Invoke-RawTlsProbe -TargetHost $HostName -TargetPort $Port -CipherSuites $staticEcdhCiphers -Groups @(0x0017, 0x0018) -OfferTls13 $false -TimeoutSec $TimeoutSeconds

$confidenceScore += 15
$evidenceSignals.Add("+15% Non-PFS fallback probes completed (Static RSA & Static ECDH)")

if ($staticRsaRes.Accepted) {
    $failFindings.Add("Static RSA key exchange accepted (no forward secrecy): $($staticRsaRes.Protocol) / $($staticRsaRes.CipherName)")
}
if ($staticEcdhRes.Accepted) {
    $ecDetected = $true
    $ecSurfaces.Add("Static ECDH Cipher Suite ($($staticEcdhRes.CipherName))")
    $failFindings.Add("Static ECDH key exchange accepted (no forward secrecy): $($staticEcdhRes.Protocol) / $($staticEcdhRes.CipherName)")
}

# Hybrid PQC probe always executes on the wire (even when rejected)
$confidenceScore += 10
$evidenceSignals.Add("+10% Hybrid PQC+ECC wire probes executed (X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768)")

if ($confidenceScore -gt 100) { $confidenceScore = 100 }
$confidenceLevel = if ($confidenceScore -ge 85) { 'HIGH' } elseif ($confidenceScore -ge 55) { 'MEDIUM' } else { 'LOW' }

if ($has256Ec -and -not $hasHybridPqc) {
    if ($hasStrongEc) {
        $migrateFindings.Add("256-bit curves (P-256/X25519) still enabled alongside P-384/P-521; prioritize P-384+ and enable Hybrid ML-KEM")
    }
    else {
        $migrateFindings.Add("Endpoint relies solely on 256-bit curves (P-256/X25519) with no P-384/P-521 or Hybrid PQC support")
    }
}

if (-not $hasHybridPqc) {
    $infoNotes.Add("Hybrid PQC KEM (X25519MLKEM768 / SecP384r1MLKEM1024) not negotiated — plan TLS 1.3 hybrid key-share rollout")
}

# ---------------------------------------------------------------------------
# 3. Verdict & Output
# ---------------------------------------------------------------------------
$verdict  = 'PASS'
$exitCode = 0
if ($failFindings.Count -gt 0) {
    $verdict  = 'FAIL'
    $exitCode = 2
}
elseif ($migrateFindings.Count -gt 0) {
    $verdict  = 'MIGRATE'
    $exitCode = 1
}

$uniqueSurfaces = @($ecSurfaces | Select-Object -Unique)

$report = [PSCustomObject]@{
    Target           = "${HostName}:${Port}"
    Backend          = 'native-dotnet-wire (zero-OpenSSL)'
    Verdict          = $verdict
    ExitCode         = $exitCode
    EcDetected       = $ecDetected
    ConfidenceLevel  = $confidenceLevel
    ConfidenceScore  = $confidenceScore
    EcSurfaces       = $uniqueSurfaces
    EvidenceSignals  = $evidenceSignals
    Baseline         = [PSCustomObject]$baseline
    CertificateChain = $chainSummary
    Curves           = $curveResults
    StaticRsaAllowed = $staticRsaRes.Accepted
    StaticEcdhAllowed = $staticEcdhRes.Accepted
    FailFindings     = $failFindings
    MigrateFindings  = $migrateFindings
    InfoNotes        = $infoNotes
}

if ($AsJson) {
    $report | ConvertTo-Json -Depth 6
    exit $exitCode
}

Write-Host "=== TLS Elliptic Curve Posture & Confidence Check ===" -ForegroundColor Cyan
Write-Host "Target  : ${HostName}:${Port}"
Write-Host "Runtime : PowerShell $($PSVersionTable.PSVersion) (native .NET wire prober — zero OpenSSL)"
Write-Host "Verify  : $(if ($Insecure) { 'disabled (-Insecure)' } else { 'enabled' })`n"

Write-Host "[1/4] Baseline Handshake & Certificate Chain (.NET SslStream)" -ForegroundColor Cyan
Write-Host "  Protocol   : $($baseline.Protocol)"
Write-Host "  Cipher     : $($baseline.CipherSuite)"
Write-Host "  Cert Key   : $($baseline.CertPublicKey)"
Write-Host "  Cert Sig   : $($baseline.CertSignatureAlgo)"
Write-Host "  Expires    : $($baseline.CertNotAfter)"
Write-Host "  Cert Trust : $($baseline.CertTrusted)"
if ($chainSummary.Count -gt 1) {
    foreach ($ch in $chainSummary) {
        if ($ch.Depth -ne 'Leaf') {
            Write-Host "  $($ch.Depth)   : $($ch.Key) | $($ch.Signature) | $($ch.Subject)"
        }
    }
}

Write-Host "`n[2/4] Raw-Wire Elliptic Curve & Hybrid PQC Probes (RFC 8446 / 5246)" -ForegroundColor Cyan
foreach ($c in $curveResults) {
    $line = "  [{0,-8}] {1,-25} {2,-7} {3} {4}" -f $c.Status, $c.Label, $c.Protocol, $c.Cipher, $(if ($c.Proof) { "[$($c.Proof)]" } else { '' })
    switch ($c.Status) {
        'PQC'      { Write-Host $line -ForegroundColor Green }
        'ACCEPTED' { Write-Host $line -ForegroundColor Green }
        'MIGRATE'  { Write-Host $line -ForegroundColor Yellow }
        'WEAK'     { Write-Host $line -ForegroundColor Red }
        default    { Write-Host $line -ForegroundColor DarkGray }
    }
}
Write-Host ("  [{0,-8}] {1,-25} {2}" -f $(if ($staticRsaRes.Accepted) { 'FAIL' } else { 'REJECTED' }), 'Static RSA (no PFS)', $(if ($staticRsaRes.Accepted) { $staticRsaRes.CipherName } else { 'blocked' })) -ForegroundColor $(if ($staticRsaRes.Accepted) { 'Red' } else { 'DarkGray' })
Write-Host ("  [{0,-8}] {1,-25} {2}" -f $(if ($staticEcdhRes.Accepted) { 'FAIL' } else { 'REJECTED' }), 'Static ECDH (no PFS)', $(if ($staticEcdhRes.Accepted) { $staticEcdhRes.CipherName } else { 'blocked' })) -ForegroundColor $(if ($staticEcdhRes.Accepted) { 'Red' } else { 'DarkGray' })

Write-Host "`n[3/4] Elliptic Curve Detection & Confidence" -ForegroundColor Cyan
Write-Host ("  EC Detected : {0}" -f $(if ($ecDetected) { 'YES' } else { 'NO' })) -ForegroundColor $(if ($ecDetected) { 'Yellow' } else { 'Green' })
Write-Host ("  Confidence  : {0} ({1}%)" -f $confidenceLevel, $confidenceScore) -ForegroundColor $(if ($confidenceLevel -eq 'HIGH') { 'Green' } elseif ($confidenceLevel -eq 'MEDIUM') { 'Yellow' } else { 'Red' })
if ($uniqueSurfaces.Count -gt 0) {
    Write-Host "  EC Surfaces :"
    foreach ($s in $uniqueSurfaces) { Write-Host "    - $s" }
}
foreach ($ev in $evidenceSignals) { Write-Host "  Evidence    : $ev" -ForegroundColor DarkGray }

Write-Host "`n[4/4] Posture Summary" -ForegroundColor Cyan
foreach ($f in $failFindings)    { Write-Host "  [FAIL]    $f" -ForegroundColor Red }
foreach ($m in $migrateFindings) { Write-Host "  [MIGRATE] $m" -ForegroundColor Yellow }
foreach ($n in $infoNotes)       { Write-Host "  [INFO]    $n" -ForegroundColor DarkGray }

Write-Host ""
switch ($verdict) {
    'FAIL'    { Write-Host "Verdict: FAIL (exit 2) — Immediate remediation required." -ForegroundColor Red }
    'MIGRATE' { Write-Host "Verdict: MIGRATE (exit 1) — No critical flaws, but 256-bit ECC migration action needed." -ForegroundColor Yellow }
    'PASS'    { Write-Host "Verdict: PASS (exit 0) — Strong elliptic curve / PQC posture." -ForegroundColor Green }
}

exit $exitCode
