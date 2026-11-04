param([Parameter(Mandatory=$true)][string]$Directory)
$ErrorActionPreference = 'Stop'
$target = '203.0.113.77'
$exe = Join-Path $Directory 'atrust-probe.exe'
$session = Join-Path $Directory 'session.json'

function Routes {
    @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore |
        Select-Object DestinationPrefix,InterfaceIndex,NextHop,RouteMetric |
        Sort-Object DestinationPrefix,InterfaceIndex,NextHop,RouteMetric) | ConvertTo-Json -Compress
}
function Dns {
    @(Get-DnsClientServerAddress | Where-Object { $_.InterfaceAlias -notlike 'hermes-*' } | Sort-Object InterfaceIndex,AddressFamily |
        Select-Object InterfaceIndex,AddressFamily,ServerAddresses) | ConvertTo-Json -Depth 4 -Compress
}
function Check($condition, $message) {
    if (!$condition) { throw $message }
}
function RoundTrips {
    $tcp = [Net.Sockets.TcpClient]::new()
    try {
        try { Check ($tcp.ConnectAsync($target,18080).Wait(5000)) 'TCP connect timed out' }
        catch { throw $_.Exception.ToString() }
        $stream = $tcp.GetStream()
        $stream.ReadTimeout = 5000
        $request = [Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.1`r`nHost: test`r`n`r`n")
        $stream.Write($request,0,$request.Length)
        $result = [IO.MemoryStream]::new()
        $buffer = [byte[]]::new(8192)
        while (($n = $stream.Read($buffer,0,$buffer.Length)) -gt 0) { $result.Write($buffer,0,$n) }
        $response = $result.ToArray()
        $header = [Text.Encoding]::ASCII.GetString($response).IndexOf("`r`n`r`n")+4
        Check ($header -gt 4 -and $response.Length-$header -eq 32768) 'HTTP response size mismatch'
        for($i=0;$i -lt 32768;$i++) { Check ($response[$header+$i] -eq ($i % 256)) 'HTTP body corruption' }
    } finally { $tcp.Dispose() }
    $udp = [Net.Sockets.UdpClient]::new()
    try {
        $udp.Client.ReceiveTimeout = 5000
        foreach($size in @(1,512,1372)) {
            $bytes = [byte[]]::new($size)
            for($i=0;$i -lt $size;$i++) { $bytes[$i]=$i % 256 }
            [void]$udp.Send($bytes,$bytes.Length,$target,18081)
            $remote = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
            $reply = $udp.Receive([ref]$remote)
            Check ($reply.Length -eq $bytes.Length) 'UDP response size mismatch'
            Check ([Convert]::ToBase64String($reply) -eq [Convert]::ToBase64String($bytes)) 'UDP body corruption'
        }
    } finally { $udp.Dispose() }
    & ping.exe -n 1 -w 3000 -f -l 1372 $target | Out-Null
    Check ($LASTEXITCODE -eq 0) 'ICMP/DF MTU 1400 failed'
}

$beforeRoutes = Routes
$beforeDns = Dns
foreach($forced in @($false,$true)) {
    $label = if($forced){'forced'}else{'normal'}
    $log = Join-Path $Directory ($label+'.log')
    $preview = Join-Path $Directory ($label+'-preview.json')
    $process = Start-Process $exe -ArgumentList @('--host','127.0.0.1','--port','18443','--insecure-tls','tun',
        '--session-file',$session,'--insecure-node-tls','--apply','--run-seconds','20') `
        -RedirectStandardOutput $preview -RedirectStandardError $log -PassThru -WindowStyle Hidden
    try {
        $ready = $false
        for($i=0;$i -lt 150;$i++) {
            if((Test-Path $log) -and (Get-Content $log -Raw) -match 'ready: VIP') { $ready=$true; break }
            if($process.HasExited) { throw ('TUN exited early: '+(Get-Content $log -Raw)+(Get-Content $preview -Raw)) }
            Start-Sleep -Milliseconds 200
        }
        Check $ready 'TUN did not become ready'
        $route = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix ($target+'/32')
        Check ($route.InterfaceAlias -like 'hermes-*') 'Target route does not point to TUN'
        Check ($route.RouteMetric -eq 42760) 'Route ownership marker missing'
        Check ($beforeDns -eq (Dns)) 'System DNS changed while TUN active'
        Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $route.InterfaceIndex |
            Select-Object IPAddress,PrefixLength,AddressState,SkipAsSource | ConvertTo-Json -Compress | Write-Output
        Find-NetRoute -RemoteIPAddress $target | Select-Object IPAddress,InterfaceIndex,DestinationPrefix,NextHop | ConvertTo-Json -Compress | Write-Output
        RoundTrips
        Check (Test-Connection -ComputerName '192.168.122.1' -Count 1 -Quiet) 'LAN gateway unreachable while TUN active'
        if($forced) { Stop-Process -Id $process.Id -Force }
        Check ($process.WaitForExit(30000)) 'TUN did not exit'
    } finally {
        if(!$process.HasExited) { Stop-Process -Id $process.Id -Force }
    }
    for($i=0;$i -lt 100;$i++) {
        if(!(Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -like 'hermes-*' })) { break }
        Start-Sleep -Milliseconds 200
    }
    Check ($beforeRoutes -eq (Routes)) 'IPv4 routes did not return to baseline'
    Check ($beforeDns -eq (Dns)) 'DNS did not return to baseline'
    Write-Output ('windows_native_pass='+$label)
}
