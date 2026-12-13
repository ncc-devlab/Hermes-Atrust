# IP Helper API bridge for bounded, fast bulk route updates. Layout follows
# https://learn.microsoft.com/windows/win32/api/netioapi/ns-netioapi-mib_ipforward_row2
# Explicit offsets match the Windows SDK's 104-byte MIB_IPFORWARD_ROW2.
Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Runtime.InteropServices;
using System.ComponentModel;
public static class HermesRoute {
    [StructLayout(LayoutKind.Explicit, Size=104)]
    public struct Row {
        [FieldOffset(0)] public ulong Luid;
        [FieldOffset(8)] public uint Index;
        [FieldOffset(12)] public ushort DestinationFamily;
        [FieldOffset(16)] public uint Destination;
        [FieldOffset(40)] public byte PrefixLength;
        [FieldOffset(44)] public ushort NextHopFamily;
        [FieldOffset(72)] public byte SitePrefixLength;
        [FieldOffset(76)] public uint ValidLifetime;
        [FieldOffset(80)] public uint PreferredLifetime;
        [FieldOffset(84)] public uint Metric;
        [FieldOffset(88)] public uint Protocol;
        [FieldOffset(92)] public byte Loopback;
        [FieldOffset(93)] public byte AutoconfigureAddress;
        [FieldOffset(94)] public byte Publish;
        [FieldOffset(95)] public byte Immortal;
    }
    [DllImport("iphlpapi.dll")] static extern void InitializeIpForwardEntry(ref Row row);
    [DllImport("iphlpapi.dll")] static extern uint CreateIpForwardEntry2(ref Row row);
    [DllImport("iphlpapi.dll")] static extern uint GetIpForwardEntry2(ref Row row);
    [DllImport("iphlpapi.dll")] static extern uint SetIpForwardEntry2(ref Row row);
    [DllImport("iphlpapi.dll")] static extern uint DeleteIpForwardEntry2(ref Row row);
    public static void Change(string prefix, uint index, string action) {
        if(Marshal.SizeOf(typeof(Row)) != 104) throw new Exception("Unsupported IP Helper ABI");
        string[] parts = prefix.Split('/');
        Row row = new Row();
        InitializeIpForwardEntry(ref row);
        row.Index = index;
        row.DestinationFamily = 2;
        row.Destination = BitConverter.ToUInt32(IPAddress.Parse(parts[0]).GetAddressBytes(),0);
        row.PrefixLength = byte.Parse(parts[1]);
        row.NextHopFamily = 2;
        row.SitePrefixLength = 0;
        uint status;
        if(action == "Add") {
            row.ValidLifetime = row.PreferredLifetime = 60;
            row.Metric = 42760;
            row.Protocol = 3; // MIB_IPPROTO_NETMGMT, equivalent to New-NetRoute.
            row.Loopback = row.AutoconfigureAddress = row.Publish = row.Immortal = 0;
            status = CreateIpForwardEntry2(ref row); // ActiveStore only.
        } else {
            status = GetIpForwardEntry2(ref row);
            if(status == 1168 && action == "Delete") return;
            if(status != 0) throw new Win32Exception((int)status,"TUN route lookup: "+prefix);
            if(row.Metric != 42760 || row.Protocol != 3) {
                if(action == "Delete") return;
                throw new Exception("TUN route ownership changed: "+prefix);
            }
            if(action == "Delete") status = DeleteIpForwardEntry2(ref row);
            else {
                row.ValidLifetime = row.PreferredLifetime = 60;
                row.Immortal = 0;
                status = SetIpForwardEntry2(ref row);
            }
        }
        if(status != 0) throw new Win32Exception((int)status,"TUN route "+action+": "+prefix);
    }
}
'@
