#include "precomp.h"
#include "packetparse.h"
#include <ntstrsafe.h>

#pragma warning(disable:4200)

// =====================
// Internal header types
// =====================

typedef struct _ETH_HEADER {
    UCHAR  Dst[6];
    UCHAR  Src[6];
    USHORT EthType;
} ETH_HEADER, * PETH_HEADER;

typedef struct _IPV4_HEADER {
    UCHAR  VersionAndHeaderLength;
    UCHAR  TypeOfService;
    USHORT TotalLength;
    USHORT Identification;
    USHORT FlagsAndOffset;
    UCHAR  TimeToLive;
    UCHAR  Protocol;
    USHORT HeaderChecksum;
    ULONG  SrcAddr;
    ULONG  DstAddr;
} IPV4_HEADER, * PIPV4_HEADER;

// Correct TCP header layout
typedef struct _TCP_HEADER {
    USHORT SrcPort;
    USHORT DstPort;
    ULONG  SeqNum;
    ULONG  AckNum;
    UCHAR  DataOffsetAndReserved;  // high 4 bits = header length
    UCHAR  Flags;
    USHORT Window;
    USHORT Checksum;
    USHORT Urgent;
} TCP_HEADER, * PTCP_HEADER;

typedef struct _UDP_HEADER {
    USHORT SrcPort;
    USHORT DstPort;
    USHORT Length;
    USHORT Checksum;
} UDP_HEADER, * PUDP_HEADER;

// =====================
// ParsePacketMetadata
// =====================

BOOLEAN ParsePacketMetadata(
    PNET_BUFFER_LIST nbl,
    PPACKET_METADATA meta
)
{
    if (!nbl || !meta)
        return FALSE;

    PNET_BUFFER nb = NET_BUFFER_LIST_FIRST_NB(nbl);
    if (!nb)
        return FALSE;

    PMDL mdl = NET_BUFFER_CURRENT_MDL(nb);
    ULONG offset = NET_BUFFER_CURRENT_MDL_OFFSET(nb);
    ULONG dataLen = NET_BUFFER_DATA_LENGTH(nb);

    if (!mdl || dataLen < sizeof(ETH_HEADER))
        return FALSE;

    PUCHAR data = MmGetSystemAddressForMdlSafe(
        mdl, NormalPagePriority | MdlMappingNoExecute);
    if (!data)
        return FALSE;

    data += offset;

    if (dataLen < sizeof(ETH_HEADER))
        return FALSE;

    PETH_HEADER eth = (PETH_HEADER)data;
    USHORT ethType = RtlUshortByteSwap(eth->EthType);

    PUCHAR ipStart = data + sizeof(ETH_HEADER);

    // VLAN tag
    if (ethType == 0x8100)
    {
        if (dataLen < sizeof(ETH_HEADER) + 4)
            return FALSE;

        ethType = RtlUshortByteSwap(*(USHORT*)(data + 16));
        ipStart += 4;
    }

    if (ethType != 0x0800)
        return FALSE;

    if (dataLen < (ULONG)(ipStart - data) + sizeof(IPV4_HEADER))
        return FALSE;

    PIPV4_HEADER ip = (PIPV4_HEADER)ipStart;

    UCHAR version = ip->VersionAndHeaderLength >> 4;
    UCHAR ihlBytes = (ip->VersionAndHeaderLength & 0x0F) * 4;

    if (version != 4 || ihlBytes < 20)
        return FALSE;

    if (dataLen < (ULONG)(ipStart - data) + ihlBytes)
        return FALSE;

    meta->SrcIp = RtlUlongByteSwap(ip->SrcAddr);
    meta->DstIp = RtlUlongByteSwap(ip->DstAddr);
    meta->Protocol = ip->Protocol;

    USHORT totalLength = RtlUshortByteSwap(ip->TotalLength);
    PUCHAR l4 = ipStart + ihlBytes;

    meta->SrcPort = 0;
    meta->DstPort = 0;
    meta->PayloadLength = 0;

    if (ip->Protocol == 6) // TCP
    {
        if (dataLen < (ULONG)(l4 - data) + sizeof(TCP_HEADER))
            return FALSE;

        PTCP_HEADER tcp = (PTCP_HEADER)l4;

        meta->SrcPort = RtlUshortByteSwap(tcp->SrcPort);
        meta->DstPort = RtlUshortByteSwap(tcp->DstPort);

        ULONG tcpHdrLen = ((tcp->DataOffsetAndReserved >> 4) & 0x0F) * 4;

        if (totalLength > ihlBytes + tcpHdrLen)
            meta->PayloadLength = totalLength - ihlBytes - tcpHdrLen;
    }
    else if (ip->Protocol == 17) // UDP
    {
        if (dataLen < (ULONG)(l4 - data) + sizeof(UDP_HEADER))
            return FALSE;

        PUDP_HEADER udp = (PUDP_HEADER)l4;

        meta->SrcPort = RtlUshortByteSwap(udp->SrcPort);
        meta->DstPort = RtlUshortByteSwap(udp->DstPort);

        if (totalLength > ihlBytes + sizeof(UDP_HEADER))
            meta->PayloadLength = totalLength - ihlBytes - sizeof(UDP_HEADER);
    }

    LARGE_INTEGER t = KeQueryPerformanceCounter(NULL);
    meta->Timestamp = t.QuadPart;

    return TRUE;
}

// =====================
// IsPacketBlocked
// =====================

BOOLEAN IsPacketBlocked(
    PFILTER_RULE rule,
    PPACKET_METADATA meta
)
{
    if (!rule || !meta)
        return FALSE;

    if (rule->BlockProtocol != 0 &&
        rule->BlockProtocol == meta->Protocol)
        return TRUE;

    if (rule->BlockSrcIp != 0 &&
        rule->BlockSrcIp == meta->SrcIp)
        return TRUE;

    if (rule->BlockDstIp != 0 &&
        rule->BlockDstIp == meta->DstIp)
        return TRUE;

    if (meta->Protocol == 6 || meta->Protocol == 17)
    {
        if (rule->BlockSrcPort != 0 &&
            rule->BlockSrcPort == meta->SrcPort)
            return TRUE;

        if (rule->BlockDstPort != 0 &&
            rule->BlockDstPort == meta->DstPort)
            return TRUE;
    }

    return FALSE;
}

// =====================
// CopyPacketToBuffer
// =====================

PUCHAR CopyPacketToBuffer(
    PNET_BUFFER nb,
    PULONG outLength
)
{
    PMDL mdl = NET_BUFFER_CURRENT_MDL(nb);
    ULONG offset = NET_BUFFER_CURRENT_MDL_OFFSET(nb);
    ULONG total = NET_BUFFER_DATA_LENGTH(nb);

    *outLength = total;

    PUCHAR buffer = ExAllocatePoolWithTag(NonPagedPoolNx, total, 'pktB');
    if (!buffer)
        return NULL;

    PUCHAR dst = buffer;
    ULONG remaining = total;

    while (mdl && remaining > 0)
    {
        PUCHAR src = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority);
        if (!src)
            break;

        ULONG mdlLen = MmGetMdlByteCount(mdl);
        ULONG copyOffset = (mdl == NET_BUFFER_CURRENT_MDL(nb)) ? offset : 0;
        ULONG copyLen = mdlLen - copyOffset;

        if (copyLen > remaining)
            copyLen = remaining;

        RtlCopyMemory(dst, src + copyOffset, copyLen);

        dst += copyLen;
        remaining -= copyLen;

        mdl = mdl->Next;
    }

    if (remaining != 0)
    {
        ExFreePoolWithTag(buffer, 'pktB');
        return NULL;
    }

    return buffer;
}

// =====================
// PrintPayloadHex
// =====================

VOID PrintPayloadHex(PUCHAR buf, ULONG len)
{
    CHAR line[4096];
    SIZE_T pos = 0;

    for (ULONG i = 0; i < len; i++)
    {
        if (pos >= sizeof(line) - 4)
            break;

        RtlStringCbPrintfA(
            line + pos,
            sizeof(line) - pos,
            "%02X",
            buf[i]
        );

        pos += 2;
    }

    line[pos] = '\0';

    DbgPrintEx(DPFLTR_IHVNETWORK_ID, DPFLTR_INFO_LEVEL, "%s\n", line);
}
