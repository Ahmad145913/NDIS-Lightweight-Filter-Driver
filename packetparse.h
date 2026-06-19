#pragma once
/*
==Purpose==
    * Prevents multiple inclusion of this header during compilation

==Why it matters==
    * Kernel builds are strict
    * Duplicate type definitions = hard compile errors

==NDIS relevance==
    * None at runtime
    * Pure compile-time hygiene
*/
#include <ndis.h>   // the primary public kernel-mode API for Lightweight filter drivers
/*
It defines:
    * Object models
    * Ownership rules
    * IRQL rules
    * Lifetime rules
    * Datapath contracts
*/
#include "filter.h"

typedef struct _PACKET_METADATA
{
    UINT64 Timestamp;
    UINT32 SrcIp;
    UINT32 DstIp;
    UINT16 SrcPort;
    UINT16 DstPort;
    UINT8  Protocol;
    UINT32 PayloadLength;

} PACKET_METADATA, * PPACKET_METADATA;
/*
    canonical abstraction of a packet
*/
BOOLEAN
ParsePacketMetadata(
    PNET_BUFFER_LIST nbl,
    PPACKET_METADATA meta
);
/*
==Purpose==
    * This is rhe decoder.
==Input:==
    * PNET_BUFFER_LIST (NDIS-owned)
==Output:==
    * PACKET_METADATA (your abstraction)

----Will be called at DISPATCH_LEVEL----
*/
BOOLEAN
IsPacketBlocked(
    PFILTER_RULE rule,
    PPACKET_METADATA meta
);
/*
    * Extraction (ParsePacketMetadata)
    * Decision (IsPacketBlocked)
    
To Avoid
    * Mixing protocol parsing with security logic
    * Copy/paste bugs
    * Performance regressions
*/
/*NEW*/
//  This is state, not packet data.
typedef struct _FILTER_STATS
{
    UINT64 TotalDrops;
} FILTER_STATS, * PFILTER_STATS;
/*NEW*/
PUCHAR CopyPacketToBuffer(PNET_BUFFER nb, PULONG outLength);
VOID PrintPayloadHex(PUCHAR buf, ULONG len);
