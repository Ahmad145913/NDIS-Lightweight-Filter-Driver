#pragma once

//
// Shared types for kernel-mode and user-mode
//

#ifdef _KERNEL_MODE

// Kernel-mode: WDK already defines UINT8/16/32
#include <ntdef.h>

#else

// User-mode: use stdint.h and define WDK-style aliases
#include <stdint.h>
typedef uint32_t UINT32;
typedef uint16_t UINT16;
typedef uint8_t  UINT8;

#endif

#define MAX_PAYLOAD_CAPTURE 1024
//
// Structure returned by IOCTL_GET_PACKET
//

//// === NEW: Flow hash for deduplication ===
//#define FLOW_HASH_INVALID 0

typedef struct _PACKET_LOG_ENTRY
{
    UINT32 SrcIp;
    UINT32 DstIp;
    UINT16 SrcPort;
    UINT16 DstPort;
    UINT8  Protocol;
    UINT8  Direction;      // 0 = inbound, 1 = outbound
    UINT16 PayloadLength;  // number of bytes captured (payload)
    UINT8  PayloadData[MAX_PAYLOAD_CAPTURE]; // Payload bytes

    //// === NEW: Adapter Classification ===
    //UINT8  IsVirtualAdapter;    // 0 = Physical, 1 = Virtual/VPN/VM
    //UINT8  IsVpnAdapter;        // 0 = No, 1 = Yes
    //CHAR   AdapterType[32];     // "Physical", "VPN (Proton)", "VM", etc.

    //// === NEW: Deduplication ===
    //UINT32 FlowHash;            // Hash of 5-tuple for duplicate detection
    //UINT64 Timestamp;           // For time-based dedup

} PACKET_LOG_ENTRY, * PPACKET_LOG_ENTRY;


//
// IOCTL definitions
//
#define FILE_DEVICE_NDISLWF4   0x8000

// Already existing (from earlier steps)
#define IOCTL_NDISLWF4_SET_RULE CTL_CODE( \
    FILE_DEVICE_NDISLWF4, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

// NEW: IOCTL to retrieve one packet log entry
#define IOCTL_NDISLWF4_GET_PACKET CTL_CODE( \
    FILE_DEVICE_NDISLWF4, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
