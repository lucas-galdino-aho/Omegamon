#pragma once

#define COCYTUS_DEVICE_NAME L"\\Device\\OmegamonCocytus"
#define COCYTUS_SYMLINK_NAME L"\\DosDevices\\OmegamonCocytus"

#define COCYTUS_IOCTL_GET_EVENT CTL_CODE(FILE_DEVICE_NETWORK, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define COCYTUS_IOCTL_VERDICT   CTL_CODE(FILE_DEVICE_NETWORK, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define COCYTUS_IOCTL_CONFIG    CTL_CODE(FILE_DEVICE_NETWORK, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define COCYTUS_VERDICT_PERMIT 1
#define COCYTUS_VERDICT_BLOCK  2

#define COCYTUS_APP_PATH_CHARS 260

#pragma pack(push, 8)

typedef struct _COCYTUS_EVENT
{
    UINT64 Id;
    UINT64 ProcessId;
    INT64 Timestamp;
    UINT32 Direction;
    UINT32 IpVersion;
    UINT32 Protocol;
    UINT16 LocalPort;
    UINT16 RemotePort;
    UINT8 LocalAddress[16];
    UINT8 RemoteAddress[16];
    UINT32 Held;
    UINT32 AppPathBytes;
    WCHAR AppPath[COCYTUS_APP_PATH_CHARS];
} COCYTUS_EVENT;

typedef struct _COCYTUS_VERDICT
{
    UINT64 Id;
    UINT32 Verdict;
    UINT32 Reserved;
} COCYTUS_VERDICT;

typedef struct _COCYTUS_CONFIG
{
    UINT32 HoldEnabled;
    UINT32 HoldTimeoutMs;
} COCYTUS_CONFIG;

#pragma pack(pop)

C_ASSERT(sizeof(COCYTUS_EVENT) == 600);
C_ASSERT(sizeof(COCYTUS_VERDICT) == 16);
C_ASSERT(sizeof(COCYTUS_CONFIG) == 8);
