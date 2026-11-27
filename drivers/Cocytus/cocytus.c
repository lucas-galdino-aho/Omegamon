#include <ntddk.h>
#include <wdmsec.h>
#include <ndis.h>
#pragma warning(push)
#pragma warning(disable: 4201)
#include <fwpsk.h>
#pragma warning(pop)
#include <initguid.h>
#include "cocytus_shared.h"

DEFINE_GUID(COCYTUS_CALLOUT_CONNECT_V4, 0x6f6d6567, 0x636f, 0x6379, 0x74, 0x75, 0x73, 0x00, 0x00, 0x00, 0x00, 0x04);
DEFINE_GUID(COCYTUS_CALLOUT_CONNECT_V6, 0x6f6d6567, 0x636f, 0x6379, 0x74, 0x75, 0x73, 0x00, 0x00, 0x00, 0x00, 0x06);
DEFINE_GUID(COCYTUS_DEVICE_CLASS, 0x6f6d6567, 0x636f, 0x6379, 0x74, 0x75, 0x73, 0x00, 0x00, 0x00, 0x00, 0xcc);

#define COCYTUS_TAG 'yCmO'
#define COCYTUS_MAX_QUEUED_EVENTS 1024
#define COCYTUS_MAX_PENDED 512
#define COCYTUS_MAX_CACHE 1024
#define COCYTUS_VERDICT_CACHE_100NS (10LL * 1000 * 1000 * 10)
#define COCYTUS_TIMER_PERIOD_MS 500
#define COCYTUS_MIN_HOLD_MS 5000
#define COCYTUS_MAX_HOLD_MS 120000

typedef struct _COCYTUS_KEY
{
    UINT32 IpVersion;
    UINT32 Protocol;
    UINT16 LocalPort;
    UINT16 RemotePort;
    UINT8 Local[16];
    UINT8 Remote[16];
} COCYTUS_KEY;

typedef struct _COCYTUS_CACHED
{
    LIST_ENTRY Link;
    COCYTUS_KEY Key;
    UINT32 Verdict;
    LONGLONG Expires;
} COCYTUS_CACHED;

typedef struct _COCYTUS_PENDED
{
    LIST_ENTRY Link;
    UINT64 Id;
    HANDLE CompletionContext;
    LONGLONG Deadline;
    COCYTUS_KEY Key;
    COCYTUS_CACHED* Cache;
} COCYTUS_PENDED;

typedef struct _COCYTUS_QUEUED
{
    LIST_ENTRY Link;
    COCYTUS_EVENT Event;
} COCYTUS_QUEUED;

static PDEVICE_OBJECT gDevice;
static UINT32 gCalloutV4;
static UINT32 gCalloutV6;
static BOOLEAN gRegisteredV4;
static BOOLEAN gRegisteredV6;
static BOOLEAN gTimerStarted;
static KSPIN_LOCK gLock;
static LIST_ENTRY gPended;
static LIST_ENTRY gCache;
static LIST_ENTRY gEvents;
static ULONG gEventCount;
static ULONG gPendedCount;
static ULONG gCacheCount;
static volatile LONG64 gNextId;
static volatile LONG gClients;
static volatile LONG gHoldEnabled;
static volatile LONG gHoldTimeoutMs = 30000;
static volatile LONG gUnloading;
static IO_CSQ gCsq;
static LIST_ENTRY gIrps;
static KSPIN_LOCK gIrpLock;
static KTIMER gTimer;
static KDPC gDpc;

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD CocytusUnload;
_Dispatch_type_(IRP_MJ_CREATE) DRIVER_DISPATCH CocytusCreate;
_Dispatch_type_(IRP_MJ_CLOSE) DRIVER_DISPATCH CocytusClose;
_Dispatch_type_(IRP_MJ_CLEANUP) DRIVER_DISPATCH CocytusCleanup;
_Dispatch_type_(IRP_MJ_DEVICE_CONTROL) DRIVER_DISPATCH CocytusControl;
KDEFERRED_ROUTINE CocytusTimerDpc;

static LONGLONG Now(void)
{
    LARGE_INTEGER t;
    KeQuerySystemTimePrecise(&t);
    return t.QuadPart;
}

static VOID CsqInsert(PIO_CSQ Csq, PIRP Irp)
{
    UNREFERENCED_PARAMETER(Csq);
    InsertTailList(&gIrps, &Irp->Tail.Overlay.ListEntry);
}

static VOID CsqRemove(PIO_CSQ Csq, PIRP Irp)
{
    UNREFERENCED_PARAMETER(Csq);
    RemoveEntryList(&Irp->Tail.Overlay.ListEntry);
}

static PIRP CsqPeekNext(PIO_CSQ Csq, PIRP Irp, PVOID PeekContext)
{
    PLIST_ENTRY next;
    UNREFERENCED_PARAMETER(Csq);
    next = Irp ? Irp->Tail.Overlay.ListEntry.Flink : gIrps.Flink;
    while (next != &gIrps)
    {
        PIRP candidate = CONTAINING_RECORD(next, IRP, Tail.Overlay.ListEntry);
        if (PeekContext == NULL || IoGetCurrentIrpStackLocation(candidate)->FileObject == (PFILE_OBJECT)PeekContext)
        {
            return candidate;
        }
        next = next->Flink;
    }
    return NULL;
}

_IRQL_raises_(DISPATCH_LEVEL)
_Acquires_lock_(gIrpLock)
static VOID CsqAcquire(PIO_CSQ Csq, _Out_ _At_(*Irql, _IRQL_saves_) PKIRQL Irql)
{
    UNREFERENCED_PARAMETER(Csq);
    KeAcquireSpinLock(&gIrpLock, Irql);
}

_IRQL_requires_(DISPATCH_LEVEL)
_Releases_lock_(gIrpLock)
static VOID CsqRelease(PIO_CSQ Csq, _IRQL_restores_ KIRQL Irql)
{
    UNREFERENCED_PARAMETER(Csq);
    KeReleaseSpinLock(&gIrpLock, Irql);
}

static VOID CsqCompleteCanceled(PIO_CSQ Csq, PIRP Irp)
{
    UNREFERENCED_PARAMETER(Csq);
    Irp->IoStatus.Status = STATUS_CANCELLED;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
}

static NTSTATUS CompleteWithEvent(PIRP Irp, const COCYTUS_EVENT* Event)
{
    NTSTATUS status;
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(COCYTUS_EVENT))
    {
        status = STATUS_BUFFER_TOO_SMALL;
        Irp->IoStatus.Information = 0;
    }
    else
    {
        RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, Event, sizeof(COCYTUS_EVENT));
        status = STATUS_SUCCESS;
        Irp->IoStatus.Information = sizeof(COCYTUS_EVENT);
    }
    Irp->IoStatus.Status = status;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID EvictOneEventLocked(void)
{
    PLIST_ENTRY e;
    PLIST_ENTRY victim = gEvents.Flink;
    for (e = gEvents.Flink; e != &gEvents; e = e->Flink)
    {
        if (CONTAINING_RECORD(e, COCYTUS_QUEUED, Link)->Event.Held == 0)
        {
            victim = e;
            break;
        }
    }
    RemoveEntryList(victim);
    ExFreePoolWithTag(CONTAINING_RECORD(victim, COCYTUS_QUEUED, Link), COCYTUS_TAG);
    gEventCount--;
}

static VOID Deliver(const COCYTUS_EVENT* Event)
{
    KIRQL irql;
    PIRP irp;
    KeAcquireSpinLock(&gLock, &irql);
    irp = IoCsqRemoveNextIrp(&gCsq, NULL);
    if (irp == NULL && (gClients > 0 || Event->Held != 0))
    {
        COCYTUS_QUEUED* queued;
        if (gEventCount >= COCYTUS_MAX_QUEUED_EVENTS)
        {
            EvictOneEventLocked();
        }
        queued = (COCYTUS_QUEUED*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(COCYTUS_QUEUED), COCYTUS_TAG);
        if (queued != NULL)
        {
            RtlCopyMemory(&queued->Event, Event, sizeof(COCYTUS_EVENT));
            InsertTailList(&gEvents, &queued->Link);
            gEventCount++;
        }
    }
    KeReleaseSpinLock(&gLock, irql);
    if (irp != NULL)
    {
        CompleteWithEvent(irp, Event);
    }
}

static VOID FlushEvents(void)
{
    KIRQL irql;
    KeAcquireSpinLock(&gLock, &irql);
    while (!IsListEmpty(&gEvents))
    {
        PLIST_ENTRY e = RemoveHeadList(&gEvents);
        ExFreePoolWithTag(CONTAINING_RECORD(e, COCYTUS_QUEUED, Link), COCYTUS_TAG);
    }
    gEventCount = 0;
    KeReleaseSpinLock(&gLock, irql);
}

static VOID FlushCache(void)
{
    KIRQL irql;
    KeAcquireSpinLock(&gLock, &irql);
    while (!IsListEmpty(&gCache))
    {
        PLIST_ENTRY e = RemoveHeadList(&gCache);
        ExFreePoolWithTag(CONTAINING_RECORD(e, COCYTUS_CACHED, Link), COCYTUS_TAG);
    }
    gCacheCount = 0;
    KeReleaseSpinLock(&gLock, irql);
}

static UINT32 LookupCached(const COCYTUS_KEY* Key)
{
    KIRQL irql;
    PLIST_ENTRY e;
    UINT32 verdict = 0;
    LONGLONG now = Now();
    KeAcquireSpinLock(&gLock, &irql);
    for (e = gCache.Flink; e != &gCache; e = e->Flink)
    {
        COCYTUS_CACHED* c = CONTAINING_RECORD(e, COCYTUS_CACHED, Link);
        if (c->Expires > now && RtlEqualMemory(&c->Key, Key, sizeof(COCYTUS_KEY)))
        {
            verdict = c->Verdict;
            break;
        }
    }
    KeReleaseSpinLock(&gLock, irql);
    return verdict;
}

static VOID CompletePended(COCYTUS_PENDED* Pended, UINT32 Verdict)
{
    KIRQL irql;
    PLIST_ENTRY e;
    COCYTUS_CACHED* spare = Pended->Cache;
    LONGLONG expires = Now() + COCYTUS_VERDICT_CACHE_100NS;
    BOOLEAN merged = FALSE;

    KeAcquireSpinLock(&gLock, &irql);
    for (e = gCache.Flink; e != &gCache; e = e->Flink)
    {
        COCYTUS_CACHED* c = CONTAINING_RECORD(e, COCYTUS_CACHED, Link);
        if (RtlEqualMemory(&c->Key, &Pended->Key, sizeof(COCYTUS_KEY)))
        {
            c->Verdict = Verdict;
            c->Expires = expires;
            merged = TRUE;
            break;
        }
    }
    if (!merged)
    {
        if (gCacheCount >= COCYTUS_MAX_CACHE)
        {
            PLIST_ENTRY oldest = RemoveHeadList(&gCache);
            ExFreePoolWithTag(CONTAINING_RECORD(oldest, COCYTUS_CACHED, Link), COCYTUS_TAG);
            gCacheCount--;
        }
        spare->Key = Pended->Key;
        spare->Verdict = Verdict;
        spare->Expires = expires;
        InsertTailList(&gCache, &spare->Link);
        gCacheCount++;
        spare = NULL;
    }
    KeReleaseSpinLock(&gLock, irql);

    if (spare != NULL)
    {
        ExFreePoolWithTag(spare, COCYTUS_TAG);
    }
    FwpsCompleteOperation0(Pended->CompletionContext, NULL);
    ExFreePoolWithTag(Pended, COCYTUS_TAG);
}

static VOID ReleaseAll(UINT32 Verdict)
{
    KIRQL irql;
    LIST_ENTRY taken;
    InitializeListHead(&taken);
    KeAcquireSpinLock(&gLock, &irql);
    while (!IsListEmpty(&gPended))
    {
        InsertTailList(&taken, RemoveHeadList(&gPended));
    }
    gPendedCount = 0;
    KeReleaseSpinLock(&gLock, irql);
    while (!IsListEmpty(&taken))
    {
        PLIST_ENTRY e = RemoveHeadList(&taken);
        CompletePended(CONTAINING_RECORD(e, COCYTUS_PENDED, Link), Verdict);
    }
}

static VOID CopyArray16(UINT8* Target, const FWPS_INCOMING_VALUE0* Value)
{
    if (Value->value.type == FWP_BYTE_ARRAY16_TYPE && Value->value.byteArray16 != NULL)
    {
        RtlCopyMemory(Target, Value->value.byteArray16->byteArray16, 16);
    }
}

static const FWP_BYTE_BLOB* BlobOf(const FWPS_INCOMING_VALUE0* Value)
{
    return Value->value.type == FWP_BYTE_BLOB_TYPE ? Value->value.byteBlob : NULL;
}

static VOID BuildKey(const FWPS_INCOMING_VALUES0* In, BOOLEAN V6, COCYTUS_KEY* Key, UINT32* Flags, const FWP_BYTE_BLOB** App)
{
    RtlZeroMemory(Key, sizeof(COCYTUS_KEY));
    if (!V6)
    {
        UINT32 local = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_ADDRESS].value.uint32;
        UINT32 remote = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32;
        Key->IpVersion = 4;
        Key->Local[0] = (UINT8)(local >> 24);
        Key->Local[1] = (UINT8)(local >> 16);
        Key->Local[2] = (UINT8)(local >> 8);
        Key->Local[3] = (UINT8)local;
        Key->Remote[0] = (UINT8)(remote >> 24);
        Key->Remote[1] = (UINT8)(remote >> 16);
        Key->Remote[2] = (UINT8)(remote >> 8);
        Key->Remote[3] = (UINT8)remote;
        Key->LocalPort = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT].value.uint16;
        Key->RemotePort = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16;
        Key->Protocol = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL].value.uint8;
        *Flags = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_FLAGS].value.uint32;
        *App = BlobOf(&In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_ALE_APP_ID]);
    }
    else
    {
        Key->IpVersion = 6;
        CopyArray16(Key->Local, &In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_ADDRESS]);
        CopyArray16(Key->Remote, &In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS]);
        Key->LocalPort = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_PORT].value.uint16;
        Key->RemotePort = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT].value.uint16;
        Key->Protocol = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_PROTOCOL].value.uint8;
        *Flags = In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_FLAGS].value.uint32;
        *App = BlobOf(&In->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_ALE_APP_ID]);
    }
}

static VOID FillEvent(COCYTUS_EVENT* Event, const COCYTUS_KEY* Key, const FWPS_INCOMING_METADATA_VALUES0* Meta, const FWP_BYTE_BLOB* App)
{
    RtlZeroMemory(Event, sizeof(COCYTUS_EVENT));
    Event->Id = (UINT64)InterlockedIncrement64(&gNextId);
    if (FWPS_IS_METADATA_FIELD_PRESENT(Meta, FWPS_METADATA_FIELD_PROCESS_ID))
    {
        Event->ProcessId = Meta->processId;
    }
    Event->Timestamp = Now();
    Event->Direction = 0;
    Event->IpVersion = Key->IpVersion;
    Event->Protocol = Key->Protocol;
    Event->LocalPort = Key->LocalPort;
    Event->RemotePort = Key->RemotePort;
    RtlCopyMemory(Event->LocalAddress, Key->Local, 16);
    RtlCopyMemory(Event->RemoteAddress, Key->Remote, 16);
    if (App != NULL && App->data != NULL && App->size > 0)
    {
        UINT32 max = (COCYTUS_APP_PATH_CHARS - 1) * sizeof(WCHAR);
        UINT32 bytes = App->size > max ? max : App->size;
        bytes &= ~1u;
        RtlCopyMemory(Event->AppPath, App->data, bytes);
        Event->AppPath[bytes / sizeof(WCHAR)] = L'\0';
        Event->AppPathBytes = bytes;
    }
}

static VOID Block(FWPS_CLASSIFY_OUT0* Out)
{
    Out->actionType = FWP_ACTION_BLOCK;
    Out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
}

static BOOLEAN CanHold(void)
{
    return gHoldEnabled != 0 && gClients > 0 && gUnloading == 0 && gPendedCount < COCYTUS_MAX_PENDED;
}

static VOID NTAPI CocytusClassify(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    void* layerData,
    const void* classifyContext,
    const FWPS_FILTER3* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut)
{
    COCYTUS_KEY key;
    UINT32 flags = 0;
    const FWP_BYTE_BLOB* app = NULL;
    COCYTUS_EVENT* event;
    BOOLEAN v6;

    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if ((classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) == 0)
    {
        return;
    }

    v6 = inFixedValues->layerId == FWPS_LAYER_ALE_AUTH_CONNECT_V6;
    BuildKey(inFixedValues, v6, &key, &flags, &app);

    if ((flags & FWP_CONDITION_FLAG_IS_REAUTHORIZE) != 0)
    {
        if (LookupCached(&key) == COCYTUS_VERDICT_BLOCK)
        {
            Block(classifyOut);
        }
        else
        {
            classifyOut->actionType = FWP_ACTION_PERMIT;
        }
        return;
    }

    event = (COCYTUS_EVENT*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(COCYTUS_EVENT), COCYTUS_TAG);
    if (event == NULL)
    {
        Block(classifyOut);
        return;
    }
    FillEvent(event, &key, inMetaValues, app);

    if (CanHold() && FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_COMPLETION_HANDLE))
    {
        COCYTUS_PENDED* pended = (COCYTUS_PENDED*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(COCYTUS_PENDED), COCYTUS_TAG);
        COCYTUS_CACHED* cache = (COCYTUS_CACHED*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(COCYTUS_CACHED), COCYTUS_TAG);
        if (pended != NULL && cache != NULL)
        {
            NTSTATUS status;
            pended->Id = event->Id;
            pended->Key = key;
            pended->Cache = cache;
            pended->Deadline = Now() + (LONGLONG)gHoldTimeoutMs * 10000;
            status = FwpsPendOperation0(inMetaValues->completionHandle, &pended->CompletionContext);
            if (NT_SUCCESS(status))
            {
                KIRQL irql;
                BOOLEAN live;
                classifyOut->actionType = FWP_ACTION_BLOCK;
                classifyOut->flags |= FWPS_CLASSIFY_OUT_FLAG_ABSORB;
                classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
                KeAcquireSpinLock(&gLock, &irql);
                live = gHoldEnabled != 0 && gClients > 0 && gUnloading == 0;
                if (!live)
                {
                    pended->Deadline = 0;
                }
                InsertTailList(&gPended, &pended->Link);
                gPendedCount++;
                KeReleaseSpinLock(&gLock, irql);
                if (live)
                {
                    event->Held = 1;
                    Deliver(event);
                }
                ExFreePoolWithTag(event, COCYTUS_TAG);
                return;
            }
        }
        if (pended != NULL) ExFreePoolWithTag(pended, COCYTUS_TAG);
        if (cache != NULL) ExFreePoolWithTag(cache, COCYTUS_TAG);
    }

    event->Held = 0;
    Deliver(event);
    ExFreePoolWithTag(event, COCYTUS_TAG);
    Block(classifyOut);
}

static NTSTATUS NTAPI CocytusNotify(FWPS_CALLOUT_NOTIFY_TYPE notifyType, const GUID* filterKey, FWPS_FILTER3* filter)
{
    UNREFERENCED_PARAMETER(notifyType);
    UNREFERENCED_PARAMETER(filterKey);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

VOID CocytusTimerDpc(PKDPC Dpc, PVOID Context, PVOID Arg1, PVOID Arg2)
{
    LIST_ENTRY expired;
    PLIST_ENTRY e;
    LONGLONG now = Now();

    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Arg1);
    UNREFERENCED_PARAMETER(Arg2);

    InitializeListHead(&expired);
    KeAcquireSpinLockAtDpcLevel(&gLock);
    e = gPended.Flink;
    while (e != &gPended)
    {
        PLIST_ENTRY next = e->Flink;
        COCYTUS_PENDED* p = CONTAINING_RECORD(e, COCYTUS_PENDED, Link);
        if (p->Deadline <= now)
        {
            RemoveEntryList(e);
            InsertTailList(&expired, e);
            gPendedCount--;
        }
        e = next;
    }
    e = gCache.Flink;
    while (e != &gCache)
    {
        PLIST_ENTRY next = e->Flink;
        COCYTUS_CACHED* c = CONTAINING_RECORD(e, COCYTUS_CACHED, Link);
        if (c->Expires <= now)
        {
            RemoveEntryList(e);
            ExFreePoolWithTag(c, COCYTUS_TAG);
            gCacheCount--;
        }
        e = next;
    }
    KeReleaseSpinLockFromDpcLevel(&gLock);

    while (!IsListEmpty(&expired))
    {
        e = RemoveHeadList(&expired);
        CompletePended(CONTAINING_RECORD(e, COCYTUS_PENDED, Link), COCYTUS_VERDICT_BLOCK);
    }
}

static NTSTATUS HandleGetEvent(PIRP Irp, PIO_STACK_LOCATION Stack)
{
    KIRQL irql;
    COCYTUS_QUEUED* queued = NULL;

    if (Stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(COCYTUS_EVENT))
    {
        Irp->IoStatus.Status = STATUS_BUFFER_TOO_SMALL;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_BUFFER_TOO_SMALL;
    }

    KeAcquireSpinLock(&gLock, &irql);
    if (!IsListEmpty(&gEvents))
    {
        queued = CONTAINING_RECORD(RemoveHeadList(&gEvents), COCYTUS_QUEUED, Link);
        gEventCount--;
    }
    else
    {
        IoCsqInsertIrp(&gCsq, Irp, NULL);
    }
    KeReleaseSpinLock(&gLock, irql);

    if (queued == NULL)
    {
        return STATUS_PENDING;
    }
    {
        NTSTATUS status = CompleteWithEvent(Irp, &queued->Event);
        ExFreePoolWithTag(queued, COCYTUS_TAG);
        return status;
    }
}

static NTSTATUS HandleVerdict(PIRP Irp, PIO_STACK_LOCATION Stack)
{
    KIRQL irql;
    PLIST_ENTRY e;
    COCYTUS_PENDED* found = NULL;
    COCYTUS_VERDICT verdict;

    if (Stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(COCYTUS_VERDICT))
    {
        return STATUS_INVALID_PARAMETER;
    }
    RtlCopyMemory(&verdict, Irp->AssociatedIrp.SystemBuffer, sizeof(COCYTUS_VERDICT));
    if (verdict.Verdict != COCYTUS_VERDICT_PERMIT && verdict.Verdict != COCYTUS_VERDICT_BLOCK)
    {
        return STATUS_INVALID_PARAMETER;
    }

    KeAcquireSpinLock(&gLock, &irql);
    for (e = gPended.Flink; e != &gPended; e = e->Flink)
    {
        COCYTUS_PENDED* p = CONTAINING_RECORD(e, COCYTUS_PENDED, Link);
        if (p->Id == verdict.Id)
        {
            RemoveEntryList(e);
            gPendedCount--;
            found = p;
            break;
        }
    }
    KeReleaseSpinLock(&gLock, irql);

    if (found == NULL)
    {
        return STATUS_NOT_FOUND;
    }
    CompletePended(found, verdict.Verdict);
    return STATUS_SUCCESS;
}

static NTSTATUS HandleConfig(PIRP Irp, PIO_STACK_LOCATION Stack)
{
    COCYTUS_CONFIG config;
    LONG timeout;

    if (Stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(COCYTUS_CONFIG))
    {
        return STATUS_INVALID_PARAMETER;
    }
    RtlCopyMemory(&config, Irp->AssociatedIrp.SystemBuffer, sizeof(COCYTUS_CONFIG));
    timeout = (LONG)config.HoldTimeoutMs;
    if (timeout < COCYTUS_MIN_HOLD_MS) timeout = COCYTUS_MIN_HOLD_MS;
    if (timeout > COCYTUS_MAX_HOLD_MS) timeout = COCYTUS_MAX_HOLD_MS;
    InterlockedExchange(&gHoldTimeoutMs, timeout);
    InterlockedExchange(&gHoldEnabled, config.HoldEnabled != 0 ? 1 : 0);
    if (config.HoldEnabled == 0)
    {
        ReleaseAll(COCYTUS_VERDICT_BLOCK);
    }
    return STATUS_SUCCESS;
}

NTSTATUS CocytusControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    NTSTATUS status;
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    UNREFERENCED_PARAMETER(DeviceObject);

    switch (stack->Parameters.DeviceIoControl.IoControlCode)
    {
    case COCYTUS_IOCTL_GET_EVENT:
        return HandleGetEvent(Irp, stack);
    case COCYTUS_IOCTL_VERDICT:
        status = HandleVerdict(Irp, stack);
        break;
    case COCYTUS_IOCTL_CONFIG:
        status = HandleConfig(Irp, stack);
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

NTSTATUS CocytusCreate(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    InterlockedIncrement(&gClients);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS CocytusCleanup(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIRP pending;
    PFILE_OBJECT fileObject = IoGetCurrentIrpStackLocation(Irp)->FileObject;
    UNREFERENCED_PARAMETER(DeviceObject);

    while ((pending = IoCsqRemoveNextIrp(&gCsq, fileObject)) != NULL)
    {
        pending->IoStatus.Status = STATUS_CANCELLED;
        pending->IoStatus.Information = 0;
        IoCompleteRequest(pending, IO_NO_INCREMENT);
    }
    if (InterlockedDecrement(&gClients) == 0)
    {
        InterlockedExchange(&gHoldEnabled, 0);
        ReleaseAll(COCYTUS_VERDICT_BLOCK);
        FlushEvents();
    }
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS CocytusClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS RegisterCallout(const GUID* Key, UINT32* Id, BOOLEAN* Registered)
{
    NTSTATUS status;
    FWPS_CALLOUT3 callout;
    RtlZeroMemory(&callout, sizeof(callout));
    callout.calloutKey = *Key;
    callout.classifyFn = CocytusClassify;
    callout.notifyFn = CocytusNotify;
    callout.flowDeleteFn = NULL;
    status = FwpsCalloutRegister3(gDevice, &callout, Id);
    *Registered = NT_SUCCESS(status);
    return status;
}

static VOID UnregisterOne(UINT32 Id, BOOLEAN* Registered)
{
    LARGE_INTEGER wait;
    wait.QuadPart = -10LL * 1000 * 10;
    while (*Registered)
    {
        NTSTATUS status = FwpsCalloutUnregisterById0(Id);
        if (NT_SUCCESS(status) || status == STATUS_FWP_CALLOUT_NOT_FOUND)
        {
            *Registered = FALSE;
            break;
        }
        ReleaseAll(COCYTUS_VERDICT_BLOCK);
        KeDelayExecutionThread(KernelMode, FALSE, &wait);
    }
}

static VOID UnregisterCallouts(void)
{
    UnregisterOne(gCalloutV4, &gRegisteredV4);
    UnregisterOne(gCalloutV6, &gRegisteredV6);
}

VOID CocytusUnload(PDRIVER_OBJECT DriverObject)
{
    KIRQL irql;
    UNICODE_STRING link;
    UNREFERENCED_PARAMETER(DriverObject);

    KeAcquireSpinLock(&gLock, &irql);
    InterlockedExchange(&gUnloading, 1);
    InterlockedExchange(&gHoldEnabled, 0);
    KeReleaseSpinLock(&gLock, irql);

    ReleaseAll(COCYTUS_VERDICT_BLOCK);
    UnregisterCallouts();
    if (gTimerStarted)
    {
        KeCancelTimer(&gTimer);
        KeFlushQueuedDpcs();
        gTimerStarted = FALSE;
    }
    ReleaseAll(COCYTUS_VERDICT_BLOCK);
    FlushEvents();
    FlushCache();
    RtlInitUnicodeString(&link, COCYTUS_SYMLINK_NAME);
    IoDeleteSymbolicLink(&link);
    if (gDevice != NULL)
    {
        IoDeleteDevice(gDevice);
        gDevice = NULL;
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING name;
    UNICODE_STRING link;
    LARGE_INTEGER due;

    UNREFERENCED_PARAMETER(RegistryPath);

    KeInitializeSpinLock(&gLock);
    KeInitializeSpinLock(&gIrpLock);
    InitializeListHead(&gPended);
    InitializeListHead(&gCache);
    InitializeListHead(&gEvents);
    InitializeListHead(&gIrps);
    IoCsqInitialize(&gCsq, CsqInsert, CsqRemove, CsqPeekNext, CsqAcquire, CsqRelease, CsqCompleteCanceled);

    RtlInitUnicodeString(&name, COCYTUS_DEVICE_NAME);
    RtlInitUnicodeString(&link, COCYTUS_SYMLINK_NAME);

    status = IoCreateDeviceSecure(DriverObject, 0, &name, FILE_DEVICE_NETWORK, FILE_DEVICE_SECURE_OPEN, FALSE,
        &SDDL_DEVOBJ_SYS_ALL_ADM_ALL, &COCYTUS_DEVICE_CLASS, &gDevice);
    if (!NT_SUCCESS(status))
    {
        return status;
    }

    status = IoCreateSymbolicLink(&link, &name);
    if (!NT_SUCCESS(status))
    {
        IoDeleteDevice(gDevice);
        gDevice = NULL;
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = CocytusCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = CocytusClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = CocytusCleanup;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = CocytusControl;
    DriverObject->DriverUnload = CocytusUnload;

    KeInitializeTimerEx(&gTimer, NotificationTimer);
    KeInitializeDpc(&gDpc, CocytusTimerDpc, NULL);
    due.QuadPart = -(LONGLONG)COCYTUS_TIMER_PERIOD_MS * 10000;
    KeSetTimerEx(&gTimer, due, COCYTUS_TIMER_PERIOD_MS, &gDpc);
    gTimerStarted = TRUE;

    status = RegisterCallout(&COCYTUS_CALLOUT_CONNECT_V4, &gCalloutV4, &gRegisteredV4);
    if (NT_SUCCESS(status))
    {
        status = RegisterCallout(&COCYTUS_CALLOUT_CONNECT_V6, &gCalloutV6, &gRegisteredV6);
    }
    if (!NT_SUCCESS(status))
    {
        CocytusUnload(DriverObject);
        return status;
    }

    return STATUS_SUCCESS;
}
