//dg_buffer.c - dg_buffer implementation
#include "dg_buffer.h"

#ifdef BOF
#include "beacon.h"
#else
#include <stdlib.h>
#include <string.h>
#endif

//internal helpers
static void* dg_alloc(size_t size) {
#ifdef BOF
    return (void*)LocalAlloc(LPTR, size);
#else
    return calloc(1, size);
#endif
}

static void* dg_realloc(void* ptr, size_t size) {
#ifdef BOF
    if (!ptr) return (void*)LocalAlloc(LPTR, size);
    return (void*)LocalReAlloc((HLOCAL)ptr, size, LMEM_MOVEABLE | LMEM_ZEROINIT);
#else
    return realloc(ptr, size);
#endif
}

static void dg_free(void* ptr) {
    if (!ptr) return;
#ifdef BOF
    LocalFree((HLOCAL)ptr);
#else
    free(ptr);
#endif
}

static void dg_memcpy(void* dst, const void* src, size_t len) {
#ifdef BOF
    RtlMoveMemory(dst, src, len);
#else
    memcpy(dst, src, len);
#endif
}

static void dg_memset(void* dst, int c, size_t len) {
#ifdef BOF
    if (c == 0) {
        RtlZeroMemory(dst, len);
    } else {
        uint8_t* p = (uint8_t*)dst;
        for (size_t i = 0; i < len; i++) p[i] = (uint8_t)c;
    }
#else
    memset(dst, c, len);
#endif
}

static void dg_memmove(void* dst, const void* src, size_t len) {
#ifdef BOF
    RtlMoveMemory(dst, src, len);
#else
    memmove(dst, src, len);
#endif
}


//buffer managment implementation


BOOL DgBufInit(DG_BUFFER* buf, uint32_t capacity) {
    if (!buf) return FALSE;
    buf->data = NULL;
    buf->length = 0;
    buf->capacity = 0;
    if (capacity > 0) {
        buf->data = (uint8_t*)dg_alloc(capacity);
        if (!buf->data) return FALSE;
        buf->capacity = capacity;
    }
    return TRUE;
}

BOOL DgBufInitFrom(DG_BUFFER* buf, const uint8_t* data, uint32_t len) {
    if (!buf) return FALSE;
    buf->data = NULL;
    buf->length = 0;
    buf->capacity = 0;
    if (len > 0 && data) {
        buf->data = (uint8_t*)dg_alloc(len);
        if (!buf->data) return FALSE;
        dg_memcpy(buf->data, data, len);
        buf->length = len;
        buf->capacity = len;
    }
    return TRUE;
}

void DgBufFree(DG_BUFFER* buf) {
    if (!buf) return;
    if (buf->data) {
        dg_free(buf->data);
    }
    buf->data = NULL;
    buf->length = 0;
    buf->capacity = 0;
}

void DgBufClear(DG_BUFFER* buf) {
    if (!buf) return;
    buf->length = 0;
}

BOOL DgBufReserve(DG_BUFFER* buf, uint32_t needed) {
    if (!buf) return FALSE;
    if (needed <= buf->capacity) return TRUE;

    //grow by 1.5x or to needed
    uint32_t newCap = buf->capacity + (buf->capacity >> 1);
    if (newCap < needed) newCap = needed;
    if (newCap < 64) newCap = 64;

    uint8_t* newData = (uint8_t*)dg_realloc(buf->data, newCap);
    if (!newData) return FALSE;

    buf->data = newData;
    buf->capacity = newCap;
    return TRUE;
}

BOOL DgBufResize(DG_BUFFER* buf, uint32_t newLen) {
    if (!buf) return FALSE;
    if (!DgBufReserve(buf, newLen)) return FALSE;
    if (newLen > buf->length) {
        //zero new bytes
        dg_memset(buf->data + buf->length, 0, newLen - buf->length);
    }
    buf->length = newLen;
    return TRUE;
}

BOOL DgBufAppendByte(DG_BUFFER* buf, uint8_t b) {
    if (!buf) return FALSE;
    if (!DgBufReserve(buf, buf->length + 1)) return FALSE;
    buf->data[buf->length++] = b;
    return TRUE;
}

BOOL DgBufAppend(DG_BUFFER* buf, const uint8_t* data, uint32_t len) {
    if (!buf) return FALSE;
    if (len == 0) return TRUE;
    if (!data) return FALSE;
    if (!DgBufReserve(buf, buf->length + len)) return FALSE;
    dg_memcpy(buf->data + buf->length, data, len);
    buf->length += len;
    return TRUE;
}

BOOL DgBufAppendBuf(DG_BUFFER* buf, const DG_BUFFER* src) {
    if (!buf || !src) return FALSE;
    return DgBufAppend(buf, src->data, src->length);
}

BOOL DgBufInsert(DG_BUFFER* buf, uint32_t pos, const uint8_t* data, uint32_t len) {
    if (!buf) return FALSE;
    if (len == 0) return TRUE;
    if (!data) return FALSE;
    if (pos > buf->length) pos = buf->length;

    if (!DgBufReserve(buf, buf->length + len)) return FALSE;

    //shift existing data
    if (pos < buf->length) {
        dg_memmove(buf->data + pos + len, buf->data + pos, buf->length - pos);
    }

    dg_memcpy(buf->data + pos, data, len);
    buf->length += len;
    return TRUE;
}

BOOL DgBufPrepend(DG_BUFFER* buf, const uint8_t* data, uint32_t len) {
    return DgBufInsert(buf, 0, data, len);
}

BOOL DgBufCopy(DG_BUFFER* dst, const DG_BUFFER* src) {
    if (!dst) return FALSE;
    DgBufClear(dst);
    if (!src || src->length == 0) return TRUE;
    return DgBufAppend(dst, src->data, src->length);
}

BOOL DgBufAssign(DG_BUFFER* buf, const uint8_t* data, uint32_t len) {
    if (!buf) return FALSE;
    DgBufClear(buf);
    return DgBufAppend(buf, data, len);
}

uint8_t* DgBufAt(DG_BUFFER* buf, uint32_t offset) {
    if (!buf || offset >= buf->length) return NULL;
    return buf->data + offset;
}

const uint8_t* DgBufData(const DG_BUFFER* buf) {
    return buf ? buf->data : NULL;
}

uint32_t DgBufLen(const DG_BUFFER* buf) {
    return buf ? buf->length : 0;
}

BOOL DgBufEmpty(const DG_BUFFER* buf) {
    return !buf || buf->length == 0;
}


//endian helpers


BOOL DgBufAppendU16LE(DG_BUFFER* buf, uint16_t v) {
    uint8_t b[2] = { (uint8_t)(v & 0xFF), (uint8_t)((v >> 8) & 0xFF) };
    return DgBufAppend(buf, b, 2);
}

BOOL DgBufAppendU32LE(DG_BUFFER* buf, uint32_t v) {
    uint8_t b[4] = {
        (uint8_t)(v & 0xFF),
        (uint8_t)((v >> 8) & 0xFF),
        (uint8_t)((v >> 16) & 0xFF),
        (uint8_t)((v >> 24) & 0xFF)
    };
    return DgBufAppend(buf, b, 4);
}

BOOL DgBufAppendU16BE(DG_BUFFER* buf, uint16_t v) {
    uint8_t b[2] = { (uint8_t)((v >> 8) & 0xFF), (uint8_t)(v & 0xFF) };
    return DgBufAppend(buf, b, 2);
}

BOOL DgBufAppendU32BE(DG_BUFFER* buf, uint32_t v) {
    uint8_t b[4] = {
        (uint8_t)((v >> 24) & 0xFF),
        (uint8_t)((v >> 16) & 0xFF),
        (uint8_t)((v >> 8) & 0xFF),
        (uint8_t)(v & 0xFF)
    };
    return DgBufAppend(buf, b, 4);
}

BOOL DgBufAppendZeros(DG_BUFFER* buf, uint32_t count) {
    if (!buf || count == 0) return TRUE;
    if (!DgBufReserve(buf, buf->length + count)) return FALSE;
    dg_memset(buf->data + buf->length, 0, count);
    buf->length += count;
    return TRUE;
}


//der length encoding


uint32_t DgDerLenSize(uint32_t len) {
    if (len < 0x80) return 1;
    if (len < 0x100) return 2;
    if (len < 0x10000) return 3;
    if (len < 0x1000000) return 4;
    return 5;
}

BOOL DgBufAppendDerLen(DG_BUFFER* buf, uint32_t len) {
    if (!buf) return FALSE;

    if (len < 0x80) {
        return DgBufAppendByte(buf, (uint8_t)len);
    }
    else if (len < 0x100) {
        if (!DgBufAppendByte(buf, 0x81)) return FALSE;
        return DgBufAppendByte(buf, (uint8_t)len);
    }
    else if (len < 0x10000) {
        if (!DgBufAppendByte(buf, 0x82)) return FALSE;
        if (!DgBufAppendByte(buf, (uint8_t)((len >> 8) & 0xFF))) return FALSE;
        return DgBufAppendByte(buf, (uint8_t)(len & 0xFF));
    }
    else if (len < 0x1000000) {
        if (!DgBufAppendByte(buf, 0x83)) return FALSE;
        if (!DgBufAppendByte(buf, (uint8_t)((len >> 16) & 0xFF))) return FALSE;
        if (!DgBufAppendByte(buf, (uint8_t)((len >> 8) & 0xFF))) return FALSE;
        return DgBufAppendByte(buf, (uint8_t)(len & 0xFF));
    }
    else {
        if (!DgBufAppendByte(buf, 0x84)) return FALSE;
        if (!DgBufAppendByte(buf, (uint8_t)((len >> 24) & 0xFF))) return FALSE;
        if (!DgBufAppendByte(buf, (uint8_t)((len >> 16) & 0xFF))) return FALSE;
        if (!DgBufAppendByte(buf, (uint8_t)((len >> 8) & 0xFF))) return FALSE;
        return DgBufAppendByte(buf, (uint8_t)(len & 0xFF));
    }
}

BOOL DgBufAppendTLV(DG_BUFFER* buf, uint8_t tag, const uint8_t* value, uint32_t valueLen) {
    if (!buf) return FALSE;
    if (!DgBufAppendByte(buf, tag)) return FALSE;
    if (!DgBufAppendDerLen(buf, valueLen)) return FALSE;
    if (valueLen > 0 && value) {
        if (!DgBufAppend(buf, value, valueLen)) return FALSE;
    }
    return TRUE;
}
