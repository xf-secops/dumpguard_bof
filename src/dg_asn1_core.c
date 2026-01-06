//dg_asn1_core.c - ber/der asn.1 primitives
#include "dg_asn1_core.h"
#include "dg_api.h"

#ifdef BOF
#include "beacon.h"
#else
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#endif


//oid constants


//spnego oid: 1.3.6.1.5.5.2 (encoded)
const uint8_t DG_OID_SPNEGO[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02 };
const uint32_t DG_OID_SPNEGO_LEN = sizeof(DG_OID_SPNEGO);

//kerberos oid: 1.2.840.113554.1.2.2
const uint8_t DG_OID_KERBEROS[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02 };
const uint32_t DG_OID_KERBEROS_LEN = sizeof(DG_OID_KERBEROS);

//kerb u2u oid: 1.2.840.113554.1.2.2.3
const uint8_t DG_OID_KERBEROS_U2U[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02, 0x03 };
const uint32_t DG_OID_KERBEROS_U2U_LEN = sizeof(DG_OID_KERBEROS_U2U);

//ntlm oid: 1.3.6.1.4.1.311.2.2.10
const uint8_t DG_OID_NTLM[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A };
const uint32_t DG_OID_NTLM_LEN = sizeof(DG_OID_NTLM);

//ms kerb oid: 1.2.840.48018.1.2.2
const uint8_t DG_OID_MS_KERBEROS[] = { 0x2A, 0x86, 0x48, 0x82, 0xF7, 0x12, 0x01, 0x02, 0x02 };
const uint32_t DG_OID_MS_KERBEROS_LEN = sizeof(DG_OID_MS_KERBEROS);

//internal strlen
static uint32_t dg_strlen(const char* s) {
    if (!s) return 0;
    uint32_t n = 0;
    while (s[n]) n++;
    return n;
}


//ber/der reading funcs


BOOL DgDerReadLen(const uint8_t* buf, uint32_t cb, uint32_t* pOff, uint32_t* pLen) {
    if (!buf || !pOff || !pLen) return FALSE;
    uint32_t off = *pOff;
    if (off >= cb) return FALSE;

    uint8_t b = buf[off++];
    if ((b & 0x80) == 0) {
        //short form
        *pLen = b;
        *pOff = off;
        return (off + *pLen <= cb);
    }

    //long form
    uint32_t n = b & 0x7F;
    if (n == 0 || n > 4 || off + n > cb) return FALSE;

    uint32_t len = 0;
    for (uint32_t i = 0; i < n; i++) {
        len = (len << 8) | buf[off++];
    }

    *pLen = len;
    *pOff = off;
    return (off + len <= cb);
}

BOOL DgDerPeekTLV(const uint8_t* buf, uint32_t cb, uint32_t off,
                   uint8_t* pTag, uint32_t* pHdrLen, uint32_t* pValLen) {
    if (!buf || off >= cb) return FALSE;

    uint8_t tag = buf[off];
    uint32_t lenOff = off + 1;
    uint32_t valLen = 0;

    if (!DgDerReadLen(buf, cb, &lenOff, &valLen)) return FALSE;

    if (pTag) *pTag = tag;
    if (pHdrLen) *pHdrLen = lenOff - off;
    if (pValLen) *pValLen = valLen;

    return (lenOff + valLen <= cb);
}

BOOL DgDerSkipTLV(const uint8_t* buf, uint32_t cb, uint32_t* pOff) {
    uint8_t tag;
    uint32_t hdr, val;
    if (!DgDerPeekTLV(buf, cb, *pOff, &tag, &hdr, &val)) return FALSE;
    *pOff += hdr + val;
    return TRUE;
}

BOOL DgDerFindContextTag(const uint8_t* buf, uint32_t cb, uint32_t seqOff,
                          uint8_t ctxTag, uint32_t* pValueOff, uint32_t* pValueLen) {
    if (!buf || seqOff >= cb) return FALSE;

    //verify we're at a sequence
    uint8_t tag;
    uint32_t hdr, seqLen;
    if (!DgDerPeekTLV(buf, cb, seqOff, &tag, &hdr, &seqLen)) return FALSE;
    if (tag != ASN1_TAG_SEQUENCE) return FALSE;

    uint32_t cur = seqOff + hdr;
    uint32_t end = cur + seqLen;

    while (cur < end) {
        uint8_t t;
        uint32_t h, v;
        if (!DgDerPeekTLV(buf, cb, cur, &t, &h, &v)) return FALSE;

        if (t == ctxTag) {
            if (pValueOff) *pValueOff = cur + h;
            if (pValueLen) *pValueLen = v;
            return TRUE;
        }

        cur += h + v;
    }

    return FALSE;
}

BOOL DgDerReadInt32(const uint8_t* buf, uint32_t cb, uint32_t off, int32_t* pValue) {
    if (!buf || !pValue) return FALSE;

    uint8_t tag;
    uint32_t hdr, len;
    if (!DgDerPeekTLV(buf, cb, off, &tag, &hdr, &len)) return FALSE;
    if (tag != ASN1_TAG_INTEGER || len == 0 || len > 4) return FALSE;

    const uint8_t* p = buf + off + hdr;
    int32_t val = (p[0] & 0x80) ? -1 : 0;  //sign extend
    for (uint32_t i = 0; i < len; i++) {
        val = (val << 8) | p[i];
    }

    *pValue = val;
    return TRUE;
}

BOOL DgDerCopyTLV(const uint8_t* buf, uint32_t cb, uint32_t off, DG_BUFFER* out) {
    if (!buf || !out) return FALSE;

    uint8_t tag;
    uint32_t hdr, val;
    if (!DgDerPeekTLV(buf, cb, off, &tag, &hdr, &val)) return FALSE;

    return DgBufAssign(out, buf + off, hdr + val);
}


//ber/der writing funcs


BOOL DgDerEncodeInteger(DG_BUFFER* buf, int32_t value) {
    if (!buf) return FALSE;

    //determine bytes needed
    uint8_t bytes[5];
    int n = 0;

    if (value >= 0) {
        if (value < 0x80) {
            bytes[0] = (uint8_t)value;
            n = 1;
        } else if (value < 0x8000) {
            bytes[0] = (uint8_t)((value >> 8) & 0xFF);
            bytes[1] = (uint8_t)(value & 0xFF);
            n = 2;
            if (bytes[0] & 0x80) { memmove(bytes + 1, bytes, n); bytes[0] = 0; n++; }
        } else if (value < 0x800000) {
            bytes[0] = (uint8_t)((value >> 16) & 0xFF);
            bytes[1] = (uint8_t)((value >> 8) & 0xFF);
            bytes[2] = (uint8_t)(value & 0xFF);
            n = 3;
            if (bytes[0] & 0x80) { memmove(bytes + 1, bytes, n); bytes[0] = 0; n++; }
        } else {
            bytes[0] = (uint8_t)((value >> 24) & 0xFF);
            bytes[1] = (uint8_t)((value >> 16) & 0xFF);
            bytes[2] = (uint8_t)((value >> 8) & 0xFF);
            bytes[3] = (uint8_t)(value & 0xFF);
            n = 4;
            if (bytes[0] & 0x80) { memmove(bytes + 1, bytes, n); bytes[0] = 0; n++; }
        }
    } else {
        //negative value
        uint32_t uval = (uint32_t)value;
        bytes[0] = (uint8_t)((uval >> 24) & 0xFF);
        bytes[1] = (uint8_t)((uval >> 16) & 0xFF);
        bytes[2] = (uint8_t)((uval >> 8) & 0xFF);
        bytes[3] = (uint8_t)(uval & 0xFF);
        n = 4;
        //trim leading 0xff bytes
        while (n > 1 && bytes[4-n] == 0xFF && (bytes[5-n] & 0x80)) n--;
    }

    if (!DgBufAppendByte(buf, ASN1_TAG_INTEGER)) return FALSE;
    if (!DgBufAppendDerLen(buf, n)) return FALSE;
    return DgBufAppend(buf, bytes + (4 - n), n);
}

BOOL DgDerEncodeIntegerTagged(DG_BUFFER* buf, uint8_t tag, int32_t value) {
    DG_BUFFER tmp = {0};
    if (!DgBufInit(&tmp, 16)) return FALSE;

    BOOL ok = DgDerEncodeInteger(&tmp, value);
    if (ok) {
        ok = DgBufAppendByte(buf, tag) &&
             DgBufAppendDerLen(buf, tmp.length) &&
             DgBufAppend(buf, tmp.data, tmp.length);
    }

    DgBufFree(&tmp);
    return ok;
}

BOOL DgDerEncodeOctetString(DG_BUFFER* buf, const uint8_t* data, uint32_t len) {
    if (!buf) return FALSE;
    if (!DgBufAppendByte(buf, ASN1_TAG_OCTETSTRING)) return FALSE;
    if (!DgBufAppendDerLen(buf, len)) return FALSE;
    if (len > 0 && data) {
        if (!DgBufAppend(buf, data, len)) return FALSE;
    }
    return TRUE;
}

BOOL DgDerEncodeOctetStringTagged(DG_BUFFER* buf, uint8_t tag, const uint8_t* data, uint32_t len) {
    DG_BUFFER tmp = {0};
    if (!DgBufInit(&tmp, len + 8)) return FALSE;

    BOOL ok = DgDerEncodeOctetString(&tmp, data, len);
    if (ok) {
        ok = DgBufAppendByte(buf, tag) &&
             DgBufAppendDerLen(buf, tmp.length) &&
             DgBufAppend(buf, tmp.data, tmp.length);
    }

    DgBufFree(&tmp);
    return ok;
}

BOOL DgDerEncodeBitString(DG_BUFFER* buf, const uint8_t* data, uint32_t bitLen) {
    if (!buf) return FALSE;

    uint32_t byteLen = (bitLen + 7) / 8;
    uint8_t unusedBits = (byteLen * 8 - bitLen) % 8;

    if (!DgBufAppendByte(buf, ASN1_TAG_BITSTRING)) return FALSE;
    if (!DgBufAppendDerLen(buf, byteLen + 1)) return FALSE;
    if (!DgBufAppendByte(buf, unusedBits)) return FALSE;
    if (byteLen > 0 && data) {
        if (!DgBufAppend(buf, data, byteLen)) return FALSE;
    }
    return TRUE;
}

BOOL DgDerEncodeBitStringTagged(DG_BUFFER* buf, uint8_t tag, const uint8_t* data, uint32_t bitLen) {
    DG_BUFFER tmp = {0};
    if (!DgBufInit(&tmp, (bitLen + 7) / 8 + 8)) return FALSE;

    BOOL ok = DgDerEncodeBitString(&tmp, data, bitLen);
    if (ok) {
        ok = DgBufAppendByte(buf, tag) &&
             DgBufAppendDerLen(buf, tmp.length) &&
             DgBufAppend(buf, tmp.data, tmp.length);
    }

    DgBufFree(&tmp);
    return ok;
}

BOOL DgDerEncodeGeneralString(DG_BUFFER* buf, const char* str) {
    if (!buf) return FALSE;
    uint32_t len = str ? dg_strlen(str) : 0;

    if (!DgBufAppendByte(buf, ASN1_TAG_GENERALSTRING)) return FALSE;
    if (!DgBufAppendDerLen(buf, len)) return FALSE;
    if (len > 0) {
        if (!DgBufAppend(buf, (const uint8_t*)str, len)) return FALSE;
    }
    return TRUE;
}

BOOL DgDerEncodeGeneralStringTagged(DG_BUFFER* buf, uint8_t tag, const char* str) {
    DG_BUFFER tmp = {0};
    uint32_t len = str ? dg_strlen(str) : 0;
    if (!DgBufInit(&tmp, len + 8)) return FALSE;

    BOOL ok = DgDerEncodeGeneralString(&tmp, str);
    if (ok) {
        ok = DgBufAppendByte(buf, tag) &&
             DgBufAppendDerLen(buf, tmp.length) &&
             DgBufAppend(buf, tmp.data, tmp.length);
    }

    DgBufFree(&tmp);
    return ok;
}

BOOL DgDerEncodeGeneralizedTime(DG_BUFFER* buf, const SYSTEMTIME* st) {
    if (!buf || !st) return FALSE;

    //format: YYYYMMDDHHmmssZ
    char time[16];
#ifdef BOF
    //manual formatting for bof
    time[0] = '0' + (st->wYear / 1000) % 10;
    time[1] = '0' + (st->wYear / 100) % 10;
    time[2] = '0' + (st->wYear / 10) % 10;
    time[3] = '0' + st->wYear % 10;
    time[4] = '0' + (st->wMonth / 10) % 10;
    time[5] = '0' + st->wMonth % 10;
    time[6] = '0' + (st->wDay / 10) % 10;
    time[7] = '0' + st->wDay % 10;
    time[8] = '0' + (st->wHour / 10) % 10;
    time[9] = '0' + st->wHour % 10;
    time[10] = '0' + (st->wMinute / 10) % 10;
    time[11] = '0' + st->wMinute % 10;
    time[12] = '0' + (st->wSecond / 10) % 10;
    time[13] = '0' + st->wSecond % 10;
    time[14] = 'Z';
    time[15] = '\0';
#else
    sprintf(time, "%04d%02d%02d%02d%02d%02dZ",
            st->wYear, st->wMonth, st->wDay,
            st->wHour, st->wMinute, st->wSecond);
#endif

    if (!DgBufAppendByte(buf, ASN1_TAG_GENERALIZEDTIME)) return FALSE;
    if (!DgBufAppendDerLen(buf, 15)) return FALSE;
    return DgBufAppend(buf, (const uint8_t*)time, 15);
}

BOOL DgDerEncodeGeneralizedTimeTagged(DG_BUFFER* buf, uint8_t tag, const SYSTEMTIME* st) {
    DG_BUFFER tmp = {0};
    if (!DgBufInit(&tmp, 32)) return FALSE;

    BOOL ok = DgDerEncodeGeneralizedTime(&tmp, st);
    if (ok) {
        ok = DgBufAppendByte(buf, tag) &&
             DgBufAppendDerLen(buf, tmp.length) &&
             DgBufAppend(buf, tmp.data, tmp.length);
    }

    DgBufFree(&tmp);
    return ok;
}

BOOL DgDerEncodeBoolean(DG_BUFFER* buf, BOOL value) {
    if (!buf) return FALSE;
    if (!DgBufAppendByte(buf, ASN1_TAG_BOOLEAN)) return FALSE;
    if (!DgBufAppendByte(buf, 1)) return FALSE;
    return DgBufAppendByte(buf, value ? 0xFF : 0x00);
}

BOOL DgDerEncodeBooleanTagged(DG_BUFFER* buf, uint8_t tag, BOOL value) {
    DG_BUFFER tmp = {0};
    if (!DgBufInit(&tmp, 8)) return FALSE;

    BOOL ok = DgDerEncodeBoolean(&tmp, value);
    if (ok) {
        ok = DgBufAppendByte(buf, tag) &&
             DgBufAppendDerLen(buf, tmp.length) &&
             DgBufAppend(buf, tmp.data, tmp.length);
    }

    DgBufFree(&tmp);
    return ok;
}

BOOL DgDerEncodeOIDRaw(DG_BUFFER* buf, const uint8_t* oidBytes, uint32_t len) {
    if (!buf) return FALSE;
    if (!DgBufAppendByte(buf, ASN1_TAG_OID)) return FALSE;
    if (!DgBufAppendDerLen(buf, len)) return FALSE;
    if (len > 0 && oidBytes) {
        if (!DgBufAppend(buf, oidBytes, len)) return FALSE;
    }
    return TRUE;
}


//sequence building


uint32_t DgDerStartSequence(DG_BUFFER* buf) {
    if (!buf) return 0;
    //write tag and placeholder for length
    uint32_t startOff = buf->length;
    DgBufAppendByte(buf, ASN1_TAG_SEQUENCE);
    DgBufAppendByte(buf, 0x84);  // 4-byte length
    DgBufAppendByte(buf, 0);
    DgBufAppendByte(buf, 0);
    DgBufAppendByte(buf, 0);
    DgBufAppendByte(buf, 0);
    return startOff;
}

BOOL DgDerEndSequence(DG_BUFFER* buf, uint32_t startOff) {
    if (!buf || startOff + 6 > buf->length) return FALSE;

    uint32_t contentLen = buf->length - startOff - 6;  // -6 for tag + 4-byte len

    //check if we can use shorter length encoding
    if (contentLen < 0x80) {
        //shift content and use 1-byte length
        uint8_t* p = buf->data + startOff;
        memmove(p + 2, p + 6, contentLen);
        p[1] = (uint8_t)contentLen;
        buf->length = startOff + 2 + contentLen;
    } else if (contentLen < 0x100) {
        //use 2-byte length
        uint8_t* p = buf->data + startOff;
        memmove(p + 3, p + 6, contentLen);
        p[1] = 0x81;
        p[2] = (uint8_t)contentLen;
        buf->length = startOff + 3 + contentLen;
    } else if (contentLen < 0x10000) {
        //use 3-byte length
        uint8_t* p = buf->data + startOff;
        memmove(p + 4, p + 6, contentLen);
        p[1] = 0x82;
        p[2] = (uint8_t)((contentLen >> 8) & 0xFF);
        p[3] = (uint8_t)(contentLen & 0xFF);
        buf->length = startOff + 4 + contentLen;
    } else {
        //keep 4-byte length
        //patch the length
        uint8_t* p = buf->data + startOff + 2;
        p[0] = (uint8_t)((contentLen >> 24) & 0xFF);
        p[1] = (uint8_t)((contentLen >> 16) & 0xFF);
        p[2] = (uint8_t)((contentLen >> 8) & 0xFF);
        p[3] = (uint8_t)(contentLen & 0xFF);
    }

    return TRUE;
}

uint32_t DgDerStartContextTag(DG_BUFFER* buf, uint8_t n) {
    if (!buf) return 0;
    uint32_t startOff = buf->length;
    DgBufAppendByte(buf, ASN1_CONTEXT_TAG(n));
    DgBufAppendByte(buf, 0x84);  // 4-byte length placeholder
    DgBufAppendByte(buf, 0);
    DgBufAppendByte(buf, 0);
    DgBufAppendByte(buf, 0);
    DgBufAppendByte(buf, 0);
    return startOff;
}

BOOL DgDerEndContextTag(DG_BUFFER* buf, uint32_t startOff) {
    return DgDerEndSequence(buf, startOff);  //same logic
}

BOOL DgDerWrapExplicit(DG_BUFFER* buf, uint8_t tag, const uint8_t* content, uint32_t len) {
    if (!buf) return FALSE;
    if (!DgBufAppendByte(buf, tag)) return FALSE;
    if (!DgBufAppendDerLen(buf, len)) return FALSE;
    if (len > 0 && content) {
        if (!DgBufAppend(buf, content, len)) return FALSE;
    }
    return TRUE;
}


//gss token helpers


BOOL DgGssExtract60(const uint8_t* in, uint32_t inLen, DG_BUFFER* gss) {
    if (!in || !gss || inLen < 2) return FALSE;

    //direct 0x60 token
    if (in[0] == 0x60) {
        uint8_t tag;
        uint32_t hdr, val;
        if (DgDerPeekTLV(in, inLen, 0, &tag, &hdr, &val)) {
            return DgBufAssign(gss, in, hdr + val);
        }
    }

    //wrapped in sequence (tsrequest)
    if (in[0] == ASN1_TAG_SEQUENCE) {
        uint8_t tag;
        uint32_t hdr, seqLen;
        if (!DgDerPeekTLV(in, inLen, 0, &tag, &hdr, &seqLen)) return FALSE;

        uint32_t cur = hdr;
        uint32_t end = hdr + seqLen;

        while (cur < end) {
            uint8_t t;
            uint32_t h, v;
            if (!DgDerPeekTLV(in, inLen, cur, &t, &h, &v)) break;

            if (t == 0x60) {
                return DgBufAssign(gss, in + cur, h + v);
            }

            //check inside context tags
            if ((t & 0xE0) == 0xA0) {
                const uint8_t* inner = in + cur + h;
                uint32_t innerLen = v;
                if (innerLen > 0 && inner[0] == 0x60) {
                    uint8_t t2;
                    uint32_t h2, v2;
                    if (DgDerPeekTLV(inner, innerLen, 0, &t2, &h2, &v2)) {
                        return DgBufAssign(gss, inner, h2 + v2);
                    }
                }
            }

            cur += h + v;
        }
    }

    //linear scan for 0x60
    for (uint32_t i = 0; i + 2 < inLen; i++) {
        if (in[i] == 0x60) {
            uint8_t tag;
            uint32_t hdr, val;
            if (DgDerPeekTLV(in, inLen, i, &tag, &hdr, &val)) {
                return DgBufAssign(gss, in + i, hdr + val);
            }
        }
    }

    return FALSE;
}

BOOL DgGssSkipOid(const uint8_t* gss, uint32_t len,
                   const uint8_t** ppPayload, uint32_t* pPayloadLen) {
    if (!gss || len < 2 || gss[0] != 0x60) return FALSE;

    uint32_t off = 1;
    uint32_t totalLen;
    if (!DgDerReadLen(gss, len, &off, &totalLen)) return FALSE;

    //skip oid
    if (off >= len || gss[off] != ASN1_TAG_OID) return FALSE;
    uint32_t oidOff = off + 1;
    uint32_t oidLen;
    if (!DgDerReadLen(gss, len, &oidOff, &oidLen)) return FALSE;

    uint32_t payloadOff = oidOff + oidLen;
    if (payloadOff > len) return FALSE;

    if (ppPayload) *ppPayload = gss + payloadOff;
    if (pPayloadLen) *pPayloadLen = len - payloadOff;

    return TRUE;
}

BOOL DgGssWrap(DG_BUFFER* out, const uint8_t* oid, uint32_t oidLen,
                const uint8_t* payload, uint32_t payloadLen) {
    if (!out) return FALSE;

    //calc total length oid tlv + payload
    uint32_t oidTlvLen = 2 + oidLen;  // tag + len + oid
    uint32_t contentLen = oidTlvLen + payloadLen;

    if (!DgBufAppendByte(out, 0x60)) return FALSE;
    if (!DgBufAppendDerLen(out, contentLen)) return FALSE;
    if (!DgDerEncodeOIDRaw(out, oid, oidLen)) return FALSE;
    if (payloadLen > 0 && payload) {
        if (!DgBufAppend(out, payload, payloadLen)) return FALSE;
    }

    return TRUE;
}


//spnego helpers


BOOL DgSpnegoSliceInit(const uint8_t* gss, uint32_t len,
                        DG_BUFFER* mechListDer, DG_BUFFER* mechToken) {
    if (!gss || len < 2) return FALSE;

    //skip 0x60 header and oid
    const uint8_t* payload;
    uint32_t payloadLen;
    if (!DgGssSkipOid(gss, len, &payload, &payloadLen)) return FALSE;

    //should be at negtokeninit (a0)
    if (payloadLen < 2 || payload[0] != 0xA0) return FALSE;

    uint32_t off = 1;
    uint32_t a0Len;
    if (!DgDerReadLen(payload, payloadLen, &off, &a0Len)) return FALSE;

    //inside a0 should be sequence
    const uint8_t* seq = payload + off;
    uint32_t seqLen = a0Len;
    if (seqLen < 2 || seq[0] != ASN1_TAG_SEQUENCE) return FALSE;

    uint32_t seqOff = 1;
    uint32_t innerLen;
    if (!DgDerReadLen(seq, seqLen, &seqOff, &innerLen)) return FALSE;

    //parse sequence members
    uint32_t cur = seqOff;
    uint32_t end = seqOff + innerLen;

    while (cur < end) {
        uint8_t tag;
        uint32_t hdr, val;
        if (!DgDerPeekTLV(seq, seqLen, cur, &tag, &hdr, &val)) break;

        if (tag == 0xA0 && mechListDer) {
            // [0] mechTypeList
            DgBufAssign(mechListDer, seq + cur + hdr, val);
        } else if (tag == 0xA2 && mechToken) {
            // [2] mechToken - unwrap OCTET STRING
            const uint8_t* inner = seq + cur + hdr;
            if (val > 0 && inner[0] == ASN1_TAG_OCTETSTRING) {
                uint32_t osOff = 1;
                uint32_t osLen;
                if (DgDerReadLen(inner, val, &osOff, &osLen)) {
                    DgBufAssign(mechToken, inner + osOff, osLen);
                }
            }
        }

        cur += hdr + val;
    }

    return TRUE;
}

BOOL DgSpnegoBuildResp(DG_BUFFER* out,
                        SPNEGO_NEGSTATE negState,
                        const uint8_t* mechOid, uint32_t mechOidLen,
                        const uint8_t* responseToken, uint32_t responseTokenLen,
                        const uint8_t* mechListMIC, uint32_t mechListMICLen) {
    if (!out) return FALSE;

    DG_BUFFER inner = {0};
    if (!DgBufInit(&inner, 256)) return FALSE;

    // [0] negState ENUMERATED
    uint32_t ctx0 = DgDerStartContextTag(&inner, 0);
    DgBufAppendByte(&inner, ASN1_TAG_ENUMERATED);
    DgBufAppendByte(&inner, 1);
    DgBufAppendByte(&inner, (uint8_t)negState);
    DgDerEndContextTag(&inner, ctx0);

    // [1] supportedMech OID (optional)
    if (mechOid && mechOidLen > 0) {
        uint32_t ctx1 = DgDerStartContextTag(&inner, 1);
        DgDerEncodeOIDRaw(&inner, mechOid, mechOidLen);
        DgDerEndContextTag(&inner, ctx1);
    }

    // [2] responseToken OCTET STRING (optional)
    if (responseToken && responseTokenLen > 0) {
        uint32_t ctx2 = DgDerStartContextTag(&inner, 2);
        DgDerEncodeOctetString(&inner, responseToken, responseTokenLen);
        DgDerEndContextTag(&inner, ctx2);
    }

    // [3] mechListMIC OCTET STRING (optional)
    if (mechListMIC && mechListMICLen > 0) {
        uint32_t ctx3 = DgDerStartContextTag(&inner, 3);
        DgDerEncodeOctetString(&inner, mechListMIC, mechListMICLen);
        DgDerEndContextTag(&inner, ctx3);
    }

    //wrap in sequence
    DG_BUFFER seq = {0};
    if (!DgBufInit(&seq, inner.length + 8)) {
        DgBufFree(&inner);
        return FALSE;
    }

    uint32_t seqStart = DgDerStartSequence(&seq);
    DgBufAppend(&seq, inner.data, inner.length);
    DgDerEndSequence(&seq, seqStart);

    //wrap in [1] negtokenresp
    DgBufAppendByte(out, 0xA1);
    DgBufAppendDerLen(out, seq.length);
    DgBufAppend(out, seq.data, seq.length);

    DgBufFree(&inner);
    DgBufFree(&seq);
    return TRUE;
}

BOOL DgSpnegoBuildGssResp(DG_BUFFER* out,
                           SPNEGO_NEGSTATE negState,
                           const uint8_t* mechOid, uint32_t mechOidLen,
                           const uint8_t* responseToken, uint32_t responseTokenLen,
                           const uint8_t* mechListMIC, uint32_t mechListMICLen) {
    DG_BUFFER resp = {0};
    if (!DgBufInit(&resp, 256)) return FALSE;

    BOOL ok = DgSpnegoBuildResp(&resp, negState, mechOid, mechOidLen,
                                 responseToken, responseTokenLen,
                                 mechListMIC, mechListMICLen);
    if (!ok) {
        DgBufFree(&resp);
        return FALSE;
    }

    //wrap in gss with spnego oid
    ok = DgGssWrap(out, DG_OID_SPNEGO, DG_OID_SPNEGO_LEN, resp.data, resp.length);
    DgBufFree(&resp);
    return ok;
}
