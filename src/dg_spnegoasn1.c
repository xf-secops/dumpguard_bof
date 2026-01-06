//dg_spnegoasn1.c - spnego token encoding/decoding

#include "beacon.h"
#include "dg_spnegoasn1.h"
#include "dg_asn1_core.h"


//encoding helpers


//encode octet string
static BOOL spn_encode_octet_string(const ASN1octetstring_t* s, DG_BUFFER* out)
{
    DgBufClear(out);
    DgBufAppendByte(out, 0x04);  //octet string tag

    if (!s->value || s->length == 0) {
        DgBufAppendDerLen(out, 0);
        return TRUE;
    }

    DgBufAppendDerLen(out, s->length);
    DgBufAppend(out, s->value, s->length);
    return TRUE;
}

//encode enumerated
static BOOL encode_enum(int value, DG_BUFFER* out)
{
    DgBufClear(out);
    DgBufAppendByte(out, 0x0A);  //enumerated tag
    DgBufAppendByte(out, 0x01);  // length
    DgBufAppendByte(out, (uint8_t)(value & 0xFF));
    return TRUE;
}

//encode bit string
static BOOL encode_bitstring(const ASN1bitstring_t* bs, DG_BUFFER* out)
{
    DgBufClear(out);

    uint32_t bitLen = bs->length;
    if (!bs->value || bitLen == 0) {
        //empty bit string: 03 01 00
        DgBufAppendByte(out, 0x03);
        DgBufAppendByte(out, 0x01);
        DgBufAppendByte(out, 0x00);
        return TRUE;
    }

    uint32_t bytes = (bitLen + 7) / 8;
    uint32_t unused = bytes * 8 - bitLen;

    DgBufAppendByte(out, 0x03);           //bit string tag
    DgBufAppendDerLen(out, bytes + 1);    // +1 for "unused bits" byte
    DgBufAppendByte(out, (uint8_t)unused);
    DgBufAppend(out, bs->value, bytes);
    return TRUE;
}


//negtokeninit encoding


BOOL DgSpnegoEncodeNegTokenInit(const NegTokenInit* nt, DG_BUFFER* out)
{
    if (!nt || !out) return FALSE;

    DG_BUFFER content = {0};
    DG_BUFFER temp = {0};

    DgBufInit(&content, 4096);
    DgBufInit(&temp, 256);

    // [0] mechTypes - skipped

    // [1] reqFlags (BIT STRING) OPTIONAL
    if (nt->bit_mask & NegTokenInit_reqFlags_present) {
        encode_bitstring(&nt->reqFlags, &temp);
        DgBufAppendTLV(&content, 0xA1, temp.data, temp.length);
    }

    // [2] mechToken (OCTET STRING) OPTIONAL
    if (nt->bit_mask & NegTokenInit_mechToken_present) {
        spn_encode_octet_string(&nt->mechToken, &temp);
        DgBufAppendTLV(&content, 0xA2, temp.data, temp.length);
    }

    // [3] mechListMIC (OCTET STRING) OPTIONAL
    if (nt->bit_mask & NegTokenInit_mechListMIC_present) {
        spn_encode_octet_string(&nt->mechListMIC, &temp);
        DgBufAppendTLV(&content, 0xA3, temp.data, temp.length);
    }

    //build sequence
    DgBufClear(out);
    DgBufAppendByte(out, 0x30);
    DgBufAppendDerLen(out, content.length);
    DgBufAppend(out, content.data, content.length);

    DgBufFree(&content);
    DgBufFree(&temp);

    return TRUE;
}


//negtokeninit2 encoding


BOOL DgSpnegoEncodeNegTokenInit2(const NegTokenInit2* nt, DG_BUFFER* out)
{
    if (!nt || !out) return FALSE;

    DG_BUFFER content = {0};
    DG_BUFFER temp = {0};

    DgBufInit(&content, 4096);
    DgBufInit(&temp, 256);

    // [0] mechTypes - skipped

    // [1] reqFlags (BIT STRING) OPTIONAL
    if (nt->bit_mask & NegTokenInit2_reqFlags_present) {
        encode_bitstring(&nt->reqFlags, &temp);
        DgBufAppendTLV(&content, 0xA1, temp.data, temp.length);
    }

    // [2] mechToken (OCTET STRING) OPTIONAL
    if (nt->bit_mask & NegTokenInit2_mechToken_present) {
        spn_encode_octet_string(&nt->mechToken, &temp);
        DgBufAppendTLV(&content, 0xA2, temp.data, temp.length);
    }

    // [3] mechListMIC (OCTET STRING) OPTIONAL
    if (nt->bit_mask & NegTokenInit2_mechListMIC_present) {
        spn_encode_octet_string(&nt->mechListMIC, &temp);
        DgBufAppendTLV(&content, 0xA3, temp.data, temp.length);
    }

    // [4] negHints - ignored

    //build sequence
    DgBufClear(out);
    DgBufAppendByte(out, 0x30);
    DgBufAppendDerLen(out, content.length);
    DgBufAppend(out, content.data, content.length);

    DgBufFree(&content);
    DgBufFree(&temp);

    return TRUE;
}


//negtokentarg encoding


BOOL DgSpnegoEncodeNegTokenTarg(const NegTokenTarg* nt, DG_BUFFER* out)
{
    if (!nt || !out) return FALSE;

    DG_BUFFER content = {0};
    DG_BUFFER temp = {0};

    DgBufInit(&content, 4096);
    DgBufInit(&temp, 256);

    // [0] negResult (ENUMERATED) OPTIONAL
    if (nt->bit_mask & negResult_present) {
        encode_enum((int)nt->negResult, &temp);
        DgBufAppendTLV(&content, 0xA0, temp.data, temp.length);
    }

    // [1] supportedMech - skipped

    // [2] responseToken (OCTET STRING) OPTIONAL
    if (nt->bit_mask & responseToken_present) {
        spn_encode_octet_string(&nt->responseToken, &temp);
        DgBufAppendTLV(&content, 0xA2, temp.data, temp.length);
    }

    // [3] mechListMIC (OCTET STRING) OPTIONAL
    if (nt->bit_mask & NegTokenTarg_mechListMIC_present) {
        spn_encode_octet_string(&nt->mechListMIC, &temp);
        DgBufAppendTLV(&content, 0xA3, temp.data, temp.length);
    }

    //build sequence
    DgBufClear(out);
    DgBufAppendByte(out, 0x30);
    DgBufAppendDerLen(out, content.length);
    DgBufAppend(out, content.data, content.length);

    DgBufFree(&content);
    DgBufFree(&temp);

    return TRUE;
}


//negotiationtoken encoding (with choice wrapper)


BOOL DgSpnegoEncodeNegotiationToken(const NegotiationToken* tok, DG_BUFFER* out)
{
    if (!tok || !out) return FALSE;

    DG_BUFFER innerSeq = {0};
    DgBufInit(&innerSeq, 4096);

    BOOL ok = FALSE;
    uint8_t outerTag = 0xA0;

    switch (tok->choice) {
    case negTokenInit_chosen:
        ok = DgSpnegoEncodeNegTokenInit(&tok->u.negTokenInit, &innerSeq);
        outerTag = 0xA0;
        break;

    case negTokenTarg_chosen:
        ok = DgSpnegoEncodeNegTokenTarg(&tok->u.negTokenTarg, &innerSeq);
        outerTag = 0xA1;
        break;

    case negTokenInit2_chosen:
        ok = DgSpnegoEncodeNegTokenInit2(&tok->u.negTokenInit2, &innerSeq);
        outerTag = 0xA2;
        break;

    default:
        DgBufFree(&innerSeq);
        return FALSE;
    }

    if (!ok) {
        DgBufFree(&innerSeq);
        return FALSE;
    }

    //build choice wrapper
    DgBufClear(out);
    DgBufAppendByte(out, outerTag);
    DgBufAppendDerLen(out, innerSeq.length);
    DgBufAppend(out, innerSeq.data, innerSeq.length);

    DgBufFree(&innerSeq);
    return TRUE;
}


//spnego token decoding


BOOL DgSpnegoDecodeInitialNegToken(const uint8_t* data, uint32_t len, InitialNegToken** ppOut)
{
    if (!ppOut) return FALSE;
    *ppOut = NULL;

    if (!data || len == 0) return FALSE;

    InitialNegToken* t = (InitialNegToken*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(InitialNegToken));
    if (!t) return FALSE;

    //minimal treat as negtokeninit
    t->negToken.choice = negTokenInit_chosen;

    *ppOut = t;
    return TRUE;
}

//helper to read der length
static BOOL spn_der_read_len(const uint8_t* p, uint32_t rem, uint32_t* len, uint32_t* hdr)
{
    if (rem == 0) return FALSE;
    uint8_t b0 = p[0];

    if ((b0 & 0x80) == 0) {
        *len = b0;
        *hdr = 1;
        return TRUE;
    }

    uint32_t n = b0 & 0x7F;
    if (n == 0 || n > 4 || 1 + n > rem) return FALSE;

    *len = 0;
    *hdr = 1 + n;
    uint32_t i;
    for (i = 0; i < n; ++i) {
        *len = (*len << 8) | p[1 + i];
    }
    return TRUE;
}

//parse negtokentarg inner sequence
static BOOL spn_parse_negtokentarg(const uint8_t* data, uint32_t len, NegTokenTarg* targ)
{
    // data points to start of SEQUENCE (0x30)
    if (len < 2 || data[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!spn_der_read_len(data + 1, len - 1, &seqLen, &seqHdr)) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;
    if (end > len) return FALSE;

    while (off < end) {
        uint8_t tag = data[off++];
        uint32_t fldLen = 0, fldHdr = 0;
        if (!spn_der_read_len(data + off, end - off, &fldLen, &fldHdr)) break;

        uint32_t innerOff = off + fldHdr;
        if (innerOff + fldLen > end) break;

        switch (tag) {
        case 0xA0:  // [0] negResult ENUMERATED
            targ->bit_mask |= negResult_present;
            if (fldLen >= 3 && data[innerOff] == 0x0A) {
                targ->negResult = (NegResult)data[innerOff + 2];
            }
            break;

        case 0xA1:  // [1] supportedMech OID
            targ->bit_mask |= supportedMech_present;
            //skip oid parsing for now
            break;

        case 0xA2:  // [2] responseToken OCTET STRING
            targ->bit_mask |= responseToken_present;
            //inside [2] is octet string
            if (fldLen >= 2 && data[innerOff] == 0x04) {
                uint32_t osLen = 0, osHdr = 0;
                if (spn_der_read_len(data + innerOff + 1, fldLen - 1, &osLen, &osHdr)) {
                    targ->responseToken.length = osLen;
                    targ->responseToken.value = (uint8_t*)(data + innerOff + 1 + osHdr);
                }
            }
            break;

        case 0xA3:  // [3] mechListMIC OCTET STRING
            targ->bit_mask |= NegTokenTarg_mechListMIC_present;
            if (fldLen >= 2 && data[innerOff] == 0x04) {
                uint32_t osLen = 0, osHdr = 0;
                if (spn_der_read_len(data + innerOff + 1, fldLen - 1, &osLen, &osHdr)) {
                    targ->mechListMIC.length = osLen;
                    targ->mechListMIC.value = (uint8_t*)(data + innerOff + 1 + osHdr);
                }
            }
            break;
        }

        off = innerOff + fldLen;
    }

    return TRUE;
}

//parse negtokeninit inner sequence
static BOOL spn_parse_negtokeninit(const uint8_t* data, uint32_t len, NegTokenInit* init)
{
    // data points to start of SEQUENCE (0x30)
    if (len < 2 || data[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!spn_der_read_len(data + 1, len - 1, &seqLen, &seqHdr)) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;
    if (end > len) return FALSE;

    while (off < end) {
        uint8_t tag = data[off++];
        uint32_t fldLen = 0, fldHdr = 0;
        if (!spn_der_read_len(data + off, end - off, &fldLen, &fldHdr)) break;

        uint32_t innerOff = off + fldHdr;
        if (innerOff + fldLen > end) break;

        switch (tag) {
        case 0xA0:  // [0] mechTypes - skip for now
            break;

        case 0xA1:  // [1] reqFlags BIT STRING
            init->bit_mask |= NegTokenInit_reqFlags_present;
            break;

        case 0xA2:  // [2] mechToken OCTET STRING
            init->bit_mask |= NegTokenInit_mechToken_present;
            if (fldLen >= 2 && data[innerOff] == 0x04) {
                uint32_t osLen = 0, osHdr = 0;
                if (spn_der_read_len(data + innerOff + 1, fldLen - 1, &osLen, &osHdr)) {
                    init->mechToken.length = osLen;
                    init->mechToken.value = (uint8_t*)(data + innerOff + 1 + osHdr);
                }
            }
            break;

        case 0xA3:  // [3] mechListMIC OCTET STRING
            init->bit_mask |= NegTokenInit_mechListMIC_present;
            if (fldLen >= 2 && data[innerOff] == 0x04) {
                uint32_t osLen = 0, osHdr = 0;
                if (spn_der_read_len(data + innerOff + 1, fldLen - 1, &osLen, &osHdr)) {
                    init->mechListMIC.length = osLen;
                    init->mechListMIC.value = (uint8_t*)(data + innerOff + 1 + osHdr);
                }
            }
            break;
        }

        off = innerOff + fldLen;
    }

    return TRUE;
}

BOOL DgSpnegoDecodeNegotiationToken(const uint8_t* data, uint32_t len, NegotiationToken** ppOut)
{
    if (!ppOut) return FALSE;
    *ppOut = NULL;

    if (!data || len < 2) return FALSE;

    NegotiationToken* nt = (NegotiationToken*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(NegotiationToken));
    if (!nt) return FALSE;

    uint8_t tag = data[0];

    //read outer choice length
    uint32_t outerLen = 0, outerHdr = 0;
    if (!spn_der_read_len(data + 1, len - 1, &outerLen, &outerHdr)) {
        LocalFree(nt);
        return FALSE;
    }

    uint32_t innerOff = 1 + outerHdr;
    uint32_t innerLen = outerLen;
    if (innerOff + innerLen > len) {
        LocalFree(nt);
        return FALSE;
    }

    //choice outer tags:
    //   [0] NegTokenInit  => A0
    //   [1] NegTokenTarg  => A1
    //   [2] NegTokenInit2 => A2
    if (tag == 0xA0) {
        nt->choice = negTokenInit_chosen;
        spn_parse_negtokeninit(data + innerOff, innerLen, &nt->u.negTokenInit);
    }
    else if (tag == 0xA1) {
        nt->choice = negTokenTarg_chosen;
        spn_parse_negtokentarg(data + innerOff, innerLen, &nt->u.negTokenTarg);
    }
    else if (tag == 0xA2) {
        nt->choice = negTokenInit2_chosen;
        //negtokeninit2 uses same structure as negtokeninit
        spn_parse_negtokeninit(data + innerOff, innerLen, (NegTokenInit*)&nt->u.negTokenInit2);
    }
    else {
        nt->choice = negTokenInit_chosen;  //tolerant fallback
    }

    *ppOut = nt;
    return TRUE;
}


//memory management


void DgSpnegoFreeInitialNegToken(InitialNegToken* t)
{
    if (!t) return;
    LocalFree(t);
}

void DgSpnegoFreeNegotiationToken(NegotiationToken* t)
{
    if (!t) return;
    LocalFree(t);
}


//generic api


BOOL DgSpnegoEncodeData(void* pDataStruct, uint32_t dwPdu, DG_BUFFER* out)
{
    if (!pDataStruct || !out) return FALSE;

    if (dwPdu == SPNEGO_PDU_NegotiationToken) {
        return DgSpnegoEncodeNegotiationToken((NegotiationToken*)pDataStruct, out);
    }

    return FALSE;
}

BOOL DgSpnegoDecodeData(const uint8_t* data, uint32_t len, uint32_t dwPdu, void** ppOut)
{
    if (!ppOut || !data || len == 0) return FALSE;
    *ppOut = NULL;

    if (dwPdu == SPNEGO_PDU_InitialNegToken) {
        return DgSpnegoDecodeInitialNegToken(data, len, (InitialNegToken**)ppOut);
    }

    if (dwPdu == SPNEGO_PDU_NegotiationToken) {
        return DgSpnegoDecodeNegotiationToken(data, len, (NegotiationToken**)ppOut);
    }

    return FALSE;
}

void DgSpnegoFreeDecoded(void* pDataStruct, uint32_t dwPdu)
{
    if (!pDataStruct) return;

    if (dwPdu == SPNEGO_PDU_InitialNegToken) {
        DgSpnegoFreeInitialNegToken((InitialNegToken*)pDataStruct);
    } else if (dwPdu == SPNEGO_PDU_NegotiationToken) {
        DgSpnegoFreeNegotiationToken((NegotiationToken*)pDataStruct);
    } else {
        LocalFree(pDataStruct);
    }
}
