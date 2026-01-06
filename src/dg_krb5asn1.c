//dg_krb5asn1.c - kerberos asn.1 encoding/decoding


#include "beacon.h"
#include "dg_krb5asn1.h"
#include "dg_asn1_core.h"

#ifdef BOF
#define KRB_SNPRINTF _snprintf
#define KRB_SSCANF   sscanf
#else
#include <stdio.h>
#define KRB_SNPRINTF snprintf
#define KRB_SSCANF   sscanf
#endif


//primitive encoders


static BOOL krb_encode_integer_32(int32_t value, DG_BUFFER* out)
{
    DgBufClear(out);
    uint8_t buf[5];
    int len = 0;
    int32_t v = value;
    BOOL negative = (v < 0);

    do {
        buf[4 - len] = (uint8_t)(v & 0xFF);
        v >>= 8;
        ++len;
    } while (v != 0 && v != -1 && len < 4);

    uint8_t first = buf[5 - len];
    if ((!negative && (first & 0x80)) ||
        (negative && !(first & 0x80))) {
        buf[4 - len] = negative ? 0xFF : 0x00;
        ++len;
    }

    DgBufAppendByte(out, 0x02);  //integer tag
    DgBufAppendDerLen(out, len);
    DgBufAppend(out, &buf[5 - len], len);
    return TRUE;
}

static BOOL encode_boolean(BOOL value, DG_BUFFER* out)
{
    DgBufClear(out);
    DgBufAppendByte(out, 0x01);  //boolean tag
    DgBufAppendByte(out, 0x01);  //length 1
    DgBufAppendByte(out, value ? 0xFF : 0x00);
    return TRUE;
}

static BOOL krb_encode_octet_string(const ASN1octetstring_t* s, DG_BUFFER* out)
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

static BOOL encode_general_string(const char* s, DG_BUFFER* out)
{
    DgBufClear(out);
    uint32_t len = s ? (uint32_t)strlen(s) : 0;
    DgBufAppendByte(out, 0x1B);  //generalstring tag
    DgBufAppendDerLen(out, len);
    if (len)
        DgBufAppend(out, (const uint8_t*)s, len);
    return TRUE;
}

static BOOL encode_generalized_time(const ASN1generalizedtime_t* t, DG_BUFFER* out)
{
    DgBufClear(out);
    char buf[32];
    int len = KRB_SNPRINTF(buf, sizeof(buf), "%04u%02u%02u%02u%02u%02uZ",
                           t->year, t->month, t->day, t->hour, t->minute, t->second);
    DgBufAppendByte(out, 0x18);  //generalizedtime tag
    DgBufAppendDerLen(out, len);
    DgBufAppend(out, (uint8_t*)buf, len);
    return TRUE;
}

static BOOL encode_bit_string_32(uint32_t bits, DG_BUFFER* out)
{
    DgBufClear(out);
    DgBufAppendByte(out, 0x03);  //bit string tag
    DgBufAppendByte(out, 0x05);  //length: 1 (unused bits) + 4 (data)
    DgBufAppendByte(out, 0x00);  //0 unused bits
    DgBufAppendByte(out, (bits >> 24) & 0xFF);
    DgBufAppendByte(out, (bits >> 16) & 0xFF);
    DgBufAppendByte(out, (bits >> 8) & 0xFF);
    DgBufAppendByte(out, bits & 0xFF);
    return TRUE;
}

//context-tag wrapper [n] explicit
static void wrap_context_tag(uint8_t tagNum, const DG_BUFFER* inner, DG_BUFFER* out)
{
    DgBufClear(out);
    DgBufAppendByte(out, 0xA0 | tagNum);
    DgBufAppendDerLen(out, inner->length);
    DgBufAppend(out, inner->data, inner->length);
}


//kerberos structure encoders


BOOL DgKrbEncodePrincipalName(const KERB_PRINCIPAL_NAME* pn, DG_BUFFER* out)
{
    DG_BUFFER content = {0};
    DG_BUFFER temp = {0};
    DG_BUFFER wrapped = {0};

    DgBufInit(&content, 256);
    DgBufInit(&temp, 128);
    DgBufInit(&wrapped, 128);

    //[0] name-type INTEGER
    krb_encode_integer_32(pn->name_type, &temp);
    wrap_context_tag(0, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[1] name-string SEQUENCE OF GeneralString
    {
        DG_BUFFER seqOf = {0};
        DgBufInit(&seqOf, 256);

        PKERB_PRINCIPAL_NAME_name_string ns;
        for (ns = pn->name_string; ns; ns = ns->next) {
            encode_general_string(ns->value, &temp);
            DgBufAppend(&seqOf, temp.data, temp.length);
        }

        //wrap in sequence
        DG_BUFFER seqWrapper = {0};
        DgBufInit(&seqWrapper, 256);
        DgBufAppendByte(&seqWrapper, 0x30);
        DgBufAppendDerLen(&seqWrapper, seqOf.length);
        DgBufAppend(&seqWrapper, seqOf.data, seqOf.length);

        wrap_context_tag(1, &seqWrapper, &wrapped);
        DgBufAppend(&content, wrapped.data, wrapped.length);

        DgBufFree(&seqOf);
        DgBufFree(&seqWrapper);
    }

    //build final sequence
    DgBufClear(out);
    DgBufAppendByte(out, 0x30);
    DgBufAppendDerLen(out, content.length);
    DgBufAppend(out, content.data, content.length);

    DgBufFree(&content);
    DgBufFree(&temp);
    DgBufFree(&wrapped);

    return TRUE;
}

BOOL DgKrbEncodeEncryptedData(const KERB_ENCRYPTED_DATA* ed, DG_BUFFER* out)
{
    DG_BUFFER content = {0};
    DG_BUFFER temp = {0};
    DG_BUFFER wrapped = {0};

    DgBufInit(&content, 1024);
    DgBufInit(&temp, 512);
    DgBufInit(&wrapped, 512);

    //[0] etype INTEGER
    krb_encode_integer_32(ed->encryption_type, &temp);
    wrap_context_tag(0, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[1] kvno INTEGER OPTIONAL
    if (ed->bit_mask & version_present) {
        krb_encode_integer_32(ed->version, &temp);
        wrap_context_tag(1, &temp, &wrapped);
        DgBufAppend(&content, wrapped.data, wrapped.length);
    }

    //[2] cipher OCTET STRING
    krb_encode_octet_string(&ed->cipher_text, &temp);
    wrap_context_tag(2, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //build sequence
    DgBufClear(out);
    DgBufAppendByte(out, 0x30);
    DgBufAppendDerLen(out, content.length);
    DgBufAppend(out, content.data, content.length);

    DgBufFree(&content);
    DgBufFree(&temp);
    DgBufFree(&wrapped);

    return TRUE;
}

BOOL DgKrbEncodeTicket(const KERB_TICKET* tkt, DG_BUFFER* out)
{
    DG_BUFFER content = {0};
    DG_BUFFER temp = {0};
    DG_BUFFER wrapped = {0};

    DgBufInit(&content, 4096);
    DgBufInit(&temp, 2048);
    DgBufInit(&wrapped, 2048);

    //[0] tkt-vno INTEGER (5)
    krb_encode_integer_32(tkt->ticket_version, &temp);
    wrap_context_tag(0, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[1] realm GeneralString
    encode_general_string(tkt->realm, &temp);
    wrap_context_tag(1, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[2] sname PrincipalName
    DgKrbEncodePrincipalName(&tkt->server_name, &temp);
    wrap_context_tag(2, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[3] enc-part EncryptedData
    DgKrbEncodeEncryptedData(&tkt->encrypted_part, &temp);
    wrap_context_tag(3, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //wrap in sequence
    DG_BUFFER seq = {0};
    DgBufInit(&seq, 4096);
    DgBufAppendByte(&seq, 0x30);
    DgBufAppendDerLen(&seq, content.length);
    DgBufAppend(&seq, content.data, content.length);

    //wrap in application 1
    DgBufClear(out);
    DgBufAppendByte(out, 0x61);  //application 1 constructed
    DgBufAppendDerLen(out, seq.length);
    DgBufAppend(out, seq.data, seq.length);

    DgBufFree(&content);
    DgBufFree(&temp);
    DgBufFree(&wrapped);
    DgBufFree(&seq);

    return TRUE;
}

BOOL DgKrbEncodePaData(const KERB_PA_DATA* pa, DG_BUFFER* out)
{
    DG_BUFFER content = {0};
    DG_BUFFER temp = {0};
    DG_BUFFER wrapped = {0};

    DgBufInit(&content, 512);
    DgBufInit(&temp, 256);
    DgBufInit(&wrapped, 256);

    //[1] padata-type INTEGER
    krb_encode_integer_32(pa->preauth_data_type, &temp);
    wrap_context_tag(1, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[2] padata-value OCTET STRING
    krb_encode_octet_string(&pa->preauth_data, &temp);
    wrap_context_tag(2, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //build sequence
    DgBufClear(out);
    DgBufAppendByte(out, 0x30);
    DgBufAppendDerLen(out, content.length);
    DgBufAppend(out, content.data, content.length);

    DgBufFree(&content);
    DgBufFree(&temp);
    DgBufFree(&wrapped);

    return TRUE;
}

BOOL DgKrbEncodeEncryptionKey(const KERB_ENCRYPTION_KEY_ASN1* key, DG_BUFFER* out)
{
    DG_BUFFER content = {0};
    DG_BUFFER temp = {0};
    DG_BUFFER wrapped = {0};

    DgBufInit(&content, 128);
    DgBufInit(&temp, 64);
    DgBufInit(&wrapped, 64);

    //[0] keytype INTEGER
    krb_encode_integer_32(key->keytype, &temp);
    wrap_context_tag(0, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[1] keyvalue OCTET STRING
    krb_encode_octet_string(&key->keyvalue, &temp);
    wrap_context_tag(1, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //build sequence
    DgBufClear(out);
    DgBufAppendByte(out, 0x30);
    DgBufAppendDerLen(out, content.length);
    DgBufAppend(out, content.data, content.length);

    DgBufFree(&content);
    DgBufFree(&temp);
    DgBufFree(&wrapped);

    return TRUE;
}


//pdu encoders


BOOL DgKrbEncodePaPacRequest(const KERB_PA_PAC_REQUEST* req, DG_BUFFER* out)
{
    DG_BUFFER content = {0};
    DG_BUFFER temp = {0};
    DG_BUFFER wrapped = {0};

    DgBufInit(&content, 32);
    DgBufInit(&temp, 16);
    DgBufInit(&wrapped, 16);

    //[0] include-pac BOOLEAN
    encode_boolean(req->include_pac != 0, &temp);
    wrap_context_tag(0, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //build sequence
    DgBufClear(out);
    DgBufAppendByte(out, 0x30);
    DgBufAppendDerLen(out, content.length);
    DgBufAppend(out, content.data, content.length);

    DgBufFree(&content);
    DgBufFree(&temp);
    DgBufFree(&wrapped);

    return TRUE;
}

BOOL DgKrbEncodeEncryptedTimestamp(const KERB_ENCRYPTED_TIMESTAMP* ts, DG_BUFFER* out)
{
    DG_BUFFER content = {0};
    DG_BUFFER temp = {0};
    DG_BUFFER wrapped = {0};

    DgBufInit(&content, 64);
    DgBufInit(&temp, 32);
    DgBufInit(&wrapped, 32);

    //[0] patimestamp KerberosTime
    encode_generalized_time(&ts->timestamp, &temp);
    wrap_context_tag(0, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[1] pausec Microseconds OPTIONAL
    if (ts->bit_mask & KERB_ENCRYPTED_TIMESTAMP_usec_present) {
        krb_encode_integer_32(ts->usec, &temp);
        wrap_context_tag(1, &temp, &wrapped);
        DgBufAppend(&content, wrapped.data, wrapped.length);
    }

    //build sequence
    DgBufClear(out);
    DgBufAppendByte(out, 0x30);
    DgBufAppendDerLen(out, content.length);
    DgBufAppend(out, content.data, content.length);

    DgBufFree(&content);
    DgBufFree(&temp);
    DgBufFree(&wrapped);

    return TRUE;
}

static BOOL encode_kdc_req_body(const KERB_KDC_REQUEST_BODY* body, DG_BUFFER* out)
{
    DG_BUFFER content = {0};
    DG_BUFFER temp = {0};
    DG_BUFFER wrapped = {0};

    DgBufInit(&content, 1024);
    DgBufInit(&temp, 512);
    DgBufInit(&wrapped, 512);

    //[0] kdc-options KDCOptions (BIT STRING)
    {
        uint32_t opts = 0;
        if (body->kdc_options.length >= 4) {
            opts = ((uint32_t)body->kdc_options.value[0] << 24) |
                   ((uint32_t)body->kdc_options.value[1] << 16) |
                   ((uint32_t)body->kdc_options.value[2] << 8) |
                   ((uint32_t)body->kdc_options.value[3]);
        }
        encode_bit_string_32(opts, &temp);
        wrap_context_tag(0, &temp, &wrapped);
        DgBufAppend(&content, wrapped.data, wrapped.length);
    }

    //[1] cname PrincipalName OPTIONAL
    if (body->bit_mask & KERB_KDC_REQUEST_BODY_client_name_present) {
        DgKrbEncodePrincipalName(&body->client_name, &temp);
        wrap_context_tag(1, &temp, &wrapped);
        DgBufAppend(&content, wrapped.data, wrapped.length);
    }

    //[2] realm GeneralString
    encode_general_string(body->realm, &temp);
    wrap_context_tag(2, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[3] sname PrincipalName OPTIONAL
    if (body->bit_mask & KERB_KDC_REQUEST_BODY_server_name_present) {
        DgKrbEncodePrincipalName(&body->server_name, &temp);
        wrap_context_tag(3, &temp, &wrapped);
        DgBufAppend(&content, wrapped.data, wrapped.length);
    }

    //[4] from KerberosTime OPTIONAL
    if (body->bit_mask & KERB_KDC_REQUEST_BODY_starttime_present) {
        encode_generalized_time(&body->starttime, &temp);
        wrap_context_tag(4, &temp, &wrapped);
        DgBufAppend(&content, wrapped.data, wrapped.length);
    }

    //[5] till KerberosTime
    encode_generalized_time(&body->endtime, &temp);
    wrap_context_tag(5, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[6] rtime KerberosTime OPTIONAL
    if (body->bit_mask & KERB_KDC_REQUEST_BODY_renew_until_present) {
        encode_generalized_time(&body->renew_until, &temp);
        wrap_context_tag(6, &temp, &wrapped);
        DgBufAppend(&content, wrapped.data, wrapped.length);
    }

    //[7] nonce UInt32
    krb_encode_integer_32(body->nonce, &temp);
    wrap_context_tag(7, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[8] etype SEQUENCE OF Int32
    {
        DG_BUFFER seqOf = {0};
        DgBufInit(&seqOf, 64);

        PKERB_KDC_REQUEST_BODY_encryption_type et;
        for (et = body->encryption_type; et; et = et->next) {
            krb_encode_integer_32(et->value, &temp);
            DgBufAppend(&seqOf, temp.data, temp.length);
        }

        DG_BUFFER seqWrapper = {0};
        DgBufInit(&seqWrapper, 64);
        DgBufAppendByte(&seqWrapper, 0x30);
        DgBufAppendDerLen(&seqWrapper, seqOf.length);
        DgBufAppend(&seqWrapper, seqOf.data, seqOf.length);

        wrap_context_tag(8, &seqWrapper, &wrapped);
        DgBufAppend(&content, wrapped.data, wrapped.length);

        DgBufFree(&seqOf);
        DgBufFree(&seqWrapper);
    }

    //build sequence
    DgBufClear(out);
    DgBufAppendByte(out, 0x30);
    DgBufAppendDerLen(out, content.length);
    DgBufAppend(out, content.data, content.length);

    DgBufFree(&content);
    DgBufFree(&temp);
    DgBufFree(&wrapped);

    return TRUE;
}

BOOL DgKrbEncodeAsRequest(const KERB_KDC_REQUEST* req, DG_BUFFER* out)
{
    DG_BUFFER content = {0};
    DG_BUFFER temp = {0};
    DG_BUFFER wrapped = {0};

    DgBufInit(&content, 4096);
    DgBufInit(&temp, 2048);
    DgBufInit(&wrapped, 2048);

    //[1] pvno INTEGER (5)
    krb_encode_integer_32(req->version, &temp);
    wrap_context_tag(1, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[2] msg-type INTEGER (10 for AS-REQ)
    krb_encode_integer_32(req->message_type, &temp);
    wrap_context_tag(2, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[3] padata SEQUENCE OF PA-DATA OPTIONAL
    if (req->bit_mask & KERB_KDC_REQUEST_preauth_data_present) {
        DG_BUFFER seqOf = {0};
        DgBufInit(&seqOf, 1024);

        PKERB_KDC_REQUEST_preauth_data pa;
        for (pa = req->preauth_data; pa; pa = pa->next) {
            DgKrbEncodePaData(&pa->value, &temp);
            DgBufAppend(&seqOf, temp.data, temp.length);
        }

        DG_BUFFER seqWrapper = {0};
        DgBufInit(&seqWrapper, 1024);
        DgBufAppendByte(&seqWrapper, 0x30);
        DgBufAppendDerLen(&seqWrapper, seqOf.length);
        DgBufAppend(&seqWrapper, seqOf.data, seqOf.length);

        wrap_context_tag(3, &seqWrapper, &wrapped);
        DgBufAppend(&content, wrapped.data, wrapped.length);

        DgBufFree(&seqOf);
        DgBufFree(&seqWrapper);
    }

    //[4] req-body KDC-REQ-BODY
    encode_kdc_req_body(&req->request_body, &temp);
    wrap_context_tag(4, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //wrap in sequence
    DG_BUFFER seq = {0};
    DgBufInit(&seq, 4096);
    DgBufAppendByte(&seq, 0x30);
    DgBufAppendDerLen(&seq, content.length);
    DgBufAppend(&seq, content.data, content.length);

    //wrap in application 10
    DgBufClear(out);
    DgBufAppendByte(out, 0x6A);  //application 10 constructed
    DgBufAppendDerLen(out, seq.length);
    DgBufAppend(out, seq.data, seq.length);

    DgBufFree(&content);
    DgBufFree(&temp);
    DgBufFree(&wrapped);
    DgBufFree(&seq);

    return TRUE;
}

BOOL DgKrbEncodeTgtReply(const KERB_TGT_REPLY* rep, DG_BUFFER* out)
{
    DG_BUFFER content = {0};
    DG_BUFFER temp = {0};
    DG_BUFFER wrapped = {0};

    DgBufInit(&content, 4096);
    DgBufInit(&temp, 2048);
    DgBufInit(&wrapped, 2048);

    //[0] pvno INTEGER (5)
    krb_encode_integer_32(rep->version, &temp);
    wrap_context_tag(0, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[1] msg-type INTEGER (17)
    krb_encode_integer_32(rep->message_type, &temp);
    wrap_context_tag(1, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[2] ticket Ticket
    DgKrbEncodeTicket(&rep->ticket, &temp);
    wrap_context_tag(2, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //build sequence
    DgBufClear(out);
    DgBufAppendByte(out, 0x30);
    DgBufAppendDerLen(out, content.length);
    DgBufAppend(out, content.data, content.length);

    DgBufFree(&content);
    DgBufFree(&temp);
    DgBufFree(&wrapped);

    return TRUE;
}

BOOL DgKrbEncodeEncryptedApReply(const KERB_ENCRYPTED_AP_REPLY* rep, DG_BUFFER* out)
{
    DG_BUFFER content = {0};
    DG_BUFFER temp = {0};
    DG_BUFFER wrapped = {0};

    DgBufInit(&content, 256);
    DgBufInit(&temp, 128);
    DgBufInit(&wrapped, 128);

    //[0] ctime KerberosTime
    encode_generalized_time(&rep->client_time, &temp);
    wrap_context_tag(0, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[1] cusec Microseconds (INTEGER)
    krb_encode_integer_32(rep->client_usec, &temp);
    wrap_context_tag(1, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[2] subkey EncryptionKey OPTIONAL
    if (rep->bit_mask & KERB_ENCRYPTED_AP_REPLY_subkey_present) {
        DgKrbEncodeEncryptionKey(&rep->subkey, &temp);
        wrap_context_tag(2, &temp, &wrapped);
        DgBufAppend(&content, wrapped.data, wrapped.length);
    }

    //[3] seq-number UInt32 OPTIONAL
    if (rep->bit_mask & KERB_ENCRYPTED_AP_REPLY_sequence_number_present) {
        krb_encode_integer_32((int32_t)rep->sequence_number, &temp);
        wrap_context_tag(3, &temp, &wrapped);
        DgBufAppend(&content, wrapped.data, wrapped.length);
    }

    //wrap in sequence
    DG_BUFFER seq = {0};
    DgBufInit(&seq, 256);
    DgBufAppendByte(&seq, 0x30);
    DgBufAppendDerLen(&seq, content.length);
    DgBufAppend(&seq, content.data, content.length);

    //wrap in application 27
    DgBufClear(out);
    DgBufAppendByte(out, 0x7B);  //application 27 constructed
    DgBufAppendDerLen(out, seq.length);
    DgBufAppend(out, seq.data, seq.length);

    DgBufFree(&content);
    DgBufFree(&temp);
    DgBufFree(&wrapped);
    DgBufFree(&seq);

    return TRUE;
}

BOOL DgKrbEncodeApReply(const KERB_AP_REPLY* rep, DG_BUFFER* out)
{
    DG_BUFFER content = {0};
    DG_BUFFER temp = {0};
    DG_BUFFER wrapped = {0};

    DgBufInit(&content, 1024);
    DgBufInit(&temp, 512);
    DgBufInit(&wrapped, 512);

    //[0] pvno INTEGER (5)
    krb_encode_integer_32(rep->version, &temp);
    wrap_context_tag(0, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[1] msg-type INTEGER (15)
    krb_encode_integer_32(rep->message_type, &temp);
    wrap_context_tag(1, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //[2] enc-part EncryptedData
    DgKrbEncodeEncryptedData(&rep->encrypted_part, &temp);
    wrap_context_tag(2, &temp, &wrapped);
    DgBufAppend(&content, wrapped.data, wrapped.length);

    //wrap in sequence
    DG_BUFFER seq = {0};
    DgBufInit(&seq, 1024);
    DgBufAppendByte(&seq, 0x30);
    DgBufAppendDerLen(&seq, content.length);
    DgBufAppend(&seq, content.data, content.length);

    //wrap in application 15
    DgBufClear(out);
    DgBufAppendByte(out, 0x6F);  //application 15 constructed
    DgBufAppendDerLen(out, seq.length);
    DgBufAppend(out, seq.data, seq.length);

    DgBufFree(&content);
    DgBufFree(&temp);
    DgBufFree(&wrapped);
    DgBufFree(&seq);

    return TRUE;
}


//decoding helpers


static BOOL krb_der_read_len(const uint8_t* p, uint32_t rem, uint32_t* len, uint32_t* hdr)
{
    if (rem == 0) return FALSE;
    uint8_t b0 = p[0];

    if ((b0 & 0x80) == 0) {
        *len = b0;
        *hdr = 1;
        return (*hdr + *len <= rem);
    }

    uint32_t n = b0 & 0x7F;
    if (n == 0 || n > 4 || 1 + n > rem) return FALSE;

    *len = 0;
    *hdr = 1 + n;
    uint32_t i;
    for (i = 0; i < n; ++i) {
        *len = (*len << 8) | p[1 + i];
    }
    return (*hdr + *len <= rem);
}

static BOOL der_read_int32(const uint8_t* p, uint32_t rem, int32_t* outVal)
{
    if (rem == 0 || p[0] != 0x02) return FALSE;

    uint32_t len = 0, hdr = 0;
    if (!krb_der_read_len(p + 1, rem - 1, &len, &hdr)) return FALSE;
    if (1 + hdr + len > rem || len == 0) return FALSE;

    const uint8_t* v = p + 1 + hdr;
    int32_t val = (v[0] & 0x80) ? -1 : 0;
    uint32_t i;
    for (i = 0; i < len; ++i) {
        val = (val << 8) | v[i];
    }
    *outVal = val;
    return TRUE;
}

static BOOL der_read_octet_string(const uint8_t* p, uint32_t rem, ASN1octetstring_t* os)
{
    if (rem == 0 || p[0] != 0x04) return FALSE;

    uint32_t len = 0, hdr = 0;
    if (!krb_der_read_len(p + 1, rem - 1, &len, &hdr)) return FALSE;
    if (1 + hdr + len > rem) return FALSE;

    os->length = len;
    os->value = (uint8_t*)(p + 1 + hdr);
    return TRUE;
}

static BOOL der_read_general_string(const uint8_t* p, uint32_t rem, char** outStr)
{
    if (rem == 0 || p[0] != 0x1B) return FALSE;

    uint32_t len = 0, hdr = 0;
    if (!krb_der_read_len(p + 1, rem - 1, &len, &hdr)) return FALSE;
    if (1 + hdr + len > rem) return FALSE;

    *outStr = (char*)LocalAlloc(LMEM_FIXED, len + 1);
    if (!*outStr) return FALSE;

#ifdef BOF
    KERNEL32$RtlMoveMemory(*outStr, p + 1 + hdr, len);
#else
    memcpy(*outStr, p + 1 + hdr, len);
#endif
    (*outStr)[len] = '\0';
    return TRUE;
}

static BOOL der_read_generalized_time(const uint8_t* p, uint32_t rem, ASN1generalizedtime_t* t)
{
    if (rem == 0 || p[0] != 0x18) return FALSE;

    uint32_t len = 0, hdr = 0;
    if (!krb_der_read_len(p + 1, rem - 1, &len, &hdr)) return FALSE;
    if (1 + hdr + len > rem || len < 15) return FALSE;

    const char* s = (const char*)(p + 1 + hdr);

#ifdef BOF
    //manual parsing for bof
    t->year = (s[0]-'0')*1000 + (s[1]-'0')*100 + (s[2]-'0')*10 + (s[3]-'0');
    t->month = (s[4]-'0')*10 + (s[5]-'0');
    t->day = (s[6]-'0')*10 + (s[7]-'0');
    t->hour = (s[8]-'0')*10 + (s[9]-'0');
    t->minute = (s[10]-'0')*10 + (s[11]-'0');
    t->second = (s[12]-'0')*10 + (s[13]-'0');
#else
    memset(t, 0, sizeof(*t));
    KRB_SSCANF(s, "%4hu%2hu%2hu%2hu%2hu%2hu",
               &t->year, &t->month, &t->day, &t->hour, &t->minute, &t->second);
#endif
    return TRUE;
}

static BOOL der_read_bit_string_32(const uint8_t* p, uint32_t rem, uint32_t* bits)
{
    if (rem == 0 || p[0] != 0x03) return FALSE;

    uint32_t len = 0, hdr = 0;
    if (!krb_der_read_len(p + 1, rem - 1, &len, &hdr)) return FALSE;
    if (1 + hdr + len > rem || len < 1) return FALSE;

    const uint8_t* v = p + 1 + hdr;
    *bits = 0;
    uint32_t i;
    for (i = 1; i < len && i <= 4; ++i) {
        *bits = (*bits << 8) | v[i];
    }
    return TRUE;
}

static uint32_t der_tlv_size(const uint8_t* p, uint32_t rem)
{
    if (rem < 2) return 0;
    uint32_t len = 0, hdr = 0;
    if (!krb_der_read_len(p + 1, rem - 1, &len, &hdr)) return 0;
    return 1 + hdr + len;
}


//structure decoders


static BOOL decode_principal_name(const uint8_t* buf, uint32_t len, KERB_PRINCIPAL_NAME* pn)
{
#ifdef BOF
    KERNEL32$RtlZeroMemory(pn, sizeof(*pn));
#else
    memset(pn, 0, sizeof(*pn));
#endif

    if (len < 2 || buf[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!krb_der_read_len(buf + 1, len - 1, &seqLen, &seqHdr)) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;

    while (off < end) {
        uint8_t tag = buf[off];
        if ((tag & 0xE0) != 0xA0) break;

        uint8_t num = tag & 0x1F;
        uint32_t fldLen = 0, fldHdr = 0;
        if (!krb_der_read_len(buf + off + 1, end - off - 1, &fldLen, &fldHdr)) break;

        const uint8_t* inner = buf + off + 1 + fldHdr;
        uint32_t innerLen = fldLen;

        switch (num) {
        case 0:  //name-type INTEGER
            der_read_int32(inner, innerLen, &pn->name_type);
            break;
        case 1:  //name-string SEQUENCE OF GeneralString
            if (inner[0] == 0x30) {
                uint32_t ssLen = 0, ssHdr = 0;
                if (krb_der_read_len(inner + 1, innerLen - 1, &ssLen, &ssHdr)) {
                    uint32_t ssOff = 1 + ssHdr;
                    uint32_t ssEnd = ssOff + ssLen;
                    PKERB_PRINCIPAL_NAME_name_string* tail = &pn->name_string;
                    while (ssOff < ssEnd) {
                        char* str = NULL;
                        if (der_read_general_string(inner + ssOff, ssEnd - ssOff, &str)) {
                            KERB_PRINCIPAL_NAME_name_string_Element* node =
                                (KERB_PRINCIPAL_NAME_name_string_Element*)
                                LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT,
                                          sizeof(KERB_PRINCIPAL_NAME_name_string_Element));
                            if (node) {
                                node->next = NULL;
                                node->value = str;
                                *tail = node;
                                tail = &node->next;
                            }
                        }
                        ssOff += der_tlv_size(inner + ssOff, ssEnd - ssOff);
                    }
                }
            }
            break;
        }

        off += 1 + fldHdr + fldLen;
    }

    return TRUE;
}

static BOOL decode_encrypted_data(const uint8_t* buf, uint32_t len, KERB_ENCRYPTED_DATA* ed)
{
#ifdef BOF
    KERNEL32$RtlZeroMemory(ed, sizeof(*ed));
#else
    memset(ed, 0, sizeof(*ed));
#endif

    if (len < 2 || buf[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!krb_der_read_len(buf + 1, len - 1, &seqLen, &seqHdr)) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;

    while (off < end) {
        uint8_t tag = buf[off];
        if ((tag & 0xE0) != 0xA0) break;

        uint8_t num = tag & 0x1F;
        uint32_t fldLen = 0, fldHdr = 0;
        if (!krb_der_read_len(buf + off + 1, end - off - 1, &fldLen, &fldHdr)) break;

        const uint8_t* inner = buf + off + 1 + fldHdr;
        uint32_t innerLen = fldLen;

        switch (num) {
        case 0:  //etype
            der_read_int32(inner, innerLen, &ed->encryption_type);
            break;
        case 1:  //kvno
            ed->bit_mask |= version_present;
            der_read_int32(inner, innerLen, &ed->version);
            break;
        case 2:  //cipher
            der_read_octet_string(inner, innerLen, &ed->cipher_text);
            break;
        }

        off += 1 + fldHdr + fldLen;
    }

    return TRUE;
}

static BOOL decode_ticket(const uint8_t* buf, uint32_t len, KERB_TICKET* tkt)
{
#ifdef BOF
    KERNEL32$RtlZeroMemory(tkt, sizeof(*tkt));
#else
    memset(tkt, 0, sizeof(*tkt));
#endif

    //skip application 1 wrapper
    if (len < 2 || buf[0] != 0x61) return FALSE;

    uint32_t appLen = 0, appHdr = 0;
    if (!krb_der_read_len(buf + 1, len - 1, &appLen, &appHdr)) return FALSE;

    const uint8_t* seq = buf + 1 + appHdr;
    uint32_t seqRem = appLen;

    if (seqRem < 2 || seq[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!krb_der_read_len(seq + 1, seqRem - 1, &seqLen, &seqHdr)) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;

    while (off < end) {
        uint8_t tag = seq[off];
        if ((tag & 0xE0) != 0xA0) break;

        uint8_t num = tag & 0x1F;
        uint32_t fldLen = 0, fldHdr = 0;
        if (!krb_der_read_len(seq + off + 1, end - off - 1, &fldLen, &fldHdr)) break;

        const uint8_t* inner = seq + off + 1 + fldHdr;
        uint32_t innerLen = fldLen;

        switch (num) {
        case 0:  //tkt-vno
            der_read_int32(inner, innerLen, &tkt->ticket_version);
            break;
        case 1:  //realm
            der_read_general_string(inner, innerLen, &tkt->realm);
            break;
        case 2:  //sname
            decode_principal_name(inner, innerLen, &tkt->server_name);
            break;
        case 3:  //enc-part
            decode_encrypted_data(inner, innerLen, &tkt->encrypted_part);
            break;
        }

        off += 1 + fldHdr + fldLen;
    }

    return TRUE;
}

static BOOL decode_encryption_key(const uint8_t* buf, uint32_t len, KERB_ENCRYPTION_KEY_ASN1* key)
{
#ifdef BOF
    KERNEL32$RtlZeroMemory(key, sizeof(*key));
#else
    memset(key, 0, sizeof(*key));
#endif

    if (len < 2 || buf[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!krb_der_read_len(buf + 1, len - 1, &seqLen, &seqHdr)) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;

    while (off < end) {
        uint8_t tag = buf[off];
        if ((tag & 0xE0) != 0xA0) break;

        uint8_t num = tag & 0x1F;
        uint32_t fldLen = 0, fldHdr = 0;
        if (!krb_der_read_len(buf + off + 1, end - off - 1, &fldLen, &fldHdr)) break;

        const uint8_t* inner = buf + off + 1 + fldHdr;
        uint32_t innerLen = fldLen;

        switch (num) {
        case 0:  //keytype INTEGER
            der_read_int32(inner, innerLen, &key->keytype);
            break;
        case 1:  //keyvalue OCTET STRING
            der_read_octet_string(inner, innerLen, &key->keyvalue);
            break;
        }

        off += 1 + fldHdr + fldLen;
    }

    return TRUE;
}


//pdu decoders


BOOL DgKrbDecodeError(const uint8_t* data, uint32_t len, KERB_ERROR** ppOut)
{
    if (!ppOut) return FALSE;
    *ppOut = NULL;

    //skip application 30 wrapper
    if (len < 2 || data[0] != 0x7E) return FALSE;

    uint32_t appLen = 0, appHdr = 0;
    if (!krb_der_read_len(data + 1, len - 1, &appLen, &appHdr)) return FALSE;

    const uint8_t* seq = data + 1 + appHdr;
    uint32_t seqRem = appLen;

    if (seqRem < 2 || seq[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!krb_der_read_len(seq + 1, seqRem - 1, &seqLen, &seqHdr)) return FALSE;

    KERB_ERROR* err = (KERB_ERROR*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(KERB_ERROR));
    if (!err) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;

    while (off < end) {
        uint8_t tag = seq[off];
        if ((tag & 0xE0) != 0xA0) break;

        uint8_t num = tag & 0x1F;
        uint32_t fldLen = 0, fldHdr = 0;
        if (!krb_der_read_len(seq + off + 1, end - off - 1, &fldLen, &fldHdr)) break;

        const uint8_t* inner = seq + off + 1 + fldHdr;
        uint32_t innerLen = fldLen;

        switch (num) {
        case 0:  //pvno
            der_read_int32(inner, innerLen, &err->version);
            break;
        case 1:  //msg-type
            der_read_int32(inner, innerLen, &err->message_type);
            break;
        case 2:  //ctime
            err->bit_mask |= client_time_present;
            der_read_generalized_time(inner, innerLen, &err->client_time);
            break;
        case 3:  //cusec
            err->bit_mask |= client_usec_present;
            der_read_int32(inner, innerLen, &err->client_usec);
            break;
        case 4:  //stime
            der_read_generalized_time(inner, innerLen, &err->server_time);
            break;
        case 5:  //susec
            der_read_int32(inner, innerLen, &err->server_usec);
            break;
        case 6:  //error-code
            der_read_int32(inner, innerLen, &err->error_code);
            break;
        case 7:  //crealm
            err->bit_mask |= client_realm_present;
            der_read_general_string(inner, innerLen, &err->client_realm);
            break;
        case 8:  //cname
            err->bit_mask |= KERB_ERROR_client_name_present;
            decode_principal_name(inner, innerLen, &err->client_name);
            break;
        case 9:  //realm
            der_read_general_string(inner, innerLen, &err->realm);
            break;
        case 10: //sname
            decode_principal_name(inner, innerLen, &err->server_name);
            break;
        case 11: //e-text
            err->bit_mask |= error_text_present;
            if (inner[0] == 0x1B) {
                uint32_t tLen = 0, tHdr = 0;
                if (krb_der_read_len(inner + 1, innerLen - 1, &tLen, &tHdr)) {
                    err->error_text.length = tLen;
                    err->error_text.value = (char*)LocalAlloc(LMEM_FIXED, tLen + 1);
                    if (err->error_text.value) {
#ifdef BOF
                        KERNEL32$RtlMoveMemory(err->error_text.value, inner + 1 + tHdr, tLen);
#else
                        memcpy(err->error_text.value, inner + 1 + tHdr, tLen);
#endif
                        err->error_text.value[tLen] = '\0';
                    }
                }
            }
            break;
        case 12: //e-data
            err->bit_mask |= error_data_present;
            der_read_octet_string(inner, innerLen, &err->error_data);
            break;
        }

        off += 1 + fldHdr + fldLen;
    }

    *ppOut = err;
    return TRUE;
}

BOOL DgKrbDecodeTgtRequest(const uint8_t* data, uint32_t len, KERB_TGT_REQUEST** ppOut)
{
    if (!ppOut) return FALSE;
    *ppOut = NULL;

    if (len < 2 || data[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!krb_der_read_len(data + 1, len - 1, &seqLen, &seqHdr)) return FALSE;

    KERB_TGT_REQUEST* req = (KERB_TGT_REQUEST*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(KERB_TGT_REQUEST));
    if (!req) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;

    while (off < end) {
        uint8_t tag = data[off];
        if ((tag & 0xE0) != 0xA0) break;

        uint8_t num = tag & 0x1F;
        uint32_t fldLen = 0, fldHdr = 0;
        if (!krb_der_read_len(data + off + 1, end - off - 1, &fldLen, &fldHdr)) break;

        const uint8_t* inner = data + off + 1 + fldHdr;
        uint32_t innerLen = fldLen;

        switch (num) {
        case 0:  //pvno
            der_read_int32(inner, innerLen, &req->version);
            break;
        case 1:  //msg-type
            der_read_int32(inner, innerLen, &req->message_type);
            break;
        case 2:  //server-name
            req->bit_mask |= KERB_TGT_REQUEST_server_name_present;
            decode_principal_name(inner, innerLen, &req->server_name);
            break;
        case 3:  //realm
            req->bit_mask |= server_realm_present;
            der_read_general_string(inner, innerLen, &req->server_realm);
            break;
        }

        off += 1 + fldHdr + fldLen;
    }

    *ppOut = req;
    return TRUE;
}

BOOL DgKrbDecodeApRequest(const uint8_t* data, uint32_t len, KERB_AP_REQUEST** ppOut)
{
    if (!ppOut) return FALSE;
    *ppOut = NULL;

    //skip application 14 wrapper
    if (len < 2 || data[0] != 0x6E) return FALSE;

    uint32_t appLen = 0, appHdr = 0;
    if (!krb_der_read_len(data + 1, len - 1, &appLen, &appHdr)) return FALSE;

    const uint8_t* seq = data + 1 + appHdr;
    uint32_t seqRem = appLen;

    if (seqRem < 2 || seq[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!krb_der_read_len(seq + 1, seqRem - 1, &seqLen, &seqHdr)) return FALSE;

    KERB_AP_REQUEST* req = (KERB_AP_REQUEST*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(KERB_AP_REQUEST));
    if (!req) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;

    while (off < end) {
        uint8_t tag = seq[off];
        if ((tag & 0xE0) != 0xA0) break;

        uint8_t num = tag & 0x1F;
        uint32_t fldLen = 0, fldHdr = 0;
        if (!krb_der_read_len(seq + off + 1, end - off - 1, &fldLen, &fldHdr)) break;

        const uint8_t* inner = seq + off + 1 + fldHdr;
        uint32_t innerLen = fldLen;

        switch (num) {
        case 0:  //pvno
            der_read_int32(inner, innerLen, &req->version);
            break;
        case 1:  //msg-type
            der_read_int32(inner, innerLen, &req->message_type);
            break;
        case 2:  //ap-options (BIT STRING)
            {
                uint32_t bits = 0;
                if (der_read_bit_string_32(inner, innerLen, &bits)) {
                    req->ap_options.length = 32;
                    req->ap_options.value = (uint8_t*)LocalAlloc(LMEM_FIXED, 4);
                    if (req->ap_options.value) {
                        req->ap_options.value[0] = (bits >> 24) & 0xFF;
                        req->ap_options.value[1] = (bits >> 16) & 0xFF;
                        req->ap_options.value[2] = (bits >> 8) & 0xFF;
                        req->ap_options.value[3] = bits & 0xFF;
                    }
                }
            }
            break;
        case 3:  //ticket
            decode_ticket(inner, innerLen, &req->ticket);
            break;
        case 4:  //authenticator (EncryptedData)
            decode_encrypted_data(inner, innerLen, &req->authenticator);
            break;
        }

        off += 1 + fldHdr + fldLen;
    }

    *ppOut = req;
    return TRUE;
}

BOOL DgKrbDecodeAsReply(const uint8_t* data, uint32_t len, KERB_KDC_REPLY** ppOut)
{
    if (!ppOut) return FALSE;
    *ppOut = NULL;

    //skip application 11 wrapper
    if (len < 2 || data[0] != 0x6B) return FALSE;

    uint32_t appLen = 0, appHdr = 0;
    if (!krb_der_read_len(data + 1, len - 1, &appLen, &appHdr)) return FALSE;

    const uint8_t* seq = data + 1 + appHdr;
    uint32_t seqRem = appLen;

    if (seqRem < 2 || seq[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!krb_der_read_len(seq + 1, seqRem - 1, &seqLen, &seqHdr)) return FALSE;

    KERB_KDC_REPLY* rep = (KERB_KDC_REPLY*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(KERB_KDC_REPLY));
    if (!rep) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;

    while (off < end) {
        uint8_t tag = seq[off];
        if ((tag & 0xE0) != 0xA0) break;

        uint8_t num = tag & 0x1F;
        uint32_t fldLen = 0, fldHdr = 0;
        if (!krb_der_read_len(seq + off + 1, end - off - 1, &fldLen, &fldHdr)) break;

        const uint8_t* inner = seq + off + 1 + fldHdr;
        uint32_t innerLen = fldLen;

        switch (num) {
        case 0:  //pvno
            der_read_int32(inner, innerLen, &rep->version);
            break;
        case 1:  //msg-type
            der_read_int32(inner, innerLen, &rep->message_type);
            break;
        case 2:  //padata
            rep->bit_mask |= KERB_KDC_REPLY_preauth_data_present;
            break;
        case 3:  //crealm
            der_read_general_string(inner, innerLen, &rep->client_realm);
            break;
        case 4:  //cname
            decode_principal_name(inner, innerLen, &rep->client_name);
            break;
        case 5:  //ticket
            decode_ticket(inner, innerLen, &rep->ticket);
            break;
        case 6:  //enc-part
            decode_encrypted_data(inner, innerLen, &rep->encrypted_part);
            break;
        }

        off += 1 + fldHdr + fldLen;
    }

    *ppOut = rep;
    return TRUE;
}

BOOL DgKrbDecodeEncryptedAsReply(const uint8_t* data, uint32_t len, KERB_ENCRYPTED_KDC_REPLY** ppOut)
{
    if (!ppOut) return FALSE;
    *ppOut = NULL;

    const uint8_t* seq = data;
    uint32_t seqRem = len;

    //may come wrapped in application 25
    if (len >= 2 && data[0] == 0x79) {
        uint32_t appLen = 0, appHdr = 0;
        if (!krb_der_read_len(data + 1, len - 1, &appLen, &appHdr)) return FALSE;
        seq = data + 1 + appHdr;
        seqRem = appLen;
    }

    if (seqRem < 2 || seq[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!krb_der_read_len(seq + 1, seqRem - 1, &seqLen, &seqHdr)) return FALSE;

    KERB_ENCRYPTED_KDC_REPLY* rep = (KERB_ENCRYPTED_KDC_REPLY*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(KERB_ENCRYPTED_KDC_REPLY));
    if (!rep) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;

    while (off < end) {
        uint8_t tag = seq[off];
        if ((tag & 0xE0) != 0xA0) break;

        uint8_t num = tag & 0x1F;
        uint32_t fldLen = 0, fldHdr = 0;
        if (!krb_der_read_len(seq + off + 1, end - off - 1, &fldLen, &fldHdr)) break;

        const uint8_t* inner = seq + off + 1 + fldHdr;
        uint32_t innerLen = fldLen;

        switch (num) {
        case 0:  //key (EncryptionKey)
            decode_encryption_key(inner, innerLen, &rep->session_key);
            break;
        case 2:  //nonce
            der_read_int32(inner, innerLen, &rep->nonce);
            break;
        case 3:  //key-expiration
            rep->bit_mask |= key_expiration_present;
            der_read_generalized_time(inner, innerLen, &rep->key_expiration);
            break;
        case 4:  //flags (BIT STRING)
            {
                uint32_t bits = 0;
                if (der_read_bit_string_32(inner, innerLen, &bits)) {
                    rep->flags.length = 32;
                    rep->flags.value = (uint8_t*)LocalAlloc(LMEM_FIXED, 4);
                    if (rep->flags.value) {
                        rep->flags.value[0] = (bits >> 24) & 0xFF;
                        rep->flags.value[1] = (bits >> 16) & 0xFF;
                        rep->flags.value[2] = (bits >> 8) & 0xFF;
                        rep->flags.value[3] = bits & 0xFF;
                    }
                }
            }
            break;
        case 5:  //authtime
            der_read_generalized_time(inner, innerLen, &rep->authtime);
            break;
        case 6:  //starttime
            rep->bit_mask |= KERB_ENCRYPTED_KDC_REPLY_starttime_present;
            der_read_generalized_time(inner, innerLen, &rep->starttime);
            break;
        case 7:  //endtime
            der_read_generalized_time(inner, innerLen, &rep->endtime);
            break;
        case 8:  //renew-till
            rep->bit_mask |= KERB_ENCRYPTED_KDC_REPLY_renew_until_present;
            der_read_generalized_time(inner, innerLen, &rep->renew_until);
            break;
        case 9:  //srealm
            der_read_general_string(inner, innerLen, &rep->server_realm);
            break;
        case 10: //sname
            decode_principal_name(inner, innerLen, &rep->server_name);
            break;
        }

        off += 1 + fldHdr + fldLen;
    }

    *ppOut = rep;
    return TRUE;
}

BOOL DgKrbDecodeEncryptedTicket(const uint8_t* data, uint32_t len, KERB_ENCRYPTED_TICKET** ppOut)
{
    if (!ppOut) return FALSE;
    *ppOut = NULL;

    const uint8_t* seq = data;
    uint32_t seqRem = len;

    //may come wrapped in application 3
    if (len >= 2 && data[0] == 0x63) {
        uint32_t appLen = 0, appHdr = 0;
        if (!krb_der_read_len(data + 1, len - 1, &appLen, &appHdr)) return FALSE;
        seq = data + 1 + appHdr;
        seqRem = appLen;
    }

    if (seqRem < 2 || seq[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!krb_der_read_len(seq + 1, seqRem - 1, &seqLen, &seqHdr)) return FALSE;

    KERB_ENCRYPTED_TICKET* tkt = (KERB_ENCRYPTED_TICKET*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(KERB_ENCRYPTED_TICKET));
    if (!tkt) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;

    while (off < end) {
        uint8_t tag = seq[off];
        if ((tag & 0xE0) != 0xA0) break;

        uint8_t num = tag & 0x1F;
        uint32_t fldLen = 0, fldHdr = 0;
        if (!krb_der_read_len(seq + off + 1, end - off - 1, &fldLen, &fldHdr)) break;

        const uint8_t* inner = seq + off + 1 + fldHdr;
        uint32_t innerLen = fldLen;

        switch (num) {
        case 0:  //flags (BIT STRING)
            {
                uint32_t bits = 0;
                if (der_read_bit_string_32(inner, innerLen, &bits)) {
                    tkt->flags.length = 32;
                    tkt->flags.value = (uint8_t*)LocalAlloc(LMEM_FIXED, 4);
                    if (tkt->flags.value) {
                        tkt->flags.value[0] = (bits >> 24) & 0xFF;
                        tkt->flags.value[1] = (bits >> 16) & 0xFF;
                        tkt->flags.value[2] = (bits >> 8) & 0xFF;
                        tkt->flags.value[3] = bits & 0xFF;
                    }
                }
            }
            break;
        case 1:  //key
            decode_encryption_key(inner, innerLen, &tkt->key);
            break;
        case 2:  //crealm
            der_read_general_string(inner, innerLen, &tkt->client_realm);
            break;
        case 3:  //cname
            decode_principal_name(inner, innerLen, &tkt->client_name);
            break;
        case 5:  //authtime
            der_read_generalized_time(inner, innerLen, &tkt->authtime);
            break;
        case 6:  //starttime
            tkt->bit_mask |= KERB_ENCRYPTED_TICKET_starttime_present;
            der_read_generalized_time(inner, innerLen, &tkt->starttime);
            break;
        case 7:  //endtime
            der_read_generalized_time(inner, innerLen, &tkt->endtime);
            break;
        case 8:  //renew-till
            tkt->bit_mask |= KERB_ENCRYPTED_TICKET_renew_until_present;
            der_read_generalized_time(inner, innerLen, &tkt->renew_until);
            break;
        }

        off += 1 + fldHdr + fldLen;
    }

    *ppOut = tkt;
    return TRUE;
}

BOOL DgKrbDecodeAuthenticator(const uint8_t* data, uint32_t len, KERB_AUTHENTICATOR** ppOut)
{
    if (!ppOut) return FALSE;
    *ppOut = NULL;

    const uint8_t* seq = data;
    uint32_t seqRem = len;

    //may come wrapped in application 2
    if (len >= 2 && data[0] == 0x62) {
        uint32_t appLen = 0, appHdr = 0;
        if (!krb_der_read_len(data + 1, len - 1, &appLen, &appHdr)) return FALSE;
        seq = data + 1 + appHdr;
        seqRem = appLen;
    }

    if (seqRem < 2 || seq[0] != 0x30) return FALSE;

    uint32_t seqLen = 0, seqHdr = 0;
    if (!krb_der_read_len(seq + 1, seqRem - 1, &seqLen, &seqHdr)) return FALSE;

    KERB_AUTHENTICATOR* auth = (KERB_AUTHENTICATOR*)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, sizeof(KERB_AUTHENTICATOR));
    if (!auth) return FALSE;

    uint32_t off = 1 + seqHdr;
    uint32_t end = off + seqLen;

    while (off < end) {
        uint8_t tag = seq[off];
        if ((tag & 0xE0) != 0xA0) break;

        uint8_t num = tag & 0x1F;
        uint32_t fldLen = 0, fldHdr = 0;
        if (!krb_der_read_len(seq + off + 1, end - off - 1, &fldLen, &fldHdr)) break;

        const uint8_t* inner = seq + off + 1 + fldHdr;
        uint32_t innerLen = fldLen;

        switch (num) {
        case 0:  //authenticator-vno
            der_read_int32(inner, innerLen, &auth->authenticator_version);
            break;
        case 1:  //crealm
            der_read_general_string(inner, innerLen, &auth->client_realm);
            break;
        case 2:  //cname
            decode_principal_name(inner, innerLen, &auth->client_name);
            break;
        case 4:  //cusec
            der_read_int32(inner, innerLen, &auth->client_usec);
            break;
        case 5:  //ctime
            der_read_generalized_time(inner, innerLen, &auth->client_time);
            break;
        case 6:  //subkey
            auth->bit_mask |= KERB_AUTHENTICATOR_subkey_present;
            decode_encryption_key(inner, innerLen, &auth->subkey);
            break;
        }

        off += 1 + fldHdr + fldLen;
    }

    *ppOut = auth;
    return TRUE;
}


//memory management


static void free_principal_name_strings(PKERB_PRINCIPAL_NAME_name_string ns)
{
    while (ns) {
        PKERB_PRINCIPAL_NAME_name_string next = ns->next;
        if (ns->value) LocalFree(ns->value);
        LocalFree(ns);
        ns = next;
    }
}

void DgKrbFreeError(KERB_ERROR* err)
{
    if (!err) return;
    if (err->client_realm) LocalFree(err->client_realm);
    free_principal_name_strings(err->client_name.name_string);
    if (err->realm) LocalFree(err->realm);
    free_principal_name_strings(err->server_name.name_string);
    if (err->error_text.value) LocalFree(err->error_text.value);
    LocalFree(err);
}

void DgKrbFreeTgtRequest(KERB_TGT_REQUEST* req)
{
    if (!req) return;
    free_principal_name_strings(req->server_name.name_string);
    if (req->server_realm) LocalFree(req->server_realm);
    LocalFree(req);
}

void DgKrbFreeApRequest(KERB_AP_REQUEST* req)
{
    if (!req) return;
    if (req->ap_options.value) LocalFree(req->ap_options.value);
    if (req->ticket.realm) LocalFree(req->ticket.realm);
    free_principal_name_strings(req->ticket.server_name.name_string);
    LocalFree(req);
}

void DgKrbFreeAsReply(KERB_KDC_REPLY* rep)
{
    if (!rep) return;
    if (rep->client_realm) LocalFree(rep->client_realm);
    free_principal_name_strings(rep->client_name.name_string);
    if (rep->ticket.realm) LocalFree(rep->ticket.realm);
    free_principal_name_strings(rep->ticket.server_name.name_string);
    LocalFree(rep);
}

void DgKrbFreeEncryptedAsReply(KERB_ENCRYPTED_KDC_REPLY* rep)
{
    if (!rep) return;
    if (rep->flags.value) LocalFree(rep->flags.value);
    if (rep->server_realm) LocalFree(rep->server_realm);
    free_principal_name_strings(rep->server_name.name_string);
    LocalFree(rep);
}

void DgKrbFreeEncryptedTicket(KERB_ENCRYPTED_TICKET* tkt)
{
    if (!tkt) return;
    if (tkt->flags.value) LocalFree(tkt->flags.value);
    if (tkt->client_realm) LocalFree(tkt->client_realm);
    free_principal_name_strings(tkt->client_name.name_string);
    LocalFree(tkt);
}

void DgKrbFreeAuthenticator(KERB_AUTHENTICATOR* auth)
{
    if (!auth) return;
    if (auth->client_realm) LocalFree(auth->client_realm);
    free_principal_name_strings(auth->client_name.name_string);
    LocalFree(auth);
}


//generic api


BOOL DgKrbEncodeData(const void* pDataStruct, uint32_t dwPdu, DG_BUFFER* out)
{
    if (!pDataStruct || !out) return FALSE;

    switch (dwPdu) {
    case KERB_PDU_KerbPaPacRequest:
        return DgKrbEncodePaPacRequest((const KERB_PA_PAC_REQUEST*)pDataStruct, out);

    case KERB_PDU_KerbEncryptedTimestamp:
        return DgKrbEncodeEncryptedTimestamp((const KERB_ENCRYPTED_TIMESTAMP*)pDataStruct, out);

    case KERB_PDU_KerbEncryptedData:
        return DgKrbEncodeEncryptedData((const KERB_ENCRYPTED_DATA*)pDataStruct, out);

    case KERB_PDU_KerbAsRequest:
        return DgKrbEncodeAsRequest((const KERB_KDC_REQUEST*)pDataStruct, out);

    case KERB_PDU_KerbTgtReply:
        return DgKrbEncodeTgtReply((const KERB_TGT_REPLY*)pDataStruct, out);

    case KERB_PDU_KerbEncryptedApReply:
        return DgKrbEncodeEncryptedApReply((const KERB_ENCRYPTED_AP_REPLY*)pDataStruct, out);

    case KERB_PDU_KerbApReply:
        return DgKrbEncodeApReply((const KERB_AP_REPLY*)pDataStruct, out);

    default:
        return FALSE;
    }
}

BOOL DgKrbDecodeData(const uint8_t* data, uint32_t len, uint32_t dwPdu, void** ppOut)
{
    if (!ppOut || !data || len == 0) return FALSE;
    *ppOut = NULL;

    switch (dwPdu) {
    case KERB_PDU_KerbError:
        return DgKrbDecodeError(data, len, (KERB_ERROR**)ppOut);

    case KERB_PDU_KerbTgtRequest:
        return DgKrbDecodeTgtRequest(data, len, (KERB_TGT_REQUEST**)ppOut);

    case KERB_PDU_KerbApRequest:
        return DgKrbDecodeApRequest(data, len, (KERB_AP_REQUEST**)ppOut);

    case KERB_PDU_KerbAsReply:
        return DgKrbDecodeAsReply(data, len, (KERB_KDC_REPLY**)ppOut);

    case KERB_PDU_KerbEncryptedAsReply:
        return DgKrbDecodeEncryptedAsReply(data, len, (KERB_ENCRYPTED_KDC_REPLY**)ppOut);

    case KERB_PDU_KerbEncryptedTicket:
        return DgKrbDecodeEncryptedTicket(data, len, (KERB_ENCRYPTED_TICKET**)ppOut);

    case KERB_PDU_KerbAuthenticator:
        return DgKrbDecodeAuthenticator(data, len, (KERB_AUTHENTICATOR**)ppOut);

    default:
        return FALSE;
    }
}

void DgKrbFreeDecoded(void* pDataStruct, uint32_t dwPdu)
{
    if (!pDataStruct) return;

    switch (dwPdu) {
    case KERB_PDU_KerbError:
        DgKrbFreeError((KERB_ERROR*)pDataStruct);
        break;

    case KERB_PDU_KerbTgtRequest:
        DgKrbFreeTgtRequest((KERB_TGT_REQUEST*)pDataStruct);
        break;

    case KERB_PDU_KerbApRequest:
        DgKrbFreeApRequest((KERB_AP_REQUEST*)pDataStruct);
        break;

    case KERB_PDU_KerbAsReply:
        DgKrbFreeAsReply((KERB_KDC_REPLY*)pDataStruct);
        break;

    case KERB_PDU_KerbEncryptedAsReply:
        DgKrbFreeEncryptedAsReply((KERB_ENCRYPTED_KDC_REPLY*)pDataStruct);
        break;

    case KERB_PDU_KerbEncryptedTicket:
        DgKrbFreeEncryptedTicket((KERB_ENCRYPTED_TICKET*)pDataStruct);
        break;

    case KERB_PDU_KerbAuthenticator:
        DgKrbFreeAuthenticator((KERB_AUTHENTICATOR*)pDataStruct);
        break;

    default:
        LocalFree(pDataStruct);
        break;
    }
}
