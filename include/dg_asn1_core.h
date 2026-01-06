//dg_asn1_core.h - BER/DER ASN.1 Primitives
#ifndef DG_ASN1_CORE_H
#define DG_ASN1_CORE_H

#include "dg_buffer.h"

#define ASN1_TAG_BOOLEAN            0x01
#define ASN1_TAG_INTEGER            0x02
#define ASN1_TAG_BITSTRING          0x03
#define ASN1_TAG_OCTETSTRING        0x04
#define ASN1_TAG_NULL               0x05
#define ASN1_TAG_OID                0x06
#define ASN1_TAG_ENUMERATED         0x0A
#define ASN1_TAG_UTF8STRING         0x0C
#define ASN1_TAG_SEQUENCE           0x30
#define ASN1_TAG_SET                0x31
#define ASN1_TAG_PRINTABLESTRING    0x13
#define ASN1_TAG_IA5STRING          0x16
#define ASN1_TAG_UTCTIME            0x17
#define ASN1_TAG_GENERALIZEDTIME    0x18
#define ASN1_TAG_GENERALSTRING      0x1B

//context-specific tags [0]..[31]
#define ASN1_CONTEXT_TAG(n)         (0xA0 | (n))
#define ASN1_CONTEXT_PRIM(n)        (0x80 | (n))

//application tags
#define ASN1_APPLICATION(n)         (0x60 | (n))

//read DER length at buf+off, advances off
//returns FALSE if invalid or insufficient data
BOOL DgDerReadLen(const uint8_t* buf, uint32_t cb, uint32_t* pOff, uint32_t* pLen);

//peek at TLV at offset (does not advance)
//returns tag, header length (tag+len bytes), value length
BOOL DgDerPeekTLV(const uint8_t* buf, uint32_t cb, uint32_t off,
                   uint8_t* pTag, uint32_t* pHdrLen, uint32_t* pValLen);

//skip over a complete TLV at *pOff, advancing *pOff past it
BOOL DgDerSkipTLV(const uint8_t* buf, uint32_t cb, uint32_t* pOff);

//find context tag [n] within a SEQUENCE at buf+off
//returns offset of the value (after tag+len) if found
BOOL DgDerFindContextTag(const uint8_t* buf, uint32_t cb, uint32_t seqOff,
                          uint8_t ctxTag, uint32_t* pValueOff, uint32_t* pValueLen);

//read INTEGER value (up to 4 bytes) from TLV at buf+off
BOOL DgDerReadInt32(const uint8_t* buf, uint32_t cb, uint32_t off, int32_t* pValue);

//copy TLV at offset to buffer
BOOL DgDerCopyTLV(const uint8_t* buf, uint32_t cb, uint32_t off, DG_BUFFER* out);


//encode INTEGER
BOOL DgDerEncodeInteger(DG_BUFFER* buf, int32_t value);

//encode INTEGER with explicit tag
BOOL DgDerEncodeIntegerTagged(DG_BUFFER* buf, uint8_t tag, int32_t value);

//encode OCTET STRING
BOOL DgDerEncodeOctetString(DG_BUFFER* buf, const uint8_t* data, uint32_t len);

//encode OCTET STRING with explicit tag
BOOL DgDerEncodeOctetStringTagged(DG_BUFFER* buf, uint8_t tag, const uint8_t* data, uint32_t len);

//encode BIT STRING (with unused bits = 0)
BOOL DgDerEncodeBitString(DG_BUFFER* buf, const uint8_t* data, uint32_t bitLen);

//encode BIT STRING with explicit tag
BOOL DgDerEncodeBitStringTagged(DG_BUFFER* buf, uint8_t tag, const uint8_t* data, uint32_t bitLen);

//encode GeneralString (UTF-8)
BOOL DgDerEncodeGeneralString(DG_BUFFER* buf, const char* str);

//encode GeneralString with explicit tag
BOOL DgDerEncodeGeneralStringTagged(DG_BUFFER* buf, uint8_t tag, const char* str);

//encode GeneralizedTime from SYSTEMTIME
BOOL DgDerEncodeGeneralizedTime(DG_BUFFER* buf, const SYSTEMTIME* st);

//encode GeneralizedTime with explicit tag
BOOL DgDerEncodeGeneralizedTimeTagged(DG_BUFFER* buf, uint8_t tag, const SYSTEMTIME* st);

//encode BOOLEAN
BOOL DgDerEncodeBoolean(DG_BUFFER* buf, BOOL value);

//encode BOOLEAN with explicit tag
BOOL DgDerEncodeBooleanTagged(DG_BUFFER* buf, uint8_t tag, BOOL value);

//encode OID from array of components
BOOL DgDerEncodeOID(DG_BUFFER* buf, const uint32_t* components, uint32_t count);

//encode raw OID bytes
BOOL DgDerEncodeOIDRaw(DG_BUFFER* buf, const uint8_t* oidBytes, uint32_t len);

//start SEQUENCE - returns offset where length will be patched
//use DgDerEndSequence after adding content
uint32_t DgDerStartSequence(DG_BUFFER* buf);

//end SEQUENCE - patches length at saved offset
BOOL DgDerEndSequence(DG_BUFFER* buf, uint32_t startOff);

//start explicit context tag [n] - returns offset for length patch
uint32_t DgDerStartContextTag(DG_BUFFER* buf, uint8_t n);

//end explicit context tag - patches length
BOOL DgDerEndContextTag(DG_BUFFER* buf, uint32_t startOff);

//wrap existing content in explicit tag
BOOL DgDerWrapExplicit(DG_BUFFER* buf, uint8_t tag, const uint8_t* content, uint32_t len);


//build a complete SEQUENCE from parts
// varargs: pairs of (uint8_t* data, uint32_t len), terminated by (NULL, 0)
BOOL DgDerBuildSequence(DG_BUFFER* out, ...);

//sPNEGO OID: 1.3.6.1.5.5.2
extern const uint8_t DG_OID_SPNEGO[];
extern const uint32_t DG_OID_SPNEGO_LEN;

//kerberos OID: 1.2.840.113554.1.2.2
extern const uint8_t DG_OID_KERBEROS[];
extern const uint32_t DG_OID_KERBEROS_LEN;

//kerberos U2U OID: 1.2.840.113554.1.2.2.3
extern const uint8_t DG_OID_KERBEROS_U2U[];
extern const uint32_t DG_OID_KERBEROS_U2U_LEN;

//nTLM OID: 1.3.6.1.4.1.311.2.2.10
extern const uint8_t DG_OID_NTLM[];
extern const uint32_t DG_OID_NTLM_LEN;

//mS Kerberos OID: 1.2.840.48018.1.2.2
extern const uint8_t DG_OID_MS_KERBEROS[];
extern const uint32_t DG_OID_MS_KERBEROS_LEN;


//extract GSS 0x60 token from buffer (searches if needed)
BOOL DgGssExtract60(const uint8_t* in, uint32_t inLen, DG_BUFFER* gss);

//skip OID in GSS token, return pointer to payload
BOOL DgGssSkipOid(const uint8_t* gss, uint32_t len,
                   const uint8_t** ppPayload, uint32_t* pPayloadLen);

//wrap payload in GSS InitialContextToken with OID
BOOL DgGssWrap(DG_BUFFER* out, const uint8_t* oid, uint32_t oidLen,
                const uint8_t* payload, uint32_t payloadLen);

//slice mechTypeList and mechToken from NegTokenInit
BOOL DgSpnegoSliceInit(const uint8_t* gss, uint32_t len,
                        DG_BUFFER* mechListDer, DG_BUFFER* mechToken);

//build NegTokenResp
BOOL DgSpnegoBuildResp(DG_BUFFER* out,
                        SPNEGO_NEGSTATE negState,
                        const uint8_t* mechOid, uint32_t mechOidLen,
                        const uint8_t* responseToken, uint32_t responseTokenLen,
                        const uint8_t* mechListMIC, uint32_t mechListMICLen);

//build complete SPNEGO GSS token with NegTokenResp
BOOL DgSpnegoBuildGssResp(DG_BUFFER* out,
                           SPNEGO_NEGSTATE negState,
                           const uint8_t* mechOid, uint32_t mechOidLen,
                           const uint8_t* responseToken, uint32_t responseTokenLen,
                           const uint8_t* mechListMIC, uint32_t mechListMICLen);

#endif 
