//dg_krb5asn1.h - Kerberos ASN.1 Encoding/Decoding
#ifndef DG_KRB5ASN1_H
#define DG_KRB5ASN1_H

#include "dg_types.h"
#include "dg_buffer.h"


//kerberos structure encoders

//encode PrincipalName
BOOL DgKrbEncodePrincipalName(const KERB_PRINCIPAL_NAME* pn, DG_BUFFER* out);

//encode EncryptedData
BOOL DgKrbEncodeEncryptedData(const KERB_ENCRYPTED_DATA* ed, DG_BUFFER* out);

//encode Ticket
BOOL DgKrbEncodeTicket(const KERB_TICKET* tkt, DG_BUFFER* out);

//encode PA-DATA
BOOL DgKrbEncodePaData(const KERB_PA_DATA* pa, DG_BUFFER* out);

//encode EncryptionKey
BOOL DgKrbEncodeEncryptionKey(const KERB_ENCRYPTION_KEY_ASN1* key, DG_BUFFER* out);

// ============================================================
//pDU Encoders
// ============================================================

//encode PA-PAC-REQUEST (PDU 39)
BOOL DgKrbEncodePaPacRequest(const KERB_PA_PAC_REQUEST* req, DG_BUFFER* out);

//encode PA-ENC-TS-ENC (PDU 13)
BOOL DgKrbEncodeEncryptedTimestamp(const KERB_ENCRYPTED_TIMESTAMP* ts, DG_BUFFER* out);

//encode AS-REQ (PDU 97)
BOOL DgKrbEncodeAsRequest(const KERB_KDC_REQUEST* req, DG_BUFFER* out);

//encode TGT-REP (PDU 77)
BOOL DgKrbEncodeTgtReply(const KERB_TGT_REPLY* rep, DG_BUFFER* out);

//encode EncAPRepPart (PDU 26)
BOOL DgKrbEncodeEncryptedApReply(const KERB_ENCRYPTED_AP_REPLY* rep, DG_BUFFER* out);

//encode AP-REP (PDU 25)
BOOL DgKrbEncodeApReply(const KERB_AP_REPLY* rep, DG_BUFFER* out);

// ============================================================
//pDU Decoders
// ============================================================

//decode KRB-ERROR (PDU 33)
BOOL DgKrbDecodeError(const uint8_t* data, uint32_t len, KERB_ERROR** ppOut);

//decode TGT-REQ (PDU 76)
BOOL DgKrbDecodeTgtRequest(const uint8_t* data, uint32_t len, KERB_TGT_REQUEST** ppOut);

//decode AP-REQ (PDU 23)
BOOL DgKrbDecodeApRequest(const uint8_t* data, uint32_t len, KERB_AP_REQUEST** ppOut);

//decode AS-REP (PDU 82)
BOOL DgKrbDecodeAsReply(const uint8_t* data, uint32_t len, KERB_KDC_REPLY** ppOut);

//decode EncASRepPart (PDU 84)
BOOL DgKrbDecodeEncryptedAsReply(const uint8_t* data, uint32_t len, KERB_ENCRYPTED_KDC_REPLY** ppOut);

//decode EncTicketPart (PDU 79)
BOOL DgKrbDecodeEncryptedTicket(const uint8_t* data, uint32_t len, KERB_ENCRYPTED_TICKET** ppOut);

//decode Authenticator (PDU 24)
BOOL DgKrbDecodeAuthenticator(const uint8_t* data, uint32_t len, KERB_AUTHENTICATOR** ppOut);

//memory Management

//free decoded structures
void DgKrbFreeError(KERB_ERROR* err);
void DgKrbFreeTgtRequest(KERB_TGT_REQUEST* req);
void DgKrbFreeApRequest(KERB_AP_REQUEST* req);
void DgKrbFreeAsReply(KERB_KDC_REPLY* rep);
void DgKrbFreeEncryptedAsReply(KERB_ENCRYPTED_KDC_REPLY* rep);
void DgKrbFreeEncryptedTicket(KERB_ENCRYPTED_TICKET* tkt);
void DgKrbFreeAuthenticator(KERB_AUTHENTICATOR* auth);

//generic API (matches original KerbEncodeData/KerbDecodeData)

BOOL DgKrbEncodeData(const void* pDataStruct, uint32_t dwPdu, DG_BUFFER* out);
BOOL DgKrbDecodeData(const uint8_t* data, uint32_t len, uint32_t dwPdu, void** ppOut);
void DgKrbFreeDecoded(void* pDataStruct, uint32_t dwPdu);

#endif 
