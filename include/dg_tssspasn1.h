// dg_tssspasn1.h - TSRequest/TSCredentials ASN.1 Encoding/Decoding
#ifndef DG_TSSSPASN1_H
#define DG_TSSSPASN1_H

#include "dg_types.h"
#include "dg_buffer.h"

//TSRequest encoding

//encode TSRequest to DER
BOOL DgTsEncodeRequest(const TSRequest* req, DG_BUFFER* out);

//encode TSRemoteGuardInnerPacket to DER
BOOL DgTsEncodeRemoteGuardInnerPacket(const TSRemoteGuardInnerPacket* pkt, DG_BUFFER* out);

//tsrequest decoding

//decode TSRequest from DER (allocates structure)
BOOL DgTsDecodeRequest(const uint8_t* data, uint32_t len, TSRequest** ppOut);

//decode TSCredentials from DER
BOOL DgTsDecodeCredentials(const uint8_t* data, uint32_t len, TSCredentials** ppOut);

//decode TSPasswordCreds from DER
BOOL DgTsDecodePasswordCreds(const uint8_t* data, uint32_t len, TSPasswordCreds** ppOut);

//decode TSRemoteGuardCreds from DER
BOOL DgTsDecodeRemoteGuardCreds(const uint8_t* data, uint32_t len, TSRemoteGuardCreds** ppOut);

//decode TSRemoteGuardInnerPacket from DER
BOOL DgTsDecodeRemoteGuardInnerPacket(const uint8_t* data, uint32_t len, TSRemoteGuardInnerPacket** ppOut);

//free decoded TSRequest
void DgTsFreeRequest(TSRequest* req);

//free decoded TSCredentials
void DgTsFreeCredentials(TSCredentials* creds);

//free decoded TSPasswordCreds
void DgTsFreePasswordCreds(TSPasswordCreds* pwd);

//free decoded TSRemoteGuardCreds
void DgTsFreeRemoteGuardCreds(TSRemoteGuardCreds* rg);

//free decoded TSRemoteGuardInnerPacket
void DgTsFreeRemoteGuardInnerPacket(TSRemoteGuardInnerPacket* pkt);

//encode any TS PDU
BOOL DgTsEncodeData(void* pDataStruct, uint32_t dwPdu, DG_BUFFER* out);

//decode any TS PDU
BOOL DgTsDecodeData(const uint8_t* data, uint32_t len, uint32_t dwPdu, void** ppOut);

//free decoded TS PDU
void DgTsFreeDecoded(void* pDataStruct, uint32_t dwPdu);

#endif //dG_TSSSPASN1_H
