// dg_spnegoasn1.h - SPNEGO Token Encoding/Decoding
#ifndef DG_SPNEGOASN1_H
#define DG_SPNEGOASN1_H

#include "dg_types.h"
#include "dg_buffer.h"

//SPNEGO Token Encoding

//encode NegTokenInit to DER
BOOL DgSpnegoEncodeNegTokenInit(const NegTokenInit* nt, DG_BUFFER* out);

//encode NegTokenInit2 to DER
BOOL DgSpnegoEncodeNegTokenInit2(const NegTokenInit2* nt, DG_BUFFER* out);

//encode NegTokenTarg to DER
BOOL DgSpnegoEncodeNegTokenTarg(const NegTokenTarg* nt, DG_BUFFER* out);

//encode NegotiationToken (wrapper with CHOICE tag)
BOOL DgSpnegoEncodeNegotiationToken(const NegotiationToken* tok, DG_BUFFER* out);

//SPNEGO Token Decoding

//decode InitialNegToken from DER
BOOL DgSpnegoDecodeInitialNegToken(const uint8_t* data, uint32_t len, InitialNegToken** ppOut);

//decode NegotiationToken from DER
BOOL DgSpnegoDecodeNegotiationToken(const uint8_t* data, uint32_t len, NegotiationToken** ppOut);

//memory Management

//free decoded SPNEGO structures
void DgSpnegoFreeInitialNegToken(InitialNegToken* t);
void DgSpnegoFreeNegotiationToken(NegotiationToken* t);

//generic API (matches original SpnegoEncodeData/SpnegoDecodeData)


BOOL DgSpnegoEncodeData(void* pDataStruct, uint32_t dwPdu, DG_BUFFER* out);
BOOL DgSpnegoDecodeData(const uint8_t* data, uint32_t len, uint32_t dwPdu, void** ppOut);
void DgSpnegoFreeDecoded(void* pDataStruct, uint32_t dwPdu);

#endif //dG_SPNEGOASN1_H
