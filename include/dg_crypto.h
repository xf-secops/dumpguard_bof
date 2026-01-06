//dg_crypto.h - DumpGuard Crypto Layer for BOF
//kerberos encryption, checksums, and CredSSP wrap/unwrap
#ifndef DG_CRYPTO_H
#define DG_CRYPTO_H

#include "beacon.h"
#include "dg_types.h"
#include "dg_buffer.h"


//kerberos Checksum (via cryptdll)

//compute Kerberos checksum over multiple buffers
BOOL DgKrbChecksum(
    KERB_CTYPE ctype,
    KERB_KEY_USAGE keyUsage,
    const uint8_t* key, uint32_t keyLen,
    const uint8_t* const* bufs,
    const uint32_t* lens,
    uint32_t nbufs,
    DG_BUFFER* outChecksum);

//AES HMAC-SHA1-96 signing (returns 20 bytes, first 12 are the checksum)
BOOL DgKrbSign(
    int etype,
    const uint8_t* key, uint32_t keyLen,
    KERB_KEY_USAGE keyUsage,
    const uint8_t* data1, uint32_t len1,
    const uint8_t* data2, uint32_t len2,
    uint8_t out20[20]);


//SPNEGO MIC (RFC4121)

//build SPNEGO MechListMIC token (28 bytes: 16-byte header + 12-byte checksum)
BOOL DgSpnegoMakeMic(
    int etype,
    const uint8_t* acceptorSubkey, uint32_t keyLen,
    uint64_t seqNoBE,
    const uint8_t* mechlistDer, uint32_t mechlistLen,
    DG_BUFFER* micTokenOut);


//SHA-256 (via BCrypt)

//compute SHA-256 hash
BOOL DgSha256(const uint8_t* data, uint32_t len, DG_BUFFER* out32);


//CredSSP Binding Hash

//calculate binding hash: SHA256(label || client_nonce || cert_pubkey)
//isClient: TRUE for client-to-server, FALSE for server-to-client
BOOL DgCredsspBindingHash(
    const uint8_t* clientNonce, uint32_t nonceLen,
    const uint8_t* certPubkey, uint32_t pubkeyLen,
    BOOL isClient,
    DG_BUFFER* outHash);


//CredSSP Context Management

//set the CredSSP encryption context (etype and key)
BOOL DgCredsspSetContext(int etype, const uint8_t* key, uint32_t keyLen);

//initialize sequence number
void DgCredsspInitSeq(uint64_t seq);

//get current sequence number
uint64_t DgCredsspGetSeq(void);


//credSSP Wrap/Unwrap (GSS-API style)

//generic wrap: encrypt plaintext to GSS wrap token
BOOL DgCredsspWrap(const DG_BUFFER* plain, DG_BUFFER* tokenOut);

//generic unwrap: decrypt GSS wrap token to plaintext
BOOL DgCredsspUnwrap(const DG_BUFFER* token, DG_BUFFER* plainOut);


//CredSSP PubKeyAuth Handling

//decrypt PubKeyAuth from client (returns 32-byte binding hash)
BOOL DgCredsspDecryptPubKeyAuth(
    int etype,
    const uint8_t* key, uint32_t keyLen,
    const uint8_t* cipher, uint32_t cipherLen,
    DG_BUFFER* plainOut);

//encrypt PubKeyAuth reply (server to client)
BOOL DgCredsspEncryptPubKeyAuthReply(
    int etype,
    const uint8_t* key, uint32_t keyLen,
    const uint8_t* serverBindingHash,  // 32 bytes
    DG_BUFFER* cipherOut);


//credssp AuthInfo Handling

//decrypt AuthInfo (TSCredentials DER)
BOOL DgCredsspDecryptAuthInfo(
    int etype,
    const uint8_t* key, uint32_t keyLen,
    const uint8_t* cipher, uint32_t cipherLen,
    DG_BUFFER* plainOut);


//transform seal buffer (encrypt or decrypt)
BOOL DgCredsspTransformSealBuffer(
    int plainEtype,
    const uint8_t* key, uint32_t keyLen,
    KERB_KEY_USAGE keyUsage,
    const uint8_t* confIn, uint32_t confLen,
    const uint8_t* dataIn, uint32_t dataLen,
    const uint8_t* hdrIn, uint32_t hdrLen,
    BOOL encrypt,
    DG_BUFFER* confOut,
    DG_BUFFER* dataOut,
    DG_BUFFER* hdrOut);

#endif //dG_CRYPTO_H
