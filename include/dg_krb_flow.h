//dg_krb_flow.h - Kerberos AS-REQ/AS-REP flow for BOF
//handles authentication exchange with KDC
#ifndef DG_KRB_FLOW_H
#define DG_KRB_FLOW_H

#include "beacon.h"
#include "dg_types.h"
#include "dg_buffer.h"


//AS-REQ Result

typedef enum _AS_REQ_RESULT_KIND {
    ASREQ_SUCCESS = 0,
    ASREQ_KERB_ERROR,
    ASREQ_NET_ERROR,
    ASREQ_ENCODE_ERROR
} AS_REQ_RESULT_KIND;

typedef struct _AS_REQ_RESULT {
    AS_REQ_RESULT_KIND kind;
    int kerbErrorCode;
    DG_BUFFER rawRepDer;      //raw AS-REP DER
    wchar_t saltUsed[256];    //salt used for key derivation
} AS_REQ_RESULT;


//AS-REP Processing Output

typedef struct _AS_REP_OUTPUT {
    int sessionEtype;           //session key encryption type
    DG_BUFFER sessionKey;       //session key bytes
    DG_BUFFER ticketDer;        //tGT in DER format
    DG_BUFFER encPartPlain;     //decrypted enc-part
} AS_REP_OUTPUT;


//KDC Network Communication

//send request to KDC over UDP, fallback to TCP
BOOL DgKdcSendRequest(
    const DG_BUFFER* request,
    const wchar_t* kdcHost,      //nULL = use LOGONSERVER
    DG_BUFFER* response);

//send request to KDC over TCP only
BOOL DgKdcSendRequestTcp(
    const DG_BUFFER* request,
    const wchar_t* kdcHost,
    DG_BUFFER* response);


//AS-REQ Building

//build and send AS-REQ with PA-ENC-TIMESTAMP
//returns AS-REP on success, error info on failure
BOOL DgKrbProbeAsReq(
    const wchar_t* realm,
    const wchar_t* username,
    const wchar_t* password,
    const wchar_t* kdcOverride,    //nULL = use LOGONSERVER
    BOOL includePac,
    AS_REQ_RESULT* result);

//build salt string for password-to-key derivation
//returns length of salt (not including null terminator)
uint32_t DgKrbBuildSalt(
    const wchar_t* realm,
    const wchar_t* username,
    wchar_t* saltOut,           //must be at least 512 chars
    uint32_t saltOutCap);

//AS-REP Processing

//process AS-REP: extract ticket, decrypt enc-part, get session key
BOOL DgKrbProcessAsRep(
    const DG_BUFFER* asrepDer,
    const wchar_t* password,
    const wchar_t* salt,
    AS_REP_OUTPUT* output);

//parse AS-REP to extract ticket and enc-part cipher
BOOL DgKrbPeelAsRep(
    const DG_BUFFER* asrepDer,
    DG_BUFFER* ticketDer,
    int* encEtype,
    DG_BUFFER* encCipher);

//extract session key from decrypted EncASRepPart
BOOL DgKrbExtractSessionKey(
    const DG_BUFFER* encPartPlain,
    int* sessEtype,
    DG_BUFFER* sessKey);

//password-to-Key Derivation (via cryptdll)

//derive key from password using cryptdll HashPassword
BOOL DgKrbHashPassword(
    int etype,
    const wchar_t* password,
    const wchar_t* salt,
    int iterations,
    DG_BUFFER* keyOut);

//kerberos encryption/decryption (via cryptdll)

//encrypt plaintext using Kerberos etype
BOOL DgKrbEncrypt(
    int etype,
    KERB_KEY_USAGE keyUsage,
    const DG_BUFFER* key,
    const DG_BUFFER* plain,
    DG_BUFFER* cipher);

//decrypt ciphertext using Kerberos etype
BOOL DgKrbDecrypt(
    int etype,
    KERB_KEY_USAGE keyUsage,
    const DG_BUFFER* key,
    const DG_BUFFER* cipher,
    DG_BUFFER* plain);

//global State for U2U Acceptor

//store session key for U2U acceptor use
void DgKrbSetU2UAcceptorKey(int etype, const uint8_t* key, uint32_t keyLen);

//get stored U2U acceptor key
BOOL DgKrbGetU2UAcceptorKey(int* etype, DG_BUFFER* key);

//cleanup

void DgKrbFreeAsReqResult(AS_REQ_RESULT* result);
void DgKrbFreeAsRepOutput(AS_REP_OUTPUT* output);

#endif //dG_KRB_FLOW_H
