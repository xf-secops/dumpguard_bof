//dg_api.h - Dynamic API Resolution for DumpGuard BOF
#ifndef DG_API_H
#define DG_API_H

#include "dg_types.h"

#ifdef BOF
#include "beacon.h"
#endif


//API Context - Holds resolved function pointers

typedef struct _DG_API_CONTEXT {
    //module handles
    HMODULE hSecur32;
    HMODULE hSspiCli;
    HMODULE hNtdll;
    HMODULE hCryptdll;
    HMODULE hBCrypt;
    HMODULE hWs2_32;
    HMODULE hAdvapi32;
    HMODULE hMsasn1;

    //SSPI functions
    PFN_AcquireCredentialsHandleW pAcquireCredentialsHandleW;
    PFN_InitializeSecurityContextW pInitializeSecurityContextW;
    PFN_AcceptSecurityContext pAcceptSecurityContext;
    PFN_FreeContextBuffer pFreeContextBuffer;
    PFN_DeleteSecurityContext pDeleteSecurityContext;
    PFN_FreeCredentialsHandle pFreeCredentialsHandle;
    PFN_QueryContextAttributesW pQueryContextAttributesW;
    PFN_CompleteAuthToken pCompleteAuthToken;

    //cryptdll functions
    PFN_CD_LOCATE_CSYSTEM pCDLocateCSystem;
    PFN_CD_LOCATE_CHECKSUM pCDLocateCheckSum;

    //bCrypt functions
    PFN_BCryptOpenAlgorithmProvider pBCryptOpenAlgorithmProvider;
    PFN_BCryptCloseAlgorithmProvider pBCryptCloseAlgorithmProvider;
    PFN_BCryptGetProperty pBCryptGetProperty;
    PFN_BCryptCreateHash pBCryptCreateHash;
    PFN_BCryptHashData pBCryptHashData;
    PFN_BCryptFinishHash pBCryptFinishHash;
    PFN_BCryptDestroyHash pBCryptDestroyHash;
    PFN_BCryptGenerateSymmetricKey pBCryptGenerateSymmetricKey;
    PFN_BCryptEncrypt pBCryptEncrypt;
    PFN_BCryptDecrypt pBCryptDecrypt;
    PFN_BCryptDestroyKey pBCryptDestroyKey;
    PFN_BCryptSetProperty pBCryptSetProperty;

    //winsock functions
    PFN_WSAStartup pWSAStartup;
    PFN_WSACleanup pWSACleanup;
    PFN_socket pSocket;
    PFN_connect pConnect;
    PFN_send pSend;
    PFN_recv pRecv;
    PFN_closesocket pClosesocket;
    PFN_gethostbyname pGethostbyname;
    PFN_htons pHtons;
    PFN_htonl pHtonl;
    PFN_ntohs pNtohs;
    PFN_ntohl pNtohl;
    PFN_select pSelect;
    PFN_ioctlsocket pIoctlsocket;
    PFN_setsockopt pSetsockopt;

    //kernel32 functions
    void (WINAPI* pGetSystemTime)(LPSYSTEMTIME);
    DWORD (WINAPI* pGetEnvironmentVariableW)(LPCWSTR, LPWSTR, DWORD);
    DWORD (WINAPI* pGetTickCount)(void);

    //LSA functions (for NTLM extraction)
    NTSTATUS (NTAPI* pLsaConnectUntrusted)(PHANDLE);
    NTSTATUS (NTAPI* pLsaLookupAuthenticationPackage)(HANDLE, PLSA_STRING, PULONG);
    NTSTATUS (NTAPI* pLsaCallAuthenticationPackage)(HANDLE, ULONG, PVOID, ULONG, PVOID*, PULONG, PNTSTATUS);
    NTSTATUS (NTAPI* pLsaFreeReturnBuffer)(PVOID);
    NTSTATUS (NTAPI* pLsaDeregisterLogonProcess)(HANDLE);

    //msasn1 functions
    void* pASN1_CreateModule;
    void* pASN1_CloseModule;
    void* pASN1_CreateEncoder;
    void* pASN1_Encode;
    void* pASN1_CloseEncoder;
    void* pASN1_CreateDecoder;
    void* pASN1_Decode;
    void* pASN1_CloseDecoder;
    void* pASN1_FreeEncoded;
    void* pASN1_FreeDecoded;

    //initialization state
    BOOL bInitialized;
    BOOL bWsaStarted;
} DG_API_CONTEXT;

extern DG_API_CONTEXT g_api;


//initialize all API function pointers
BOOL DgApiInit(void);

//cleanup (unload DLLs)
void DgApiCleanup(void);

//initialize SSPI functions
BOOL DgApiInitSspi(void);

//initialize cryptdll functions
BOOL DgApiInitCryptdll(void);

//initialize BCrypt functions
BOOL DgApiInitBCrypt(void);

//initialize Winsock
BOOL DgApiInitWinsock(void);

//initialize LSA functions
BOOL DgApiInitLsa(void);

//initialize msasn1 functions
BOOL DgApiInitMsasn1(void);


//SSPI wrappers
SECURITY_STATUS DgAcquireCredentialsHandleW(
    LPWSTR pszPrincipal,
    LPWSTR pszPackage,
    ULONG fCredentialUse,
    PLUID pLogonId,
    PVOID pAuthData,
    SEC_GET_KEY_FN pGetKeyFn,
    PVOID pvGetKeyArgument,
    PCredHandle phCredential,
    PTimeStamp ptsExpiry);

SECURITY_STATUS DgInitializeSecurityContextW(
    PCredHandle phCredential,
    PCtxtHandle phContext,
    LPWSTR pszTargetName,
    ULONG fContextReq,
    ULONG Reserved1,
    ULONG TargetDataRep,
    PSecBufferDesc pInput,
    ULONG Reserved2,
    PCtxtHandle phNewContext,
    PSecBufferDesc pOutput,
    PULONG pfContextAttr,
    PTimeStamp ptsExpiry);

SECURITY_STATUS DgFreeContextBuffer(PVOID pvContextBuffer);

SECURITY_STATUS DgDeleteSecurityContext(PCtxtHandle phContext);

SECURITY_STATUS DgFreeCredentialsHandle(PCredHandle phCredential);

//cryptdll wrappers
NTSTATUS DgCDLocateCSystem(int32_t etype, KERB_ECRYPT** ppCSystem);
NTSTATUS DgCDLocateCheckSum(int32_t ctype, KERB_CHECKSUM_ENGINE** ppCheckSum);

//bCrypt wrappers
NTSTATUS DgBCryptOpenAlgorithmProvider(BCRYPT_ALG_HANDLE* phAlgorithm, LPCWSTR pszAlgId, LPCWSTR pszImplementation, ULONG dwFlags);
NTSTATUS DgBCryptCloseAlgorithmProvider(BCRYPT_ALG_HANDLE hAlgorithm, ULONG dwFlags);
NTSTATUS DgBCryptGetProperty(BCRYPT_HANDLE hObject, LPCWSTR pszProperty, PUCHAR pbOutput, ULONG cbOutput, ULONG* pcbResult, ULONG dwFlags);
NTSTATUS DgBCryptCreateHash(BCRYPT_ALG_HANDLE hAlgorithm, BCRYPT_HASH_HANDLE* phHash, PUCHAR pbHashObject, ULONG cbHashObject, PUCHAR pbSecret, ULONG cbSecret, ULONG dwFlags);
NTSTATUS DgBCryptHashData(BCRYPT_HASH_HANDLE hHash, PUCHAR pbInput, ULONG cbInput, ULONG dwFlags);
NTSTATUS DgBCryptFinishHash(BCRYPT_HASH_HANDLE hHash, PUCHAR pbOutput, ULONG cbOutput, ULONG dwFlags);
NTSTATUS DgBCryptDestroyHash(BCRYPT_HASH_HANDLE hHash);

//LSA wrappers
NTSTATUS DgLsaConnectUntrusted(PHANDLE LsaHandle);
NTSTATUS DgLsaLookupAuthenticationPackage(HANDLE LsaHandle, PLSA_STRING PackageName, PULONG AuthenticationPackage);
NTSTATUS DgLsaCallAuthenticationPackage(HANDLE LsaHandle, ULONG AuthenticationPackage, PVOID ProtocolSubmitBuffer, ULONG SubmitBufferLength, PVOID* ProtocolReturnBuffer, PULONG ReturnBufferLength, PNTSTATUS ProtocolStatus);
NTSTATUS DgLsaFreeReturnBuffer(PVOID Buffer);

#endif 
