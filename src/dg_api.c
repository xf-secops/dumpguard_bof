//dg_api.c - api resolution stuff
#include "dg_api.h"

#ifdef BOF
#include "beacon.h"
#endif

//global api context
DG_API_CONTEXT g_api = {0};

//get module handle or load it
static HMODULE DgGetModule(const char* name) {
#ifdef BOF
    HMODULE h = GetModuleHandleA(name);
    if (!h) h = LoadLibraryA(name);
    return h;
#else
    HMODULE h = GetModuleHandleA(name);
    if (!h) h = LoadLibraryA(name);
    return h;
#endif
}

//init all apis
BOOL DgApiInit(void) {
    BeaconPrintf(CALLBACK_OUTPUT, "[DG] DgApiInit: bInitialized=%d", g_api.bInitialized);

    //bof mode globals may not be zero-init, always reinit
#ifdef BOF
    //force reinit in bof
    MSVCRT$memset(&g_api, 0, sizeof(g_api));
#else
    if (g_api.bInitialized) return TRUE;
#endif

    BeaconPrintf(CALLBACK_OUTPUT, "[DG] DgApiInit: initializing subsystems");

    //init subsystems
    if (!DgApiInitSspi()) {
        BeaconPrintf(CALLBACK_ERROR, "[DG] Failed to init SSPI");
        return FALSE;
    }

    if (!DgApiInitCryptdll()) {
        BeaconPrintf(CALLBACK_ERROR, "[DG] Failed to init cryptdll\n");
        return FALSE;
    }

    if (!DgApiInitLsa()) {
        BeaconPrintf(CALLBACK_ERROR, "[DG] Failed to init LSA\n");
        return FALSE;
    }

    //bcrypt and winsock optional, dont fail
    DgApiInitBCrypt();
    DgApiInitWinsock();

    //kernel32 funcs
    HMODULE hKernel32 = DgGetModule("kernel32.dll");
    if (hKernel32) {
        g_api.pGetSystemTime = (void (WINAPI*)(LPSYSTEMTIME))
            GetProcAddress(hKernel32, "GetSystemTime");
        g_api.pGetEnvironmentVariableW = (DWORD (WINAPI*)(LPCWSTR, LPWSTR, DWORD))
            GetProcAddress(hKernel32, "GetEnvironmentVariableW");
        g_api.pGetTickCount = (DWORD (WINAPI*)(void))
            GetProcAddress(hKernel32, "GetTickCount");
    }

    g_api.bInitialized = TRUE;
    return TRUE;
}

void DgApiCleanup(void) {
    if (g_api.bWsaStarted && g_api.pWSACleanup) {
        g_api.pWSACleanup();
        g_api.bWsaStarted = FALSE;
    }

    //dont unload system dlls in bof, just clear context
    g_api.bInitialized = FALSE;
}

//sspi init
BOOL DgApiInitSspi(void) {
    BeaconPrintf(CALLBACK_OUTPUT, "[DG] DgApiInitSspi: start, g_api=%p", &g_api);

    //try secur32 first, then sspicli
    g_api.hSecur32 = DgGetModule("secur32.dll");
    BeaconPrintf(CALLBACK_OUTPUT, "[DG] hSecur32=%p", g_api.hSecur32);

    if (!g_api.hSecur32) {
        g_api.hSspiCli = DgGetModule("sspicli.dll");
        BeaconPrintf(CALLBACK_OUTPUT, "[DG] hSspiCli=%p", g_api.hSspiCli);
        if (!g_api.hSspiCli) return FALSE;
    }

    HMODULE hMod = g_api.hSecur32 ? g_api.hSecur32 : g_api.hSspiCli;
    BeaconPrintf(CALLBACK_OUTPUT, "[DG] Using module=%p", hMod);

    g_api.pAcquireCredentialsHandleW = (PFN_AcquireCredentialsHandleW)
        GetProcAddress(hMod, "AcquireCredentialsHandleW");
    BeaconPrintf(CALLBACK_OUTPUT, "[DG] Resolved AcquireCredentialsHandleW=%p", g_api.pAcquireCredentialsHandleW);

    g_api.pInitializeSecurityContextW = (PFN_InitializeSecurityContextW)
        GetProcAddress(hMod, "InitializeSecurityContextW");
    g_api.pAcceptSecurityContext = (PFN_AcceptSecurityContext)
        GetProcAddress(hMod, "AcceptSecurityContext");
    g_api.pFreeContextBuffer = (PFN_FreeContextBuffer)
        GetProcAddress(hMod, "FreeContextBuffer");
    g_api.pDeleteSecurityContext = (PFN_DeleteSecurityContext)
        GetProcAddress(hMod, "DeleteSecurityContext");
    g_api.pFreeCredentialsHandle = (PFN_FreeCredentialsHandle)
        GetProcAddress(hMod, "FreeCredentialsHandle");
    g_api.pQueryContextAttributesW = (PFN_QueryContextAttributesW)
        GetProcAddress(hMod, "QueryContextAttributesW");
    g_api.pCompleteAuthToken = (PFN_CompleteAuthToken)
        GetProcAddress(hMod, "CompleteAuthToken");

    //minimum required funcs
    if (!g_api.pAcquireCredentialsHandleW ||
        !g_api.pInitializeSecurityContextW ||
        !g_api.pFreeContextBuffer) {
        BeaconPrintf(CALLBACK_ERROR, "[DG] SSPI functions not resolved!");
        return FALSE;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "[DG] SSPI init OK");
    return TRUE;
}

//cryptdll init
BOOL DgApiInitCryptdll(void) {
    g_api.hCryptdll = DgGetModule("cryptdll.dll");
    if (!g_api.hCryptdll) return FALSE;

    g_api.pCDLocateCSystem = (PFN_CD_LOCATE_CSYSTEM)
        GetProcAddress(g_api.hCryptdll, "CDLocateCSystem");
    g_api.pCDLocateCheckSum = (PFN_CD_LOCATE_CHECKSUM)
        GetProcAddress(g_api.hCryptdll, "CDLocateCheckSum");

    if (!g_api.pCDLocateCSystem || !g_api.pCDLocateCheckSum) {
        return FALSE;
    }

    return TRUE;
}

//bcrypt init
BOOL DgApiInitBCrypt(void) {
    g_api.hBCrypt = DgGetModule("bcrypt.dll");
    if (!g_api.hBCrypt) return FALSE;

    g_api.pBCryptOpenAlgorithmProvider = (PFN_BCryptOpenAlgorithmProvider)
        GetProcAddress(g_api.hBCrypt, "BCryptOpenAlgorithmProvider");
    g_api.pBCryptCloseAlgorithmProvider = (PFN_BCryptCloseAlgorithmProvider)
        GetProcAddress(g_api.hBCrypt, "BCryptCloseAlgorithmProvider");
    g_api.pBCryptGetProperty = (PFN_BCryptGetProperty)
        GetProcAddress(g_api.hBCrypt, "BCryptGetProperty");
    g_api.pBCryptCreateHash = (PFN_BCryptCreateHash)
        GetProcAddress(g_api.hBCrypt, "BCryptCreateHash");
    g_api.pBCryptHashData = (PFN_BCryptHashData)
        GetProcAddress(g_api.hBCrypt, "BCryptHashData");
    g_api.pBCryptFinishHash = (PFN_BCryptFinishHash)
        GetProcAddress(g_api.hBCrypt, "BCryptFinishHash");
    g_api.pBCryptDestroyHash = (PFN_BCryptDestroyHash)
        GetProcAddress(g_api.hBCrypt, "BCryptDestroyHash");
    g_api.pBCryptGenerateSymmetricKey = (PFN_BCryptGenerateSymmetricKey)
        GetProcAddress(g_api.hBCrypt, "BCryptGenerateSymmetricKey");
    g_api.pBCryptEncrypt = (PFN_BCryptEncrypt)
        GetProcAddress(g_api.hBCrypt, "BCryptEncrypt");
    g_api.pBCryptDecrypt = (PFN_BCryptDecrypt)
        GetProcAddress(g_api.hBCrypt, "BCryptDecrypt");
    g_api.pBCryptDestroyKey = (PFN_BCryptDestroyKey)
        GetProcAddress(g_api.hBCrypt, "BCryptDestroyKey");
    g_api.pBCryptSetProperty = (PFN_BCryptSetProperty)
        GetProcAddress(g_api.hBCrypt, "BCryptSetProperty");

    return g_api.pBCryptOpenAlgorithmProvider != NULL;
}

//winsock init
BOOL DgApiInitWinsock(void) {
    g_api.hWs2_32 = DgGetModule("ws2_32.dll");
    if (!g_api.hWs2_32) return FALSE;

    g_api.pWSAStartup = (PFN_WSAStartup)GetProcAddress(g_api.hWs2_32, "WSAStartup");
    g_api.pWSACleanup = (PFN_WSACleanup)GetProcAddress(g_api.hWs2_32, "WSACleanup");
    g_api.pSocket = (PFN_socket)GetProcAddress(g_api.hWs2_32, "socket");
    g_api.pConnect = (PFN_connect)GetProcAddress(g_api.hWs2_32, "connect");
    g_api.pSend = (PFN_send)GetProcAddress(g_api.hWs2_32, "send");
    g_api.pRecv = (PFN_recv)GetProcAddress(g_api.hWs2_32, "recv");
    g_api.pClosesocket = (PFN_closesocket)GetProcAddress(g_api.hWs2_32, "closesocket");
    g_api.pGethostbyname = (PFN_gethostbyname)GetProcAddress(g_api.hWs2_32, "gethostbyname");
    g_api.pHtons = (PFN_htons)GetProcAddress(g_api.hWs2_32, "htons");
    g_api.pHtonl = (PFN_htonl)GetProcAddress(g_api.hWs2_32, "htonl");
    g_api.pNtohs = (PFN_ntohs)GetProcAddress(g_api.hWs2_32, "ntohs");
    g_api.pNtohl = (PFN_ntohl)GetProcAddress(g_api.hWs2_32, "ntohl");
    g_api.pSelect = (PFN_select)GetProcAddress(g_api.hWs2_32, "select");
    g_api.pIoctlsocket = (PFN_ioctlsocket)GetProcAddress(g_api.hWs2_32, "ioctlsocket");
    g_api.pSetsockopt = (PFN_setsockopt)GetProcAddress(g_api.hWs2_32, "setsockopt");

    if (!g_api.pWSAStartup || !g_api.pSocket) return FALSE;

    //init winsock
    WSADATA wsaData;
    if (g_api.pWSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        return FALSE;
    }
    g_api.bWsaStarted = TRUE;

    return TRUE;
}

//lsa init
BOOL DgApiInitLsa(void) {
    g_api.hNtdll = DgGetModule("ntdll.dll");
    if (!g_api.hNtdll) return FALSE;

    //try secur32 first for lsa funcs
    HMODULE hLsa = g_api.hSecur32;
    if (!hLsa) hLsa = DgGetModule("secur32.dll");

    if (hLsa) {
        g_api.pLsaConnectUntrusted = (NTSTATUS (NTAPI*)(PHANDLE))
            GetProcAddress(hLsa, "LsaConnectUntrusted");
        g_api.pLsaLookupAuthenticationPackage = (NTSTATUS (NTAPI*)(HANDLE, PLSA_STRING, PULONG))
            GetProcAddress(hLsa, "LsaLookupAuthenticationPackage");
        g_api.pLsaCallAuthenticationPackage = (NTSTATUS (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PVOID*, PULONG, PNTSTATUS))
            GetProcAddress(hLsa, "LsaCallAuthenticationPackage");
        g_api.pLsaFreeReturnBuffer = (NTSTATUS (NTAPI*)(PVOID))
            GetProcAddress(hLsa, "LsaFreeReturnBuffer");
        g_api.pLsaDeregisterLogonProcess = (NTSTATUS (NTAPI*)(HANDLE))
            GetProcAddress(hLsa, "LsaDeregisterLogonProcess");
    }

    if (!g_api.pLsaConnectUntrusted || !g_api.pLsaCallAuthenticationPackage) {
        return FALSE;
    }

    return TRUE;
}

//msasn1 init 
BOOL DgApiInitMsasn1(void) {
    g_api.hMsasn1 = DgGetModule("msasn1.dll");
    if (!g_api.hMsasn1) return FALSE;

    g_api.pASN1_CreateModule = GetProcAddress(g_api.hMsasn1, "ASN1_CreateModule");
    g_api.pASN1_CloseModule = GetProcAddress(g_api.hMsasn1, "ASN1_CloseModule");
    g_api.pASN1_CreateEncoder = GetProcAddress(g_api.hMsasn1, "ASN1_CreateEncoder");
    g_api.pASN1_Encode = GetProcAddress(g_api.hMsasn1, "ASN1_Encode");
    g_api.pASN1_CloseEncoder = GetProcAddress(g_api.hMsasn1, "ASN1_CloseEncoder");
    g_api.pASN1_CreateDecoder = GetProcAddress(g_api.hMsasn1, "ASN1_CreateDecoder");
    g_api.pASN1_Decode = GetProcAddress(g_api.hMsasn1, "ASN1_Decode");
    g_api.pASN1_CloseDecoder = GetProcAddress(g_api.hMsasn1, "ASN1_CloseDecoder");
    g_api.pASN1_FreeEncoded = GetProcAddress(g_api.hMsasn1, "ASN1_FreeEncoded");
    g_api.pASN1_FreeDecoded = GetProcAddress(g_api.hMsasn1, "ASN1_FreeDecoded");

    return g_api.pASN1_CreateModule != NULL;
}

//sspi wrappers
SECURITY_STATUS DgAcquireCredentialsHandleW(
    LPWSTR pszPrincipal,
    LPWSTR pszPackage,
    ULONG fCredentialUse,
    PLUID pLogonId,
    PVOID pAuthData,
    SEC_GET_KEY_FN pGetKeyFn,
    PVOID pvGetKeyArgument,
    PCredHandle phCredential,
    PTimeStamp ptsExpiry)
{
    if (!g_api.pAcquireCredentialsHandleW) return SEC_E_UNSUPPORTED_FUNCTION;
    return g_api.pAcquireCredentialsHandleW(
        pszPrincipal, pszPackage, fCredentialUse, pLogonId,
        pAuthData, pGetKeyFn, pvGetKeyArgument, phCredential, ptsExpiry);
}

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
    PTimeStamp ptsExpiry)
{
    if (!g_api.pInitializeSecurityContextW) return SEC_E_UNSUPPORTED_FUNCTION;
    return g_api.pInitializeSecurityContextW(
        phCredential, phContext, pszTargetName, fContextReq,
        Reserved1, TargetDataRep, pInput, Reserved2,
        phNewContext, pOutput, pfContextAttr, ptsExpiry);
}

SECURITY_STATUS DgFreeContextBuffer(PVOID pvContextBuffer) {
    if (!g_api.pFreeContextBuffer) return SEC_E_UNSUPPORTED_FUNCTION;
    return g_api.pFreeContextBuffer(pvContextBuffer);
}

SECURITY_STATUS DgDeleteSecurityContext(PCtxtHandle phContext) {
    if (!g_api.pDeleteSecurityContext) return SEC_E_UNSUPPORTED_FUNCTION;
    return g_api.pDeleteSecurityContext(phContext);
}

SECURITY_STATUS DgFreeCredentialsHandle(PCredHandle phCredential) {
    if (!g_api.pFreeCredentialsHandle) return SEC_E_UNSUPPORTED_FUNCTION;
    return g_api.pFreeCredentialsHandle(phCredential);
}

//cryptdll wrappers
NTSTATUS DgCDLocateCSystem(int32_t etype, KERB_ECRYPT** ppCSystem) {
    if (!g_api.pCDLocateCSystem) return STATUS_NOT_SUPPORTED;
    return g_api.pCDLocateCSystem(etype, ppCSystem);
}

NTSTATUS DgCDLocateCheckSum(int32_t ctype, KERB_CHECKSUM_ENGINE** ppCheckSum) {
    if (!g_api.pCDLocateCheckSum) return STATUS_NOT_SUPPORTED;
    return g_api.pCDLocateCheckSum(ctype, ppCheckSum);
}

//lsa wrappers
NTSTATUS DgLsaConnectUntrusted(PHANDLE LsaHandle) {
    if (!g_api.pLsaConnectUntrusted) return STATUS_NOT_SUPPORTED;
    return g_api.pLsaConnectUntrusted(LsaHandle);
}

NTSTATUS DgLsaLookupAuthenticationPackage(HANDLE LsaHandle, PLSA_STRING PackageName, PULONG AuthenticationPackage) {
    if (!g_api.pLsaLookupAuthenticationPackage) return STATUS_NOT_SUPPORTED;
    return g_api.pLsaLookupAuthenticationPackage(LsaHandle, PackageName, AuthenticationPackage);
}

NTSTATUS DgLsaCallAuthenticationPackage(
    HANDLE LsaHandle,
    ULONG AuthenticationPackage,
    PVOID ProtocolSubmitBuffer,
    ULONG SubmitBufferLength,
    PVOID* ProtocolReturnBuffer,
    PULONG ReturnBufferLength,
    PNTSTATUS ProtocolStatus)
{
    if (!g_api.pLsaCallAuthenticationPackage) return STATUS_NOT_SUPPORTED;
    return g_api.pLsaCallAuthenticationPackage(
        LsaHandle, AuthenticationPackage, ProtocolSubmitBuffer,
        SubmitBufferLength, ProtocolReturnBuffer, ReturnBufferLength, ProtocolStatus);
}

NTSTATUS DgLsaFreeReturnBuffer(PVOID Buffer) {
    if (!g_api.pLsaFreeReturnBuffer) return STATUS_NOT_SUPPORTED;
    return g_api.pLsaFreeReturnBuffer(Buffer);
}

//bcrypt wrappers
NTSTATUS DgBCryptOpenAlgorithmProvider(
    BCRYPT_ALG_HANDLE* phAlgorithm,
    LPCWSTR pszAlgId,
    LPCWSTR pszImplementation,
    ULONG dwFlags)
{
    if (!g_api.pBCryptOpenAlgorithmProvider) return STATUS_NOT_SUPPORTED;
    return g_api.pBCryptOpenAlgorithmProvider(phAlgorithm, pszAlgId, pszImplementation, dwFlags);
}

NTSTATUS DgBCryptCloseAlgorithmProvider(BCRYPT_ALG_HANDLE hAlgorithm, ULONG dwFlags) {
    if (!g_api.pBCryptCloseAlgorithmProvider) return STATUS_NOT_SUPPORTED;
    return g_api.pBCryptCloseAlgorithmProvider(hAlgorithm, dwFlags);
}

NTSTATUS DgBCryptGetProperty(
    BCRYPT_HANDLE hObject,
    LPCWSTR pszProperty,
    PUCHAR pbOutput,
    ULONG cbOutput,
    ULONG* pcbResult,
    ULONG dwFlags)
{
    if (!g_api.pBCryptGetProperty) return STATUS_NOT_SUPPORTED;
    return g_api.pBCryptGetProperty(hObject, pszProperty, pbOutput, cbOutput, pcbResult, dwFlags);
}

NTSTATUS DgBCryptCreateHash(
    BCRYPT_ALG_HANDLE hAlgorithm,
    BCRYPT_HASH_HANDLE* phHash,
    PUCHAR pbHashObject,
    ULONG cbHashObject,
    PUCHAR pbSecret,
    ULONG cbSecret,
    ULONG dwFlags)
{
    if (!g_api.pBCryptCreateHash) return STATUS_NOT_SUPPORTED;
    return g_api.pBCryptCreateHash(hAlgorithm, phHash, pbHashObject, cbHashObject, pbSecret, cbSecret, dwFlags);
}

NTSTATUS DgBCryptHashData(BCRYPT_HASH_HANDLE hHash, PUCHAR pbInput, ULONG cbInput, ULONG dwFlags) {
    if (!g_api.pBCryptHashData) return STATUS_NOT_SUPPORTED;
    return g_api.pBCryptHashData(hHash, pbInput, cbInput, dwFlags);
}

NTSTATUS DgBCryptFinishHash(BCRYPT_HASH_HANDLE hHash, PUCHAR pbOutput, ULONG cbOutput, ULONG dwFlags) {
    if (!g_api.pBCryptFinishHash) return STATUS_NOT_SUPPORTED;
    return g_api.pBCryptFinishHash(hHash, pbOutput, cbOutput, dwFlags);
}

NTSTATUS DgBCryptDestroyHash(BCRYPT_HASH_HANDLE hHash) {
    if (!g_api.pBCryptDestroyHash) return STATUS_NOT_SUPPORTED;
    return g_api.pBCryptDestroyHash(hHash);
}
