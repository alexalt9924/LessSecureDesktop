#include "client_identity.h"

#include <softpub.h>
#include <wincrypt.h>
#include <wintrust.h>

#include "win_util.h"

namespace lsd {

std::wstring VerifiedPublisher(const std::wstring& path) {
    WINTRUST_FILE_INFO file{sizeof(file)};
    file.pcwszFilePath = path.c_str();
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wtd{sizeof(wtd)};
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.pFile = &file;
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_DISABLE_MD2_MD4;

    std::wstring name;
    if (WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wtd) == ERROR_SUCCESS) {
        CRYPT_PROVIDER_DATA* prov = WTHelperProvDataFromStateData(wtd.hWVTStateData);
        CRYPT_PROVIDER_SGNR* signer = prov ? WTHelperGetProvSignerFromChain(prov, 0, FALSE, 0) : nullptr;
        CRYPT_PROVIDER_CERT* cert = signer ? WTHelperGetProvCertFromChain(signer, 0) : nullptr;
        if (cert && cert->pCert) {
            wchar_t buf[256];
            if (CertGetNameStringW(cert->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, buf,
                                   ARRAYSIZE(buf)) > 1)
                name = buf;
        }
    }
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wtd);
    return name;
}

const wchar_t* IntegrityName(DWORD rid) {
    if (rid >= SECURITY_MANDATORY_SYSTEM_RID) return L"System";
    if (rid >= SECURITY_MANDATORY_HIGH_RID) return L"High";
    if (rid >= SECURITY_MANDATORY_MEDIUM_RID) return L"Medium";
    if (rid >= SECURITY_MANDATORY_LOW_RID) return L"Low";
    return L"Untrusted";
}

std::wstring ClientIdentity::Describe() const {
    return L"pid " + std::to_wstring(pid) + L" '" + imagePath + L"' user " + domain + L"\\" +
           userName + L" (" + userSid + L") session " + std::to_wstring(session) + L", " +
           IntegrityName(integrityRid) + L" integrity";
}

bool IdentifyPipeClient(HANDLE pipe, ClientIdentity& out, std::wstring& error) {
    if (!GetNamedPipeClientProcessId(pipe, &out.pid) ||
        !GetNamedPipeClientSessionId(pipe, &out.session)) {
        error = L"cannot query pipe client: " + ErrorString(GetLastError());
        return false;
    }

    UniqueHandle proc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, out.pid));
    if (proc) {
        wchar_t path[MAX_PATH * 2];
        DWORD len = ARRAYSIZE(path);
        if (QueryFullProcessImageNameW(proc.get(), 0, path, &len)) out.imagePath.assign(path, len);
    }
    if (out.imagePath.empty()) out.imagePath = L"<unknown>";
    else out.publisher = VerifiedPublisher(out.imagePath);

    // Read the caller's token through impersonation (identification level is enough).
    if (!ImpersonateNamedPipeClient(pipe)) {
        error = L"cannot impersonate client: " + ErrorString(GetLastError());
        return false;
    }
    HANDLE rawTok = nullptr;
    BOOL opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &rawTok);
    DWORD openErr = GetLastError();
    RevertToSelf();
    if (!opened) {
        error = L"cannot open client token: " + ErrorString(openErr);
        return false;
    }
    UniqueHandle tok(rawTok);

    alignas(TOKEN_USER) BYTE userBuf[SECURITY_MAX_SID_SIZE + sizeof(TOKEN_USER)];
    DWORD len = 0;
    if (!GetTokenInformation(tok.get(), TokenUser, userBuf, sizeof(userBuf), &len)) {
        error = L"cannot read client user: " + ErrorString(GetLastError());
        return false;
    }
    PSID sid = reinterpret_cast<TOKEN_USER*>(userBuf)->User.Sid;
    out.userSid = SidToString(sid);

    wchar_t name[256], domain[256];
    DWORD nameLen = ARRAYSIZE(name), domainLen = ARRAYSIZE(domain);
    SID_NAME_USE use;
    if (LookupAccountSidW(nullptr, sid, name, &nameLen, domain, &domainLen, &use)) {
        out.userName = name;
        out.domain = domain;
    }

    alignas(TOKEN_MANDATORY_LABEL) BYTE ilBuf[SECURITY_MAX_SID_SIZE + sizeof(TOKEN_MANDATORY_LABEL)];
    if (GetTokenInformation(tok.get(), TokenIntegrityLevel, ilBuf, sizeof(ilBuf), &len)) {
        PSID il = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(ilBuf)->Label.Sid;
        out.integrityRid = *GetSidSubAuthority(il, *GetSidSubAuthorityCount(il) - 1);
    }
    return true;
}

}  // namespace lsd
