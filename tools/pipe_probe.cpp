// PipeProbe — command-line twin of WeakClient's button, for scripted tests.
//
//   PipeProbe.exe [--dev] [--reason <text>] [--secret <name>]
// Prints the status, detail and secret; exit code = AuthStatus value.

#include <windows.h>
#include <cstdio>
#include <cwchar>
#include <io.h>
#include <fcntl.h>

#include "auth_client.h"

int wmain(int argc, wchar_t** argv) {
    _setmode(_fileno(stdout), _O_U8TEXT);
    bool dev = false;
    std::wstring reason = L"PipeProbe test", secret = L"default";
    for (int i = 1; i < argc; ++i) {
        if (_wcsicmp(argv[i], L"--dev") == 0) dev = true;
        else if (_wcsicmp(argv[i], L"--reason") == 0 && i + 1 < argc) reason = argv[++i];
        else if (_wcsicmp(argv[i], L"--secret") == 0 && i + 1 < argc) secret = argv[++i];
    }
    lsd::AuthResult r = lsd::RequestSecureLogin(reason, secret, dev);
    wprintf(L"status: %s\ndetail: %s\nsecret: %s\n", lsd::ToString(r.status), r.detail.c_str(),
            r.secretHex.empty() ? L"<none>" : r.secretHex.c_str());
    return static_cast<int>(r.status);
}
