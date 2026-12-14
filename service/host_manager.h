// Launches a fresh LsdSecureHost.exe (SYSTEM, in the requesting user's session) for
// each prompt, talks to it over a private pipe whose client end only the host
// inherits, and makes sure it is gone afterwards. Nothing is kept running between
// prompts.
#pragma once

#include <windows.h>
#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <string>

#include "protocol.h"
#include "win_util.h"

namespace lsd {

struct HostInstance {
    ULONG session = 0;
    DWORD pid = 0;
    UniqueHandle process;
    UniqueHandle channel;  // server end of the private pipe
    UniqueHandle dead;     // manual-reset; set to abort and retire this host
};

enum class PromptOutcome {
    Answered,     // result is valid
    LaunchFailed, // no host could be started; nothing was shown
    Interrupted,  // host died / stopped responding / was cancelled mid-prompt
};

// Called for each password the user submits on the prompt; returns the verdict
// sent back to the host.
using PasswordChecker = std::function<PasswordVerdict(const wchar_t* password)>;

class HostLauncher {
public:
    bool Init(const std::wstring& hostExe, const std::wstring& logDir);
    // Starts a host in `session`, shows the prompt, answers its password checks with
    // `checker`, waits for the final answer and retires the host. passwordVerified
    // is set only if `checker` itself accepted a password during this prompt.
    PromptOutcome RunPrompt(ULONG session, const ShowPrompt& prompt,
                            const PasswordChecker& checker, PromptResult& result,
                            bool& passwordVerified, std::wstring& error);
    // Service stopping: abort every prompt in flight and refuse new ones.
    void CancelAll();

private:
    std::shared_ptr<HostInstance> Launch(ULONG session, std::wstring& error);
    void Retire(HostInstance& host, bool screenPending = false);

    std::wstring hostExe_, logDir_;
    std::mutex mu_;
    bool stopping_ = false;
    std::set<std::shared_ptr<HostInstance>> active_;
};

}  // namespace lsd
