#include "auth_broker.h"

#include <bcrypt.h>

#include "credential_check.h"
#include "log.h"
#include "win_util.h"

namespace lsd {
namespace {

AuthResponse MakeResponse(AuthStatus status, const std::wstring& detail) {
    AuthResponse r{};
    r.status = status;
    CopyFixed(r.detail, detail);
    return r;
}

// Holds a session's "prompt in progress" slot for the lifetime of a request.
class SessionSlot {
public:
    SessionSlot(std::mutex& mu, std::set<ULONG>& active, ULONG session)
        : mu_(mu), active_(active), session_(session) {
        std::lock_guard lock(mu_);
        acquired_ = active_.insert(session_).second;
    }
    ~SessionSlot() {
        if (!acquired_) return;
        std::lock_guard lock(mu_);
        active_.erase(session_);
    }
    bool acquired() const { return acquired_; }

private:
    std::mutex& mu_;
    std::set<ULONG>& active_;
    ULONG session_;
    bool acquired_ = false;
};

}  // namespace

std::wstring AuthBroker::SecretFor(const std::wstring& userSid, const std::wstring& name,
                                   std::wstring& error) {
    if (store_) return store_->GetOrCreate(userSid, name, error);

    std::lock_guard lock(mu_);
    std::wstring& slot = devSecrets_[userSid + L"|" + name];
    if (slot.empty()) {
        BYTE secret[32];
        BCryptGenRandom(nullptr, secret, sizeof(secret), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        slot = ToHex(secret, sizeof(secret));
        SecureZeroMemory(secret, sizeof(secret));
    }
    return slot;
}

AuthResponse AuthBroker::Authenticate(const ClientIdentity& client, const AuthRequest& request,
                                      HANDLE cancelEvent) {
    std::wstring secretName = FromFixed(request.secretName);
    if (secretName.empty()) secretName = L"default";
    std::wstring reason = FromFixed(request.reason);

    SessionSlot slot(mu_, activeSessions_, client.session);
    if (!slot.acquired())
        return MakeResponse(AuthStatus::Busy,
                            L"Another authentication prompt is already open in this session.");

    std::wstring okDetail;
    if (!hosts_) {
        LSD_INFO(L"STUB prompt for %s\\%s, secret '%s', reason '%s'", client.domain.c_str(),
                 client.userName.c_str(), secretName.c_str(), reason.c_str());
        if (WaitForSingleObject(cancelEvent, 1500) == WAIT_OBJECT_0)
            return MakeResponse(AuthStatus::Cancelled, L"The service is stopping.");
        okDetail = L"Auto-approved by the development stub (no prompt was shown).";
    } else {
        ShowPrompt sp{};
        sp.requestId = nextRequestId_++;
        sp.clientPid = client.pid;
        sp.timeoutMs = kPromptTimeoutMs;
        CopyFixed(sp.userName, client.userName);
        CopyFixed(sp.domain, client.domain);
        CopyFixed(sp.userSid, client.userSid);
        CopyFixed(sp.appPath, client.imagePath);
        CopyFixed(sp.publisher, client.publisher);
        CopyFixed(sp.reason, reason);
        CopyFixed(sp.secretName, secretName);
        LSD_INFO(L"Request %llu: prompting %s\\%s in session %lu (publisher: %s)", sp.requestId,
                 client.domain.c_str(), client.userName.c_str(), client.session,
                 client.publisher.empty() ? L"unknown" : client.publisher.c_str());

        // Each submitted password is checked here, by the service, never by the host.
        uint32_t failures = 0;
        PasswordChecker checker = [&](const wchar_t* password) {
            PasswordVerdict v{};
            if (failures >= kMaxPasswordAttempts) {
                CopyFixed(v.detail, L"Too many incorrect passwords.");
                return v;
            }
            std::wstring detail;
            if (VerifyWindowsPassword(client, password, detail)) {
                v.ok = 1;
                v.attemptsLeft = kMaxPasswordAttempts - failures;
                return v;
            }
            ++failures;
            // Growing delay slows down guessing: 1 s, 2 s, 3 s...
            WaitForSingleObject(cancelEvent, 1000 * failures);
            v.attemptsLeft = kMaxPasswordAttempts - failures;
            CopyFixed(v.detail, v.attemptsLeft ? detail : L"Too many incorrect passwords.");
            return v;
        };

        PromptResult result{};
        bool verified = false;
        std::wstring err;
        switch (hosts_->RunPrompt(client.session, sp, checker, result, verified, err)) {
        case PromptOutcome::LaunchFailed:
            return MakeResponse(AuthStatus::Error, L"Could not open the secure desktop: " + err + L".");
        case PromptOutcome::Interrupted:
            if (WaitForSingleObject(cancelEvent, 0) == WAIT_OBJECT_0)
                return MakeResponse(AuthStatus::Cancelled, L"The service is stopping.");
            // The host vanished mid-prompt: treat as interference, release nothing.
            return MakeResponse(AuthStatus::Tampered,
                                L"The secure prompt was interrupted: " + err + L".");
        case PromptOutcome::Answered:
            break;
        }
        if (result.status != AuthStatus::Ok)
            return MakeResponse(result.status, FromFixed(result.detail));
        if (!verified) {
            // The host claimed success without the service ever accepting a password.
            LSD_WARN(L"Request %llu: host reported Ok without a verified password", sp.requestId);
            return MakeResponse(AuthStatus::Tampered,
                                L"The secure desktop reported success without a verified "
                                L"password; nothing was released.");
        }
        okDetail = FromFixed(result.detail);
    }

    std::wstring err;
    std::wstring secret = SecretFor(client.userSid, secretName, err);
    if (secret.empty()) {
        LSD_ERROR(L"Secret lookup failed: %s", err.c_str());
        return MakeResponse(AuthStatus::Error, L"Could not read the secret store.");
    }
    AuthResponse r = MakeResponse(AuthStatus::Ok, okDetail);
    CopyFixed(r.secretHex, secret);
    SecureZeroMemory(secret.data(), secret.size() * sizeof(wchar_t));
    return r;
}

}  // namespace lsd
