// SECURITY_ATTRIBUTES built from an SDDL string, freed automatically.
#pragma once

#include <windows.h>
#include <string>

namespace lsd {

class SddlAttributes {
public:
    explicit SddlAttributes(const std::wstring& sddl, bool inherit = false);
    ~SddlAttributes();
    SddlAttributes(const SddlAttributes&) = delete;
    SddlAttributes& operator=(const SddlAttributes&) = delete;

    bool ok() const { return sa_.lpSecurityDescriptor != nullptr; }
    DWORD error() const { return error_; }
    SECURITY_ATTRIBUTES* get() { return ok() ? &sa_ : nullptr; }
    PSECURITY_DESCRIPTOR descriptor() const { return sa_.lpSecurityDescriptor; }

private:
    SECURITY_ATTRIBUTES sa_{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
    DWORD error_ = 0;
};

// Pipe DACL for \\.\pipe\LessSecureDesktop.
//  * SYSTEM, and the server's own account (SYSTEM for the real service; the
//    developer's account in --console mode), get full control.
//  * Authenticated users get read + FILE_WRITE_DATA only (0x12008B). This
//    deliberately excludes FILE_APPEND_DATA (= FILE_CREATE_PIPE_INSTANCE for
//    pipes), which GENERIC_WRITE would include: with it, any user could create
//    extra server instances of our pipe and impersonate the service.
std::wstring ServicePipeSddl();

}  // namespace lsd
