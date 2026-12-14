#include "sddl_util.h"

#include <sddl.h>

#include "win_util.h"

namespace lsd {

SddlAttributes::SddlAttributes(const std::wstring& sddl, bool inherit) {
    sa_.bInheritHandle = inherit ? TRUE : FALSE;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(), SDDL_REVISION_1, &sa_.lpSecurityDescriptor, nullptr)) {
        error_ = GetLastError();
        sa_.lpSecurityDescriptor = nullptr;
    }
}

SddlAttributes::~SddlAttributes() { LocalFree(sa_.lpSecurityDescriptor); }

std::wstring ServicePipeSddl() {
    std::wstring sddl = L"D:P(A;;GA;;;SY)";
    std::wstring self = CurrentUserSid();
    if (!self.empty() && self != L"S-1-5-18") sddl += L"(A;;GA;;;" + self + L")";
    sddl += L"(A;;0x0012008B;;;AU)";
    return sddl;
}

}  // namespace lsd
