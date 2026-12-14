// Per-user secrets, persisted at %ProgramData%\LessSecureDesktop\data\secrets.dat.
//
// Protection comes from two layers:
//  * the data folder and file have a SYSTEM-only DACL (the real barrier on this machine);
//  * the content is DPAPI-encrypted with the machine key, so a copied file or disk
//    image is useless on another machine.
#pragma once

#include <map>
#include <mutex>
#include <string>

namespace lsd {

class SecretStore {
public:
    explicit SecretStore(std::wstring path) : path_(std::move(path)) {}

    // Returns the secret (hex) for this user + name, creating and persisting a new
    // random 32-byte one on first use. Empty string + error on failure.
    std::wstring GetOrCreate(const std::wstring& userSid, const std::wstring& name,
                             std::wstring& error);

private:
    using Map = std::map<std::wstring, std::wstring>;
    bool Load(Map& out, std::wstring& error);
    bool Save(const Map& in, std::wstring& error);

    std::mutex mu_;
    std::wstring path_;
};

}  // namespace lsd
