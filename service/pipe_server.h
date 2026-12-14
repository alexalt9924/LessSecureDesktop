// Accepts WeakClient connections on \\.\pipe\LessSecureDesktop, one thread per client.
#pragma once

#include <windows.h>
#include <condition_variable>
#include <mutex>
#include <thread>

#include "auth_broker.h"
#include "win_util.h"

namespace lsd {

class PipeServer {
public:
    explicit PipeServer(AuthBroker& broker) : broker_(broker) {}
    ~PipeServer() { Stop(); }

    // Creates the first pipe instance (fails if anyone already owns the name) and
    // starts accepting. Returns false and logs on failure.
    bool Start();
    // Cancels pending work, waits for client threads to finish.
    void Stop();
    // Milliseconds since the last client finished; 0 while any client is connected.
    ULONGLONG IdleMs();

private:
    HANDLE CreateInstance(bool first);
    void AcceptLoop(HANDLE firstInstance);
    void HandleClient(HANDLE pipe);

    AuthBroker& broker_;
    UniqueHandle stop_;
    std::thread acceptThread_;
    std::mutex mu_;
    std::condition_variable idle_;
    int activeClients_ = 0;
    ULONGLONG lastActivity_ = GetTickCount64();
};

}  // namespace lsd
