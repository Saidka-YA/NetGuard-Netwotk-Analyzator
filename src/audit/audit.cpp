#include "audit/audit_internal.h"

using namespace std;

AuditEngine::~AuditEngine()
{
    stop();
}

void AuditData::reset(
    const AuditConfig& config, const string& effective, uint64_t host_count, uint32_t network, uint32_t mask)
{
    lock_guard<mutex> lock(guard);
    state = AuditSnapshot{};
    state.config = config;
    state.effective_cidr = effective;
    state.total = host_count;
    state.running = true;
    state.status = "Запуск аудита";
    devices.clear();
    pending_arp.clear();
    observed_handshakes.clear();
    scope_network = network;
    scope_mask = mask;
}

bool AuditEngine::start(const AuditConfig& config, string& error)
{
    if (running_)
    {
        error = "Аудит уже выполняется";
        return false;
    }
    if (job_.joinable())
        job_.join();
    uint32_t network = 0, mask = 0, local = 0, local_mask = 0;
    vector<unsigned char> mac;
    string effective;
    uint64_t host_count = 0;
    if (!resolve_local_cidr(config.interface_name, config.cidr, effective, host_count, error) ||
        !parse_cidr(effective, network, mask))
        return false;
    if (config.ports.empty() || config.ports.size() > 32 || config.capture_seconds < 5 ||
        config.capture_seconds > 120)
    {
        error = "Проверьте порты и время захвата";
        return false;
    }
    if (!interface_details(config.interface_name, local, local_mask, mac))
    {
        error = "Не удалось получить IPv4 и MAC выбранного интерфейса";
        return false;
    }
    uint32_t last = network | ~mask;
    if ((network & local_mask) != (local & local_mask) || (last & local_mask) != (local & local_mask))
    {
        error = "Диапазон должен целиком находиться в локальной сети интерфейса";
        return false;
    }
    data_.reset(config, effective, host_count, network, mask);
    cancel_ = false;
    running_ = true;
    AuditConfig active_config = config;
    active_config.cidr = effective;
    job_ = thread(&AuditEngine::run, this, move(active_config), network, mask, local, mac);
    return true;
}

void AuditEngine::stop()
{
    cancel_ = true;
    if (job_.joinable())
        job_.join();
}

void AuditEngine::update_status(const string& text)
{
    lock_guard<mutex> lock(data_.guard);
    data_.state.status = text;
}

AuditSnapshot AuditEngine::snapshot() const
{
    AuditSnapshot result;
    {
        lock_guard<mutex> lock(data_.guard);
        result = data_.state;
        result.devices.clear();
        for (const pair<const string, Device>& entry : data_.devices)
            result.devices.push_back(entry.second);
    }
    result.findings.clear();
    for (const Device& device : result.devices)
        appendFindings(device, result.findings);
    return result;
}

void AuditEngine::ingest_frame(const unsigned char* bytes, size_t length, const string& local_ip)
{
    FrameParser parser(data_);
    parser.ingest_frame(bytes, length, local_ip);
}
