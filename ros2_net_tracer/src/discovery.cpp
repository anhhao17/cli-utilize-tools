#include "discovery.hpp"

namespace discovery {

/* Inserts or updates the endpoint record for the given GUID under mutex protection. */
void DiscoveryDB::update(const rtps::GUID& guid,
                          const std::string& topic,
                          const std::string& type_name,
                          bool               is_publisher) {
    std::lock_guard<std::mutex> lk(mutex_);
    GUIDKey key = makeKey(guid);
    auto& rec = endpoints_[key];
    if (!topic.empty())     rec.topic_name = topic;
    if (!type_name.empty()) rec.type_name  = type_name;
    rec.is_publisher = is_publisher;
}

/* Delegates to the prefix+entity overload. */
std::optional<EndpointInfo> DiscoveryDB::lookup(const rtps::GUID& guid) const {
    return lookup(guid.prefix, guid.entity);
}

/* Returns the EndpointInfo for the given prefix/entity pair, or nullopt. */
std::optional<EndpointInfo> DiscoveryDB::lookup(const rtps::GuidPrefix& prefix,
                                                  const rtps::EntityId&   entity) const {
    std::lock_guard<std::mutex> lk(mutex_);
    GUIDKey key{prefix, entity};
    auto it = endpoints_.find(key);
    if (it == endpoints_.end()) return std::nullopt;
    return it->second;
}

/* Returns the count of stored endpoint records. */
size_t DiscoveryDB::size() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return endpoints_.size();
}

}  // namespace discovery
