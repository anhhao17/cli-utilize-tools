#pragma once

#include "rtps_types.hpp"

#include <map>
#include <mutex>
#include <optional>
#include <string>

namespace discovery {

struct GUIDKey {
    rtps::GuidPrefix prefix;
    rtps::EntityId   entity;

    /* Lexicographic comparison for use as a std::map key. */
    bool operator<(const GUIDKey& o) const {
        if (prefix < o.prefix) return true;
        if (prefix > o.prefix) return false;
        return entity < o.entity;
    }
};

/* Constructs a GUIDKey from a GUID struct. */
inline GUIDKey makeKey(const rtps::GUID& g) {
    return {g.prefix, g.entity};
}

struct EndpointInfo {
    std::string topic_name;
    std::string type_name;
    bool        is_publisher;
};

/*
 * Thread-safe database of discovered DDS endpoints.
 * Populated from SEDP DATA submessages; queried by the display layer
 * to resolve writer GUIDs to topic names.
 */
class DiscoveryDB {
public:
    /* Inserts or updates an endpoint record for the given GUID. */
    void update(const rtps::GUID& guid,
                const std::string& topic,
                const std::string& type_name,
                bool               is_publisher);

    /* Looks up an endpoint by full GUID. Returns nullopt if not found. */
    std::optional<EndpointInfo> lookup(const rtps::GUID& guid) const;

    /* Looks up an endpoint by GUID prefix and entity ID separately. */
    std::optional<EndpointInfo> lookup(const rtps::GuidPrefix& prefix,
                                       const rtps::EntityId&   entity) const;

    /* Returns the total number of known endpoints. */
    size_t size() const;

private:
    mutable std::mutex              mutex_;
    std::map<GUIDKey, EndpointInfo> endpoints_;
};

}  // namespace discovery
