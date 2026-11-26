// Copyright (c) 2026 C. Klukas. All rights reserved.
// SPDX-License-Identifier: LGPL-2.0-or-later
#pragma once
#include "directory_cursor.hpp"

namespace ck::files {
enum class PublicationDurability { NativeFlushAcknowledged };
// Produced only by the live, object-bound no-replace publication boundary.
// This is evidence, not a transferable mutation capability. Keep the native
// owners alive for finalization; source retirement needs its separate proof.
// In particular, an observed clone/hash/path can never construct this type.
class SameObjectPublicationReceipt final {
public:
    const ObjectIdentity& object() const noexcept { return object_; }
    const ObjectIdentity& parent() const noexcept { return parent_; }
    const NativeName& name() const noexcept { return name_; }
    // Acknowledged native flushes are not a power-loss qualification.
    PublicationDurability durability() const noexcept { return PublicationDurability::NativeFlushAcknowledged; }
private:
    SameObjectPublicationReceipt(ObjectIdentity object, ObjectIdentity parent, NativeName name) noexcept
        : object_(std::move(object)), parent_(std::move(parent)), name_(std::move(name)) {}
    ObjectIdentity object_, parent_;
    NativeName name_;
    friend Observation<SameObjectPublicationReceipt> publish_same_object_noreplace(
        OpenedEntry&, const DirectoryCursor&, const NativeName&);
};

// Worker-only. Relies on the adapter's strong publish_noreplace contract,
// including native durability. Post-effect validation is additional evidence,
// never a substitute for that contract. All post-effect errors are Unknown.
Observation<SameObjectPublicationReceipt> publish_same_object_noreplace(
    OpenedEntry& staging, const DirectoryCursor& destination, const NativeName& name);
} // namespace ck::files
