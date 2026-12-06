"""Compatibility facade re-exporting resource identity, descriptor, and grant types."""

from __future__ import annotations

from .control.resources import (
    DEFAULT_NAMESPACE,
    RESOURCE_REF_SCHEME,
    VALID_GRANT_ACTIONS,
    AccessGrant,
    Resource,
    ResourceDescriptor,
    ResourceReference,
    parse_resource_reference,
)

__all__ = [
    "AccessGrant",
    "DEFAULT_NAMESPACE",
    "RESOURCE_REF_SCHEME",
    "Resource",
    "ResourceDescriptor",
    "ResourceReference",
    "VALID_GRANT_ACTIONS",
    "parse_resource_reference",
]
