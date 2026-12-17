"""Cryptographic provenance module for BugHunter Swarm.

Provides Ed25519 keypair generation, message canonicalization, payload signing,
and verification to prevent memory poisoning, finding tampering, or agent impersonation.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


@dataclass
class AgentKeyPair:
    """Ed25519 keypair for an agent."""

    agent_name: str
    private_key: ed25519.Ed25519PrivateKey
    public_key: ed25519.Ed25519PublicKey

    @classmethod
    def generate(cls, agent_name: str) -> AgentKeyPair:
        private_key = ed25519.Ed25519PrivateKey.generate()
        return cls(
            agent_name=agent_name,
            private_key=private_key,
            public_key=private_key.public_key(),
        )

    def public_key_b64(self) -> str:
        raw = self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return base64.b64encode(raw).decode("utf-8")

    def sign(self, canonical_data: bytes) -> str:
        sig = self.private_key.sign(canonical_data)
        return base64.b64encode(sig).decode("utf-8")


def canonicalize(data: dict[str, Any]) -> bytes:
    """Produce deterministic byte representation for signing."""
    filtered = {
        k: v
        for k, v in data.items()
        if k not in ("signature", "verified", "public_key", "current_pheromone")
    }
    return json.dumps(filtered, sort_keys=True, separators=(",", ":")).encode("utf-8")


def verify_signature(canonical_data: bytes, signature_b64: str, public_key_b64: str) -> bool:
    """Verify Ed25519 signature against canonical payload bytes."""
    try:
        sig_bytes = base64.b64decode(signature_b64)
        pub_bytes = base64.b64decode(public_key_b64)
        public_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
        public_key.verify(sig_bytes, canonical_data)
        return True
    except (InvalidSignature, ValueError, Exception):
        return False
