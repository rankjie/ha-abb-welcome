"""Shared SIP framing, Digest authentication and dialog routing."""

from __future__ import annotations

import asyncio
import hashlib
import re
import uuid
from collections.abc import Iterable


_COMPACT_HEADERS = {
    "v": "Via",
    "f": "From",
    "t": "To",
    "i": "Call-ID",
    "m": "Contact",
    "l": "Content-Length",
    "c": "Content-Type",
}


async def read_sip_head(reader: asyncio.StreamReader) -> bytes:
    """Ignore stream keepalives before the next start line (RFC 3261 §7.5)."""
    while True:
        head = (await reader.readuntil(b"\r\n\r\n")).lstrip(b"\r\n")
        if head:
            return head


def parse_sip_head(head: bytes) -> tuple[str, list[tuple[str, str]], int]:
    """Unfold headers and determine the exact number of body bytes."""
    lines = re.split(r"\r\n(?![ \t])", head.decode("utf-8", errors="replace"))
    headers = []
    length = None
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if not sep:
            continue
        name = name.strip()
        name = _COMPACT_HEADERS.get(name.lower(), name)
        value = re.sub(r"\r\n[ \t]+", " ", value).strip()
        if name.lower() == "content-length":
            if not value.isascii() or not value.isdigit():
                raise RuntimeError("Invalid SIP Content-Length")
            size = int(value)
            if length is not None and length != size:
                raise RuntimeError("Conflicting SIP Content-Length headers")
            length = size
        headers.append((name, value))
    return lines[0], headers, length or 0


def dialog_request(
    target: str, record_routes: Iterable[str], *, incoming: bool = False
) -> tuple[str, list[str]]:
    """Derive the request URI and Route headers for this dialog (RFC 3261 §12)."""
    routes = [
        uri for value in record_routes for uri in re.findall(r"<([^<>]+)>", value)
    ]
    if not incoming:
        routes.reverse()
    if routes and not re.search(r";lr(?:[;=?]|$)", routes[0], re.IGNORECASE):
        # A strict proxy takes the request URI and the remote contact moves
        # to the end of the route set.
        routes.append(target)
        target = routes.pop(0)
    return target, [f"Route: <{uri}>" for uri in routes]


class SipChallengeError(RuntimeError):
    """The gateway did not supply a usable SIP Digest challenge."""


def digest_authorization(
    username: str,
    password: str,
    method: str,
    uri: str,
    status: int,
    headers: list[tuple[str, str]],
) -> str:
    """Build the client or proxy authorization header for one ABB request."""
    proxy = status == 407
    expected = "proxy-authenticate" if proxy else "www-authenticate"
    challenge = next((v for k, v in headers if k.lower() == expected), "")
    scheme, _, parameters = challenge.partition(" ")
    params = {
        key.lower(): quoted or token
        for key, quoted, token in re.findall(
            r'(\w+)\s*=\s*(?:"([^"]*)"|([^,\s]+))', parameters
        )
    }
    if scheme.lower() != "digest" or "realm" not in params or not params.get("nonce"):
        raise SipChallengeError(f"{method} {status} without a valid Digest challenge")
    if params.get("algorithm", "MD5").upper() != "MD5":
        raise SipChallengeError(f"{method} {status} requested an unsupported Digest algorithm")

    realm, nonce = params["realm"], params["nonce"]
    ha1 = hashlib.md5(f"{username}:{realm}:{password}".encode()).hexdigest()
    ha2 = hashlib.md5(f"{method}:{uri}".encode()).hexdigest()
    extra = ""
    if "qop" in params:
        if "auth" not in {q.strip().lower() for q in params["qop"].split(",")}:
            raise SipChallengeError(f"{method} {status} requested unsupported Digest qop")
        nc = "00000001"
        cnonce = uuid.uuid4().hex[:8]
        digest_input = f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}"
        extra = f', cnonce="{cnonce}", qop=auth, nc={nc}'
    else:
        # Older SIP servers use the RFC 2069 form without qop or a client nonce.
        digest_input = f"{ha1}:{nonce}:{ha2}"
    response = hashlib.md5(digest_input.encode()).hexdigest()
    if params.get("opaque"):
        extra += f', opaque="{params["opaque"]}"'
    name = "Proxy-Authorization" if proxy else "Authorization"
    return (
        f'{name}: Digest username="{username}", realm="{realm}", '
        f'nonce="{nonce}", uri="{uri}", response="{response}", algorithm=MD5{extra}'
    )


def invite_followup_headers(
    invite: list[str], method: str, *, response_to: str = "", accepted: bool = False
) -> list[str]:
    """Build a CANCEL or ACK from the INVITE transaction.

    CANCEL keeps the original To. A rejection ACK needs the response tag.
    A successful INVITE instead gets a new branch and targets the Contact.
    """
    headers = []
    for line in invite:
        name, _, value = line.partition(":")
        if name == "Via" and accepted:
            branch = "z9hG4bK-" + uuid.uuid4().hex[:12]
            headers.append(re.sub(r"branch=[^;\s]+", f"branch={branch}", line))
        elif name in ("Via", "Max-Forwards", "From", "Call-ID", "Route", "User-Agent"):
            headers.append(line)
        elif name == "To":
            headers.append(f"To: {response_to}" if response_to else line)
        elif name == "CSeq":
            headers.append(f"CSeq: {value.split()[0]} {method}")
        elif accepted and name == "Contact":
            headers.append(line)
        elif method == "ACK" and name in ("Authorization", "Proxy-Authorization"):
            headers.append(line)
    return headers
